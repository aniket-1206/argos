"""Target profiling.

Before Claude reasons over module output, Argos classifies what KIND of
target this is, because a marketing site, a JSON API, a single-page app,
and an auth-heavy web app each warrant a different assessment emphasis.
The profile is derived from cheap observable signals (headers, content
type, framework fingerprints, presence of a login flow) and fed into the
system prompt so the model prioritizes the right checks instead of
applying a flat checklist to everything.
"""

from __future__ import annotations

from enum import Enum

from pydantic import BaseModel


class DomainType(str, Enum):
    API = "api"                    # JSON/GraphQL API, no rendered UI
    SPA = "spa"                    # client-rendered single-page app
    SERVER_RENDERED = "server_rendered"  # classic server-rendered web app
    MARKETING = "marketing"        # static/marketing site, little/no auth
    AUTH_HEAVY = "auth_heavy"      # login, sessions, user data front and center
    UNKNOWN = "unknown"


class TargetProfile(BaseModel):
    domain_type: DomainType = DomainType.UNKNOWN
    has_login: bool = False
    frameworks: list[str] = []       # e.g. ["nginx", "react", "express"]
    api_style: str | None = None     # "rest" | "graphql" | None
    notes: list[str] = []            # free-form observations for the model

    def emphasis(self) -> list[str]:
        """Which assessment areas matter most for this target type.

        Used to tell the model where to spend its validation effort.
        """
        base = ["recon", "secrets", "sca"]
        by_type = {
            DomainType.API: ["auth", "access_control", "rate_limit", "data_exposure"],
            DomainType.SPA: ["auth", "secrets_in_bundle", "api_backend", "cors"],
            DomainType.SERVER_RENDERED: ["auth", "access_control", "injection", "headers"],
            DomainType.MARKETING: ["headers", "third_party_scripts", "tls"],
            DomainType.AUTH_HEAVY: ["auth", "session", "access_control", "idor"],
            DomainType.UNKNOWN: ["headers", "auth", "access_control"],
        }
        return base + by_type[self.domain_type]


def classify(
    *,
    content_type: str = "",
    body_snippet: str = "",
    headers: dict[str, str] | None = None,
    has_login_form: bool = False,
) -> TargetProfile:
    """Best-effort classification from cheap signals. Deliberately
    conservative — when unsure it returns UNKNOWN and lets the model,
    with fuller context, refine it."""
    headers = {k.lower(): v for k, v in (headers or {}).items()}
    body = body_snippet.lower()
    ct = content_type.lower()

    frameworks: list[str] = []
    server = headers.get("server", "")
    if server:
        frameworks.append(server.split("/")[0].lower())
    powered = headers.get("x-powered-by", "")
    if powered:
        frameworks.append(powered.split("/")[0].lower())

    api_style = None
    if "application/json" in ct or '"data"' in body and "<html" not in body:
        api_style = "graphql" if "graphql" in body else "rest"

    # framework fingerprints in body
    if "__next_data__" in body or "next.js" in body:
        frameworks.append("next.js")
    if 'id="root"' in body or "react" in body:
        frameworks.append("react")
    if "ng-version" in body:
        frameworks.append("angular")

    dtype = DomainType.UNKNOWN
    if api_style and "<html" not in body:
        dtype = DomainType.API
    elif has_login_form:
        dtype = DomainType.AUTH_HEAVY
    elif any(f in frameworks for f in ("react", "next.js", "angular")):
        dtype = DomainType.SPA
    elif "<html" in body and not has_login_form:
        # server-rendered vs marketing is a soft call; leave to model unless
        # there's obvious app machinery
        dtype = (
            DomainType.SERVER_RENDERED
            if any(k in body for k in ("csrf", "session", "dashboard", "logout"))
            else DomainType.MARKETING
        )

    return TargetProfile(
        domain_type=dtype,
        has_login=has_login_form,
        frameworks=sorted(set(frameworks)),
        api_style=api_style,
    )
