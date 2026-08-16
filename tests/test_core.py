"""Core invariant tests: scope gate, evidence gating, redaction."""

import pytest

from argos.core.creds import redact, register_secret
from argos.core.models import Confidence, Evidence, Severity, Signal
from argos.core.scope import Scope, ScopeError, load_scope


def _scope(authorized=True, domain="example.com"):
    return Scope.model_validate({
        "target": {"domain": domain, "in_scope_subdomains": ["*.example.com"],
                   "excluded": ["blocked.example.com"]},
        "authorization": {
            "i_own_or_am_authorized_to_test_this_target": authorized,
            "attested_by": "t", "date": "2026-01-01"},
    })


def test_in_scope_matching():
    s = _scope()
    assert s.is_in_scope("example.com")
    assert s.is_in_scope("https://api.example.com/x")
    assert not s.is_in_scope("evil.com")
    assert not s.is_in_scope("blocked.example.com")  # excluded wins


def test_assert_in_scope_raises_out_of_scope():
    s = _scope()
    with pytest.raises(ScopeError):
        s.assert_in_scope("someoneelse.com")


def test_signal_cannot_confirm_without_evidence():
    sig = Signal(module="m", title="t", description="d",
                 severity=Severity.LOW, target="x")
    assert sig.confidence == Confidence.UNCONFIRMED
    with pytest.raises(ValueError):
        sig.confirm()  # no evidence


def test_signal_confirm_with_evidence():
    sig = Signal(module="m", title="t", description="d",
                 severity=Severity.LOW, target="x")
    sig.confirm(Evidence(kind="http_request", reproduction="curl x",
                         observed="bad"))
    assert sig.confidence == Confidence.CONFIRMED
    assert len(sig.evidence) == 1


def test_redaction_scrubs_registered_secret():
    register_secret("SUPERSECRETVALUE123")
    out = redact("token is SUPERSECRETVALUE123 ok")
    assert "SUPERSECRETVALUE123" not in out
    assert "«redacted»" in out
