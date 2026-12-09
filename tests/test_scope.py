import pytest

from conftest import make_scope
from nawa_core.errors import ScopeError
from nawa_core.scope import Scope, ScopeTarget, is_forbidden_address


def test_exact_host_matches():
    target = ScopeTarget(kind="host", pattern="example.com")
    assert target.matches(host="example.com", port=443, method="GET", url="https://example.com/")
    assert not target.matches(host="www.example.com", port=443, method="GET", url="https://www.example.com/")
    assert not target.matches(host="example.com.evil.test", port=443, method="GET", url="x")


def test_wildcard_does_not_match_apex():
    target = ScopeTarget(kind="host", pattern="*.example.com")
    assert target.matches(host="api.example.com", port=443, method="GET", url="u")
    assert not target.matches(host="example.com", port=443, method="GET", url="u")


def test_method_and_port_are_part_of_the_grant():
    target = ScopeTarget(kind="host", pattern="example.com", ports=(443,), methods=("GET",))
    assert not target.matches(host="example.com", port=80, method="GET", url="u")
    assert not target.matches(host="example.com", port=443, method="POST", url="u")


@pytest.mark.parametrize("bad", ["127.0.0.1", "10.1.2.3", "169.254.169.254", "192.168.1.1", "::1"])
def test_forbidden_space_cannot_be_a_target(bad):
    with pytest.raises(ScopeError):
        ScopeTarget(kind="cidr", pattern=bad)


def test_metadata_hostname_cannot_be_a_target():
    with pytest.raises(ScopeError):
        ScopeTarget(kind="host", pattern="metadata.google.internal")


def test_hostname_is_not_an_address():
    assert not is_forbidden_address("example.com")
    assert is_forbidden_address("127.0.0.1")


def test_unsigned_scope_is_refused():
    scope = make_scope(status="draft")
    assert not scope.is_active()
    with pytest.raises(ScopeError):
        scope.require_active()


def test_expired_scope_is_refused():
    scope = make_scope(hours=-1)
    with pytest.raises(ScopeError):
        scope.require_active()


def test_rate_limit_is_enforced():
    scope = make_scope()
    scope.max_requests_per_minute = 2
    assert scope.note_request()[0]
    assert scope.note_request()[0]
    ok, why = scope.note_request()
    assert not ok and "rate limit" in why
