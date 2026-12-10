"""Safety tests: every guardrail the README promises has a test here."""

import time

import pytest
from fastmcp.exceptions import ToolError

from conftest import reload_with_env

BUDGET = "customers/1111111111/campaignBudgets/1"


def budget_update(amount_micros, rn=BUDGET):
    return [{"campaign_budget_operation": {"update": {"resource_name": rn, "amount_micros": amount_micros}}}]


def label_create(name="test"):
    return [{"label_operation": {"create": {"name": name}}}]


# --- startup: fail closed ---------------------------------------------------

@pytest.mark.parametrize("env, message", [
    ({}, "GOOGLE_ADS_LOGIN_CUSTOMER_ID is required"),
    ({"GOOGLE_ADS_LOGIN_CUSTOMER_ID": "1", "OAUTH_CLIENT_ID": "x", "OAUTH_CLIENT_SECRET": "y",
      "BASE_URL": "https://x", "JWT_SIGNING_KEY": "k" * 40}, "ALLOWED_DOMAINS"),
    ({"GOOGLE_ADS_LOGIN_CUSTOMER_ID": "1", "OAUTH_CLIENT_ID": "x", "OAUTH_CLIENT_SECRET": "y",
      "BASE_URL": "https://x", "JWT_SIGNING_KEY": "short", "ALLOWED_DOMAINS": "example.com"}, "at least 32"),
    ({"GOOGLE_ADS_LOGIN_CUSTOMER_ID": "1", "OAUTH_CLIENT_ID": "x", "OAUTH_CLIENT_SECRET": "y",
      "ALLOWED_DOMAINS": "example.com"}, "BASE_URL"),
])
def test_refuses_unsafe_config(env, message):
    with pytest.raises(SystemExit, match=message):
        reload_with_env(env)


# --- who / where may write -------------------------------------------------

def test_read_only_blocks_previews(srv):
    srv.READ_ONLY = True
    with pytest.raises(ToolError, match="READ_ONLY"):
        srv.preview_mutate("Acme Search", label_create())
    assert srv.calls["mutate"] == []


def test_write_customers_allow_list(srv):
    srv.WRITE_CUSTOMERS = {"2222222222"}
    with pytest.raises(ToolError, match="not in WRITE_CUSTOMERS"):
        srv.preview_mutate("Acme Search", label_create())
    assert srv.preview_mutate("Acme Shopping", label_create())["validated_by_google"]


def test_write_customers_checked_again_at_execute(srv):
    res = srv.preview_mutate("Acme Search", label_create())
    srv.WRITE_CUSTOMERS = {"2222222222"}  # policy tightened after the preview
    with pytest.raises(ToolError, match="not in WRITE_CUSTOMERS"):
        srv.execute_change(res["change_id"])
    assert all(c["validate_only"] for c in srv.calls["mutate"])


def test_write_emails_in_remote_mode(srv, monkeypatch):
    srv.REMOTE = True
    srv.WRITE_EMAILS = {"boss@example.com"}
    monkeypatch.setattr(srv, "current_user", lambda: "intern@example.com")
    with pytest.raises(ToolError, match="read-only access"):
        srv.preview_mutate("Acme Search", label_create())


# --- preview -> execute contract ---------------------------------------------

def test_preview_validates_only_and_execute_runs_once(srv):
    res = srv.preview_mutate("Acme Search", label_create())
    assert srv.calls["mutate"] == [{"customer_id": "1111111111", "n": 1, "validate_only": True}]
    out = srv.execute_change(res["change_id"])
    assert out["applied"]
    assert srv.calls["mutate"][-1] == {"customer_id": "1111111111", "n": 1, "validate_only": False}
    with pytest.raises(ToolError, match="Unknown or expired"):
        srv.execute_change(res["change_id"])  # single use


def test_change_id_bound_to_user(srv, monkeypatch):
    res = srv.preview_mutate("Acme Search", label_create())
    monkeypatch.setattr(srv, "current_user", lambda: "someone-else")
    with pytest.raises(ToolError, match="another user"):
        srv.execute_change(res["change_id"])


def test_change_id_expires(srv):
    res = srv.preview_mutate("Acme Search", label_create())
    srv._pending[res["change_id"]]["expires"] = time.time() - 1
    with pytest.raises(ToolError, match="expired"):
        srv.execute_change(res["change_id"])


def test_unknown_change_id(srv):
    with pytest.raises(ToolError, match="Unknown or expired"):
        srv.execute_change("chg_doesnotexist")


def test_discard(srv, monkeypatch):
    events = []
    monkeypatch.setattr(srv, "_audit", events.append)
    res = srv.preview_mutate("Acme Search", label_create())
    srv.discard_change(res["change_id"])
    assert srv.list_pending_changes() == []
    assert events[-1]["event"] == "discarded" and events[-1]["change_id"] == res["change_id"]
    with pytest.raises(ToolError, match="No pending change"):
        srv.discard_change(res["change_id"])


def test_discard_only_own_changes(srv, monkeypatch):
    res = srv.preview_mutate("Acme Search", label_create())
    monkeypatch.setattr(srv, "current_user", lambda: "someone-else")
    with pytest.raises(ToolError, match="No pending change"):
        srv.discard_change(res["change_id"])


# --- preview content ---------------------------------------------------------------

def test_preview_of_create_has_no_before(srv):
    change = srv.preview_mutate("Acme Search", label_create("new"))["changes"][0]
    assert change["before"] is None and change["after"]["name"] == "new"


def test_preview_of_remove_shows_what_is_removed(srv, monkeypatch):
    rn = "customers/1111111111/campaigns/7"
    real = srv.gaql

    def gaql(customer_id, query, login=None):
        real(customer_id, query, login)
        return [{"campaign.name": "Brand | Test", "campaign.status": "ENABLED"}] if f"'{rn}'" in query else []

    monkeypatch.setattr(srv, "gaql", gaql)
    res = srv.preview_mutate("Acme Search", [{"campaign_operation": {"remove": rn}}])
    change = res["changes"][0]
    assert change["before"] == {"name": "Brand | Test", "status": "ENABLED"} and change["after"] == "REMOVED"
    assert srv.execute_change(res["change_id"])["changes"][0]["before"]["name"] == "Brand | Test"


def test_remove_snapshot_falls_back_when_resource_has_no_name(srv, monkeypatch):
    rn = "customers/1111111111/adGroupCriteria/1~2"

    def gaql(customer_id, query, login=None):
        if ".name" in query:
            raise RuntimeError("unrecognized field")
        return [{"ad_group_criterion.status": "ENABLED"}]

    monkeypatch.setattr(srv, "gaql", gaql)
    change = srv.preview_mutate("Acme Search", [{"ad_group_criterion_operation": {"remove": rn}}])["changes"][0]
    assert change["before"] == {"status": "ENABLED"}


# --- budget guardrails ----------------------------------------------------------

def test_budget_absolute_cap(srv):
    srv.MAX_BUDGET_MICROS = 500_000_000
    with pytest.raises(ToolError, match="exceeds MAX_BUDGET_MICROS"):
        srv.preview_mutate("Acme Search", budget_update(600_000_000))
    assert srv.calls["mutate"] == []


def test_budget_increase_cap(srv):
    srv.MAX_BUDGET_INCREASE_PCT = 50  # current budget is 100
    assert srv.preview_mutate("Acme Search", budget_update(150_000_000))["validated_by_google"]
    with pytest.raises(ToolError, match="would rise 60%"):
        srv.preview_mutate("Acme Search", budget_update(160_000_000))


def test_budget_decrease_always_allowed(srv):
    srv.MAX_BUDGET_INCREASE_PCT = 10
    srv.MAX_BUDGET_MICROS = 1
    with pytest.raises(ToolError):  # absolute cap still applies to the new value
        srv.preview_mutate("Acme Search", budget_update(50_000_000))
    srv.MAX_BUDGET_MICROS = None
    assert srv.preview_mutate("Acme Search", budget_update(50_000_000))["validated_by_google"]


def test_budget_create_respects_absolute_cap(srv):
    srv.MAX_BUDGET_MICROS = 200_000_000
    op = [{"campaign_budget_operation": {"create": {"name": "b", "amount_micros": 300_000_000}}}]
    with pytest.raises(ToolError, match="exceeds MAX_BUDGET_MICROS"):
        srv.preview_mutate("Acme Search", op)


def test_budget_unknown_current_value_fails_closed(srv):
    srv.MAX_BUDGET_INCREASE_PCT = 50
    with pytest.raises(ToolError, match="not found"):
        srv.preview_mutate("Acme Search", budget_update(10, rn="customers/1111111111/campaignBudgets/999"))


def test_budget_via_service_call_blocked_when_caps_active(srv):
    srv.MAX_BUDGET_INCREASE_PCT = 50
    with pytest.raises(ToolError, match="guardrails are active"):
        srv.preview_service_call("CampaignBudgetService", "mutate_campaign_budgets", {}, "Acme Search")


def test_no_caps_configured_means_no_budget_check(srv):
    assert srv.preview_mutate("Acme Search", budget_update(10_000_000_000))["validated_by_google"]


# --- input handling --------------------------------------------------------------

def test_gaql_injection_in_resource_name_is_not_queried(srv):
    bad = "customers/1111111111/campaigns/1' OR '1'='1"
    op = [{"campaign_operation": {"update": {"resource_name": bad, "status": "PAUSED"}}}]
    res = srv.preview_mutate("Acme Search", op)
    assert "before_error" in res["changes"][0]
    assert not any("OR '1'='1" in q for q in srv.calls["gaql"])


def test_call_service_refuses_write_methods(srv):
    with pytest.raises(ToolError, match="may change data"):
        srv.call_service("RecommendationService", "apply_recommendation", {}, "Acme Search")


def test_invalid_operation_shape(srv):
    with pytest.raises(ToolError, match="exactly one key"):
        srv.preview_mutate("Acme Search", [{"a": {}, "b": {}}])
    with pytest.raises(ToolError, match="invalid"):
        srv.preview_mutate("Acme Search", [{"label_operation": {"create": {"no_such_field": 1}}}])


def test_update_mask_filled_automatically(srv):
    rn = "customers/1111111111/campaigns/5"
    parsed = srv._parse_mutate_operations(srv.ads_client(), [
        {"campaign_operation": {"update": {"resource_name": rn, "status": "PAUSED"}}}])
    assert list(parsed[0].campaign_operation.update_mask.paths) == ["status"]


@pytest.mark.parametrize("url, ok", [
    ("http://example.com/a.png", False),
    ("https://localhost/a.png", False),
    ("https://169.254.169.254/computeMetadata", False),
    ("https://10.0.0.5/a.png", False),
    ("https://public.example/a.png", True),
])
def test_ssrf_guard(srv, monkeypatch, url, ok):
    import socket

    def fake_getaddrinfo(host, port):
        ip = {"localhost": "127.0.0.1", "public.example": "93.184.216.34"}.get(host, host)
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, port))]

    monkeypatch.setattr(socket, "getaddrinfo", fake_getaddrinfo)
    if ok:
        srv._check_public_https_url(url)
    else:
        with pytest.raises(ToolError):
            srv._check_public_https_url(url)


# --- account names ------------------------------------------------------------------

@pytest.mark.parametrize("given, expected", [
    ("Acme Search", "1111111111"), ("acme shopping", "2222222222"), ("search", "1111111111"),
    ("111-111-1111", "1111111111"), ("2222222222", "2222222222"),
])
def test_resolve_customer(srv, given, expected):
    assert srv.resolve_customer(given) == expected


def test_resolve_customer_ambiguous(srv):
    with pytest.raises(ToolError, match="ambiguous"):
        srv.resolve_customer("acme")
