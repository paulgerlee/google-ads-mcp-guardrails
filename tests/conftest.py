"""Offline test setup: no Google credentials or network needed.

The server module is imported with a fixed local-mode environment. Google Ads
calls are replaced by fakes; protobuf types come from a real GoogleAdsClient
built with anonymous credentials (type lookups need no network).
"""

import importlib
import os
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

BASE_ENV = {"GOOGLE_ADS_LOGIN_CUSTOMER_ID": "1234567890", "GOOGLE_CLOUD_PROJECT": "test-project"}
for k in ("OAUTH_CLIENT_ID", "OAUTH_CLIENT_SECRET", "READ_ONLY", "WRITE_CUSTOMERS", "WRITE_EMAILS",
          "MAX_BUDGET_MICROS", "MAX_BUDGET_INCREASE_PCT", "AUDIT_LOG_FILE"):
    os.environ.pop(k, None)
os.environ.update(BASE_ENV)

import server  # noqa: E402

ACCOUNTS = [
    {"id": "1111111111", "name": "Acme Search", "manager": False, "status": "ENABLED", "currency": "EUR"},
    {"id": "2222222222", "name": "Acme Shopping", "manager": False, "status": "ENABLED", "currency": "EUR"},
    {"id": "1234567890", "name": "Acme MCC", "manager": True, "status": "ENABLED", "currency": "EUR"},
]


@pytest.fixture
def srv(monkeypatch):
    """Fresh server module state with fake Google Ads backends."""
    from google.ads.googleads.client import GoogleAdsClient
    from google.auth.credentials import AnonymousCredentials

    real_client = GoogleAdsClient(credentials=AnonymousCredentials(), use_proto_plus=True,
                                  login_customer_id="1234567890")
    calls = {"mutate": [], "gaql": []}
    budgets = {"customers/1111111111/campaignBudgets/1": 100_000_000}  # 100 per day

    def fake_gaql(customer_id, query, login=None):
        calls["gaql"].append(query)
        if "FROM campaign_budget" in query:
            for rn, amount in budgets.items():
                if f"'{rn}'" in query:
                    return [{"campaign_budget.amount_micros": str(amount)}]
            return []
        return []

    def fake_mutate(client, customer_id, ops, partial_failure, validate_only):
        calls["mutate"].append({"customer_id": customer_id, "n": len(ops), "validate_only": validate_only})

        class Resp:
            _pb = real_client.get_type("MutateGoogleAdsResponse")._pb
        return Resp()

    monkeypatch.setattr(server, "ads_client", lambda login=None: real_client)
    monkeypatch.setattr(server, "gaql", fake_gaql)
    monkeypatch.setattr(server, "_mutate", fake_mutate)
    monkeypatch.setattr(server, "accounts", lambda: ACCOUNTS)
    for name, value in {"READ_ONLY": False, "WRITE_CUSTOMERS": set(), "WRITE_EMAILS": set(),
                        "MAX_BUDGET_MICROS": None, "MAX_BUDGET_INCREASE_PCT": None, "REMOTE": False}.items():
        monkeypatch.setattr(server, name, value)
    server._pending.clear()
    server.calls = calls
    server.budgets = budgets
    yield server
    server._pending.clear()


def reload_with_env(env: dict):
    """Re-import server with a specific environment (used for startup checks)."""
    saved = dict(os.environ)
    try:
        for k in list(os.environ):
            if k in BASE_ENV or k.startswith(("OAUTH_", "GOOGLE_ADS_", "JWT_", "BASE_URL", "ALLOWED_")):
                os.environ.pop(k)
        os.environ.update(env)
        return importlib.reload(server)
    finally:
        os.environ.clear()
        os.environ.update(saved)
        importlib.reload(server)
