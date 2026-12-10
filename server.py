"""google-ads-mcp-guardrails: full Google Ads API read/write access over MCP, with guarded writes.

Read tools run directly. Every write goes through two steps:
  1. A ``preview_*`` tool validates the change with Google (validate_only=True),
     records the current state of the touched fields and stores it as a
     pending change. Nothing is changed in the account.
  2. ``execute_change(change_id)`` runs exactly that stored change. Only the
     user who created the preview can execute it, within CHANGE_TTL_SECONDS.

Runs locally over stdio (Claude Code) or remotely over streamable HTTP with
Google login (Cloud Run). Google Ads calls always use the server's service
account (Application Default Credentials), never the user's login token.
"""

from __future__ import annotations

import base64
import datetime as dt
import json
import logging
import os
import re
import secrets
import sys
import threading
import time
import urllib.request
from typing import Any

import google.auth
from fastmcp import FastMCP
from fastmcp.exceptions import ToolError
from google.ads.googleads.client import GoogleAdsClient
from google.ads.googleads.errors import GoogleAdsException
from google.api_core import protobuf_helpers
from google.protobuf import json_format
from mcp.types import ToolAnnotations

# --------------------------------------------------------------------------
# Configuration
# --------------------------------------------------------------------------

ADS_SCOPE = "https://www.googleapis.com/auth/adwords"
MCC_ID = re.sub(r"\D", "", os.environ.get("GOOGLE_ADS_LOGIN_CUSTOMER_ID", ""))
DEVELOPER_TOKEN = os.environ.get("GOOGLE_ADS_DEVELOPER_TOKEN")
CHANGE_TTL_SECONDS = int(os.environ.get("CHANGE_TTL_SECONDS", "1800"))
ALLOWED_DOMAINS = {d.strip().lower() for d in os.environ.get("ALLOWED_DOMAINS", "").split(",") if d.strip()}
# Optional: comma-separated emails allowed to execute changes. Empty = everyone allowed to log in.
WRITE_EMAILS = {e.strip().lower() for e in os.environ.get("WRITE_EMAILS", "").split(",") if e.strip()}
AUDIT_LOG_FILE = os.environ.get("AUDIT_LOG_FILE")
REMOTE = bool(os.environ.get("OAUTH_CLIENT_ID") and os.environ.get("OAUTH_CLIENT_SECRET"))
# READ_ONLY=true disables every write path (previews included).
READ_ONLY = os.environ.get("READ_ONLY", "").strip().lower() in ("1", "true", "yes")
# Optional budget guardrails (checked at preview time, before anything can be executed):
#   MAX_BUDGET_MICROS        absolute ceiling for any budget amount (e.g. 500000000 = 500 per day)
#   MAX_BUDGET_INCREASE_PCT  max relative increase of an existing budget per change (e.g. 50)
MAX_BUDGET_MICROS = int(os.environ["MAX_BUDGET_MICROS"]) if os.environ.get("MAX_BUDGET_MICROS") else None
MAX_BUDGET_INCREASE_PCT = float(os.environ["MAX_BUDGET_INCREASE_PCT"]) if os.environ.get("MAX_BUDGET_INCREASE_PCT") else None
# Optional: comma-separated customer IDs that may be changed. Empty = all accounts under the MCC.
WRITE_CUSTOMERS = {re.sub(r"\D", "", c) for c in os.environ.get("WRITE_CUSTOMERS", "").split(",") if c.strip()}

# Fail closed: refuse to start with a configuration that would be unsafe or ambiguous.
if not MCC_ID:
    raise SystemExit("GOOGLE_ADS_LOGIN_CUSTOMER_ID is required (your manager account / MCC ID, digits only).")
if REMOTE:
    missing = [v for v in ("BASE_URL", "JWT_SIGNING_KEY") if not os.environ.get(v)]
    if missing:
        raise SystemExit(f"Remote mode needs these environment variables: {', '.join(missing)}")
    if not ALLOWED_DOMAINS:
        raise SystemExit("Remote mode needs ALLOWED_DOMAINS (e.g. 'example.com'); refusing to accept any Google account.")
    if len(os.environ["JWT_SIGNING_KEY"]) < 32:
        raise SystemExit("JWT_SIGNING_KEY must be at least 32 characters of random data.")

logging.basicConfig(level=logging.INFO, stream=sys.stderr)
log = logging.getLogger("google-ads-mcp-guardrails")
audit_log = logging.getLogger("google-ads-mcp-guardrails.audit")

READ_TOOL = ToolAnnotations(readOnlyHint=True, openWorldHint=True)
PREVIEW = ToolAnnotations(readOnlyHint=True, openWorldHint=True)
WRITE = ToolAnnotations(readOnlyHint=False, destructiveHint=True, openWorldHint=True)

# --------------------------------------------------------------------------
# Auth (remote mode only)
# --------------------------------------------------------------------------


def _build_auth():
    if not REMOTE:
        return None
    from fastmcp.server.auth.providers.google import GoogleProvider

    storage = None
    if os.environ.get("FIRESTORE_DATABASE") or os.environ.get("FIRESTORE_PROJECT"):
        from cryptography.fernet import Fernet
        from fastmcp.server.auth.oauth_proxy.proxy import derive_jwt_key
        from key_value.aio.stores.firestore import (
            FirestoreStore,
            FirestoreV1CollectionSanitizationStrategy,
            FirestoreV1KeySanitizationStrategy,
        )
        from key_value.aio.wrappers.encryption.fernet import FernetEncryptionWrapper

        store = FirestoreStore(
            project=os.environ.get("FIRESTORE_PROJECT"),
            database=os.environ.get("FIRESTORE_DATABASE"),
            key_sanitization_strategy=FirestoreV1KeySanitizationStrategy(),
            collection_sanitization_strategy=FirestoreV1CollectionSanitizationStrategy(),
        )
        key = derive_jwt_key(high_entropy_material=os.environ["JWT_SIGNING_KEY"], salt="google-ads-mcp-guardrails-storage")
        storage = FernetEncryptionWrapper(key_value=store, fernet=Fernet(key), raise_on_decryption_error=False)

    return GoogleProvider(
        client_id=os.environ["OAUTH_CLIENT_ID"],
        client_secret=os.environ["OAUTH_CLIENT_SECRET"],
        base_url=os.environ["BASE_URL"],
        required_scopes=["openid", "https://www.googleapis.com/auth/userinfo.email"],
        jwt_signing_key=os.environ["JWT_SIGNING_KEY"],
        client_storage=storage,
        extra_authorize_params={"hd": next(iter(ALLOWED_DOMAINS))} if len(ALLOWED_DOMAINS) == 1 else None,
    )


mcp = FastMCP(
    "google-ads-guardrails",
    instructions=(
        "Full Google Ads API access. Accounts can be referenced by name "
        "(see list_accounts) or ID. Read with "
        "search / get_resource_metadata. To change anything: call a preview_* tool, "
        "show the user the returned summary and before-state, and only call "
        "execute_change after the user explicitly approved that change_id."
    ),
    auth=_build_auth(),
)


def current_user() -> str:
    """Returns the logged-in user's email (remote) or 'local' (stdio). Enforces domain."""
    if not REMOTE:
        return "local:" + os.environ.get("USERNAME", os.environ.get("USER", "unknown"))
    from fastmcp.server.dependencies import get_access_token

    token = get_access_token()
    email = ((token.claims or {}).get("email") if token else None) or ""
    email = email.lower()
    if not email or email.split("@")[-1] not in ALLOWED_DOMAINS:
        raise ToolError(f"Access denied: '{email or 'unknown'}' is not in an allowed domain.")
    return email


def require_writer(user: str, customer_id: str | None = None) -> None:
    if READ_ONLY:
        raise ToolError("This server runs in READ_ONLY mode; changes are disabled.")
    if REMOTE and WRITE_EMAILS and user not in WRITE_EMAILS:
        raise ToolError(f"{user} has read-only access. Ask an admin to add you to WRITE_EMAILS.")
    if customer_id and WRITE_CUSTOMERS and customer_id not in WRITE_CUSTOMERS:
        raise ToolError(f"Account {customer_id} is not in WRITE_CUSTOMERS; changes there are disabled.")


# --------------------------------------------------------------------------
# Google Ads client helpers
# --------------------------------------------------------------------------

_client_lock = threading.Lock()
_clients: dict[str, GoogleAdsClient] = {}


def ads_client(login_customer_id: str | None = None) -> GoogleAdsClient:
    login = login_customer_id or MCC_ID
    with _client_lock:
        if login not in _clients:
            creds, _ = google.auth.default(scopes=[ADS_SCOPE])
            args: dict[str, Any] = {"credentials": creds, "use_proto_plus": True, "login_customer_id": login}
            if DEVELOPER_TOKEN:
                args["developer_token"] = DEVELOPER_TOKEN
            _clients[login] = GoogleAdsClient(**args)
        return _clients[login]


def ads_error(ex: GoogleAdsException) -> ToolError:
    parts = []
    for e in ex.failure.errors:
        loc = ".".join(
            f"{el.field_name}[{el.index}]" if "index" in el else el.field_name
            for el in e.location.field_path_elements
        ) if e.location else ""
        code_pb = e.error_code._pb
        kind = code_pb.WhichOneof("error_code")
        code = ""
        if kind:
            fd = code_pb.DESCRIPTOR.fields_by_name[kind]
            code = f"{kind}={fd.enum_type.values_by_number[getattr(code_pb, kind)].name}"
        parts.append(f"- {e.message}" + (f" (at {loc})" if loc else "") + (f" [{code}]" if code else ""))
    return ToolError(f"Google Ads API error (request {ex.request_id}):\n" + "\n".join(parts))


def to_dict(msg: Any) -> Any:
    pb = getattr(msg, "_pb", msg)
    return json_format.MessageToDict(pb, preserving_proto_field_name=True)


def flatten(d: Any, prefix: str = "") -> dict[str, Any]:
    out: dict[str, Any] = {}
    if isinstance(d, dict):
        for k, v in d.items():
            key = f"{prefix}.{k}" if prefix else k
            if isinstance(v, dict) and v:
                out.update(flatten(v, key))
            else:
                out[key] = v
    return out


def gaql(customer_id: str, query: str, login: str | None = None) -> list[dict[str, Any]]:
    svc = ads_client(login).get_service("GoogleAdsService")
    rows: list[dict[str, Any]] = []
    try:
        for batch in svc.search_stream(customer_id=customer_id, query=query):
            for row in batch.results:
                rows.append(flatten(to_dict(row)))
    except GoogleAdsException as ex:
        raise ads_error(ex) from ex
    return rows


# --------------------------------------------------------------------------
# Account name resolution
# --------------------------------------------------------------------------

_accounts_cache: dict[str, Any] = {"at": 0.0, "rows": []}


def accounts() -> list[dict[str, Any]]:
    if time.time() - _accounts_cache["at"] > 3600 or not _accounts_cache["rows"]:
        rows = gaql(
            MCC_ID,
            "SELECT customer_client.id, customer_client.descriptive_name, customer_client.manager, "
            "customer_client.status, customer_client.currency_code, customer_client.level "
            "FROM customer_client",
        )
        _accounts_cache.update(at=time.time(), rows=[
            {
                "id": str(r.get("customer_client.id")),
                "name": r.get("customer_client.descriptive_name", ""),
                "manager": r.get("customer_client.manager", False),
                "status": r.get("customer_client.status"),
                "currency": r.get("customer_client.currency_code"),
            }
            for r in rows
        ])
    return _accounts_cache["rows"]


def resolve_customer(customer: str | int) -> str:
    s = str(customer).strip()
    digits = re.sub(r"\D", "", s)
    if digits and re.fullmatch(r"[\d\- ]+", s):
        return digits
    accs = accounts()
    low = s.lower()
    exact = [a for a in accs if a["name"].lower() == low]
    if len(exact) == 1:
        return exact[0]["id"]
    partial = [a for a in accs if low in a["name"].lower()]
    if len(partial) == 1:
        return partial[0]["id"]
    names = ", ".join(f"{a['name']} ({a['id']})" for a in (partial or accs))
    raise ToolError(f"Account '{s}' is {'ambiguous' if partial else 'unknown'}. Candidates: {names}")


# --------------------------------------------------------------------------
# Pending changes + audit
# --------------------------------------------------------------------------

_pending_lock = threading.Lock()
_pending: dict[str, dict[str, Any]] = {}


def _store_pending(kind: str, user: str, payload: dict[str, Any], summary: Any) -> str:
    change_id = "chg_" + secrets.token_urlsafe(9)
    now = time.time()
    with _pending_lock:
        for k in [k for k, v in _pending.items() if v["expires"] < now]:
            _pending.pop(k, None)
        _pending[change_id] = {"kind": kind, "user": user, "payload": payload, "summary": summary,
                               "expires": now + CHANGE_TTL_SECONDS}
    return change_id


def _audit(event: dict[str, Any]) -> None:
    event = {"ts": dt.datetime.now(dt.timezone.utc).isoformat(), **event}
    line = json.dumps(event, default=str, ensure_ascii=False)
    audit_log.info(line)
    if REMOTE:
        # Structured log line for Cloud Logging.
        print(json.dumps({"severity": "NOTICE", "message": "google_ads_change", "audit": event},
                         default=str, ensure_ascii=False), flush=True)
    if AUDIT_LOG_FILE:
        with open(AUDIT_LOG_FILE, "a", encoding="utf-8") as f:
            f.write(line + "\n")


# --------------------------------------------------------------------------
# Read tools
# --------------------------------------------------------------------------


@mcp.tool(annotations=READ_TOOL)
def list_accounts() -> list[dict[str, Any]]:
    """Lists all Google Ads accounts under the configured manager account (MCC) with name and ID.

    Any tool parameter called `customer` accepts either the account name
    (case-insensitive; unique substrings work) or the ID.
    """
    current_user()
    return accounts()


@mcp.tool(annotations=READ_TOOL)
def search(customer: str, query: str, limit: int = 1000) -> dict[str, Any]:
    """Runs a GAQL query (full Google Ads Query Language) and returns rows as flat dicts.

    Example: SELECT campaign.id, campaign.name, metrics.cost_micros FROM campaign
             WHERE segments.date DURING LAST_7_DAYS ORDER BY metrics.cost_micros DESC
    Money fields are in micros (divide by 1,000,000). Use get_resource_metadata
    to look up valid fields instead of guessing. Returns at most `limit` rows.
    """
    current_user()
    cid = resolve_customer(customer)
    rows = gaql(cid, query)
    return {"customer_id": cid, "row_count": len(rows), "truncated": len(rows) > limit, "rows": rows[:limit]}


@mcp.tool(annotations=READ_TOOL)
def get_resource_metadata(resource: str) -> dict[str, Any]:
    """Returns the fields of a resource (e.g. 'campaign', 'ad_group_criterion') with
    selectable/filterable/sortable flags, data types and enum values, plus the
    metrics and segments that can be selected with it."""
    current_user()
    svc = ads_client().get_service("GoogleAdsFieldService")
    if not re.fullmatch(r"[a-z_]+", resource):
        raise ToolError("resource must be a snake_case resource name like 'campaign'.")
    cols = "SELECT name, selectable, filterable, sortable, data_type, enum_values, is_repeated, selectable_with "
    try:
        res = list(svc.search_google_ads_fields(query=cols + f"WHERE name = '{resource}'"))
        res += list(svc.search_google_ads_fields(query=cols + f"WHERE name LIKE '{resource}.%'"))
    except GoogleAdsException as ex:
        raise ads_error(ex) from ex
    if not res:
        raise ToolError(f"Unknown resource '{resource}'.")
    fields, compatible = [], []
    for f in res:
        if f.name == resource:
            compatible = [n for n in f.selectable_with if n.startswith(("metrics.", "segments."))]
            continue
        fields.append({"name": f.name, "type": f.data_type.name, "select": f.selectable, "filter": f.filterable,
                       "sort": f.sortable, "repeated": f.is_repeated,
                       **({"enum": list(f.enum_values)} if f.enum_values else {})})
    return {"resource": resource, "fields": fields, "compatible_metrics_and_segments": compatible}


# --------------------------------------------------------------------------
# Write: preview tools
# --------------------------------------------------------------------------

_OP_KEY = re.compile(r"^(?P<res>[a-z_]+?)_operation$")
# Used to keep user-supplied values out of GAQL string building.
_RESOURCE_NAME = re.compile(r"customers/\d+/[A-Za-z]+/[\w~\-]+")
_FIELD_PATH = re.compile(r"[a-z_]+(\.[a-z_]+)*")


def _camel_to_snake(name: str) -> str:
    return re.sub(r"(?<!^)(?=[A-Z])", "_", name).lower()


def _parse_mutate_operations(client: GoogleAdsClient, operations: list[dict[str, Any]]) -> list[Any]:
    parsed = []
    for i, op in enumerate(operations):
        if not isinstance(op, dict) or len(op) != 1:
            raise ToolError(f"Operation #{i} must be an object with exactly one key like 'campaign_operation'.")
        key = _camel_to_snake(next(iter(op)))
        body = dict(next(iter(op.values())))
        mo = client.get_type("MutateOperation")
        try:
            json_format.ParseDict({key: body}, mo._pb)
        except json_format.ParseError as ex:
            raise ToolError(f"Operation #{i} is invalid: {ex}") from ex
        sub = getattr(mo, key)
        # Auto-fill update_mask for updates if the caller did not set one.
        if "update" in sub and not sub.update_mask.paths:
            mask = protobuf_helpers.field_mask(None, sub.update._pb)
            # resource_name identifies the object; it is not a field being changed.
            sub.update_mask.paths.extend(p for p in mask.paths if p != "resource_name")
        parsed.append(mo)
    return parsed


def _mutate(client: GoogleAdsClient, customer_id: str, ops: list[Any], partial_failure: bool, validate_only: bool):
    req = client.get_type("MutateGoogleAdsRequest")
    req.customer_id = customer_id
    req.mutate_operations.extend(ops)
    req.partial_failure = partial_failure
    req.validate_only = validate_only
    return client.get_service("GoogleAdsService").mutate(request=req)


# Fields shown for an object that is about to be removed; tried in order until GAQL accepts them.
_SNAPSHOT_FIELDS = (("name", "status"), ("keyword.text", "keyword.match_type", "status"), ("status",),
                    ("resource_name",))


def _snapshot(customer_id: str, res: str, rn: str) -> dict[str, Any] | None:
    """Identifying fields (name/status where the resource has them) of an object before it is removed."""
    last_error: Exception | None = None
    for fields in _SNAPSHOT_FIELDS:
        try:
            rows = gaql(customer_id, f"SELECT {', '.join(f'{res}.{f}' for f in fields)} "
                                     f"FROM {res} WHERE {res}.resource_name = '{rn}'")
        except Exception as ex:  # field not selectable on this resource: try fewer fields
            last_error = ex
            continue
        if not rows:
            return None  # does not exist (or already removed)
        snap = {k.removeprefix(res + "."): v for k, v in rows[0].items()
                if k != f"{res}.resource_name" and v not in (None, "")}
        return snap or {"exists": True}
    raise ValueError(f"could not read object before removal: {last_error}")


def _before_state(customer_id: str, parsed: list[Any]) -> list[dict[str, Any]]:
    """Best effort: current values of every field an update touches, and names of removed objects."""
    out = []
    for i, mo in enumerate(parsed):
        key = mo._pb.WhichOneof("operation")
        res = _OP_KEY.match(key).group("res") if _OP_KEY.match(key) else None
        sub = getattr(mo, key)
        which = sub._pb.WhichOneof("operation")
        entry: dict[str, Any] = {"index": i, "type": key, "action": which}
        try:
            if which == "update" and res:
                rn = sub.update.resource_name
                paths = [p for p in sub.update_mask.paths if p != "resource_name"]
                entry["resource_name"] = rn
                fields = ", ".join(f"{res}.{p}" for p in paths)
                if not _RESOURCE_NAME.fullmatch(rn) or not all(_FIELD_PATH.fullmatch(x) for x in paths):
                    raise ValueError("unexpected resource name or field path; before-state skipped")
                rows = gaql(customer_id, f"SELECT {fields} FROM {res} WHERE {res}.resource_name = '{rn}'")
                entry["before"] = {k.removeprefix(res + "."): v for k, v in (rows[0] if rows else {}).items()
                                   if k.removeprefix(res + ".") in paths}
                entry["after"] = {k: v for k, v in flatten(to_dict(sub.update)).items() if k in paths}
            elif which == "remove":
                entry["resource_name"] = sub.remove
                entry["after"] = "REMOVED"
                if not res or not _RESOURCE_NAME.fullmatch(sub.remove):
                    raise ValueError("unexpected resource name; before-state skipped")
                entry["before"] = _snapshot(customer_id, res, sub.remove)
            elif which == "create":
                entry["before"] = None
                entry["after"] = to_dict(sub.create)
        except Exception as ex:  # before-state is informational only
            entry["before_error"] = str(ex)[:300]
        out.append(entry)
    return out


_BUDGET_AMOUNT_FIELDS = ("amount_micros", "total_amount_micros")


def _current_budget_amounts(customer_id: str, resource_name: str) -> dict[str, int]:
    if not _RESOURCE_NAME.fullmatch(resource_name):
        raise ToolError(f"Unexpected budget resource name '{resource_name}'.")
    rows = gaql(customer_id, "SELECT campaign_budget.amount_micros, campaign_budget.total_amount_micros "
                             f"FROM campaign_budget WHERE campaign_budget.resource_name = '{resource_name}'")
    if not rows:
        raise ToolError(f"Budget {resource_name} not found; cannot check budget guardrails.")
    return {f: int(rows[0].get(f"campaign_budget.{f}", 0) or 0) for f in _BUDGET_AMOUNT_FIELDS}


def _check_budget_caps(customer_id: str, parsed: list[Any]) -> None:
    """Enforces MAX_BUDGET_MICROS / MAX_BUDGET_INCREASE_PCT. Fails closed if the current value is unknown."""
    if MAX_BUDGET_MICROS is None and MAX_BUDGET_INCREASE_PCT is None:
        return
    for i, mo in enumerate(parsed):
        if mo._pb.WhichOneof("operation") != "campaign_budget_operation":
            continue
        op = mo.campaign_budget_operation
        action = op._pb.WhichOneof("operation")
        if action == "create":
            new = {f: int(getattr(op.create, f) or 0) for f in _BUDGET_AMOUNT_FIELDS}
            old = None
        elif action == "update":
            touched = [f for f in _BUDGET_AMOUNT_FIELDS if f in op.update_mask.paths]
            if not touched:
                continue
            new = {f: int(getattr(op.update, f) or 0) for f in touched}
            old = _current_budget_amounts(customer_id, op.update.resource_name)
        else:
            continue
        for field, value in new.items():
            if MAX_BUDGET_MICROS is not None and value > MAX_BUDGET_MICROS:
                raise ToolError(f"Operation #{i}: {field}={value} exceeds MAX_BUDGET_MICROS={MAX_BUDGET_MICROS}.")
            if MAX_BUDGET_INCREASE_PCT is not None and old is not None:
                before = old.get(field, 0)
                if before > 0 and value > before * (1 + MAX_BUDGET_INCREASE_PCT / 100):
                    pct = (value / before - 1) * 100
                    raise ToolError(f"Operation #{i}: {field} would rise {pct:.0f}% ({before} -> {value}); "
                                    f"MAX_BUDGET_INCREASE_PCT is {MAX_BUDGET_INCREASE_PCT:g}%.")
                if before == 0 and value > 0 and MAX_BUDGET_MICROS is None:
                    raise ToolError(f"Operation #{i}: {field} goes from 0 to {value}; set MAX_BUDGET_MICROS "
                                    "to allow budgets that start from zero.")


@mcp.tool(annotations=PREVIEW)
def preview_mutate(customer: str, operations: list[dict[str, Any]], partial_failure: bool = False) -> dict[str, Any]:
    """Validates any change(s) via GoogleAdsService.Mutate WITHOUT applying them.

    Covers every mutable resource of the Google Ads API (campaigns, budgets, ad
    groups, ads, keywords, negatives, assets, audiences, bidding strategies,
    conversion actions, labels, experiments, ...). `operations` is a list of
    MutateOperation objects in API JSON form (snake_case or camelCase), e.g.:

      [{"campaign_operation": {"update": {"resource_name": "customers/1234567890/campaigns/123",
                                          "status": "PAUSED"}}}]
      [{"campaign_budget_operation": {"update": {"resource_name": "customers/.../campaignBudgets/456",
                                                 "amount_micros": 50000000}}}]
      [{"ad_group_criterion_operation": {"create": {"ad_group": "customers/.../adGroups/789",
            "status": "ENABLED", "keyword": {"text": "running shoes", "match_type": "PHRASE"}}}}]

    update_mask is filled automatically from the fields you set. Temporary IDs
    (negative numbers, e.g. customers/X/campaignBudgets/-1) link creates within
    one request. Returns a change_id, Google's validation result and the
    current values of all fields that would change. Show this to the user and
    call execute_change(change_id) only after they explicitly approve.
    """
    user = current_user()
    cid = resolve_customer(customer)
    require_writer(user, cid)
    client = ads_client()
    parsed = _parse_mutate_operations(client, operations)
    _check_budget_caps(cid, parsed)
    try:
        _mutate(client, cid, parsed, partial_failure, validate_only=True)
    except GoogleAdsException as ex:
        raise ads_error(ex) from ex
    summary = _before_state(cid, parsed)
    payload = {"customer_id": cid, "operations": [to_dict(m) for m in parsed], "partial_failure": partial_failure}
    change_id = _store_pending("mutate", user, payload, summary)
    _audit({"event": "preview", "change_id": change_id, "user": user, "kind": "mutate", **payload})
    return {"change_id": change_id, "validated_by_google": True, "customer_id": cid,
            "expires_in_minutes": CHANGE_TTL_SECONDS // 60, "changes": summary}


_READ_METHOD = re.compile(r"^(generate|get|list|search|suggest)_")


def _service_call(service: str, method: str, request: dict[str, Any], cid: str | None, validate_only: bool):
    client = ads_client()
    try:
        svc = client.get_service(service)
    except (ValueError, AttributeError) as ex:
        raise ToolError(f"Unknown service '{service}': {ex}") from ex
    fn = getattr(svc, method, None)
    if fn is None or method.startswith("_"):
        raise ToolError(f"{service} has no method '{method}'.")
    req_type = "".join(p.capitalize() for p in method.split("_")) + "Request"
    try:
        req = client.get_type(req_type)
    except (ValueError, AttributeError) as ex:
        raise ToolError(f"Could not resolve request type {req_type}: {ex}") from ex
    body = dict(request)
    fields = {f.name for f in req._pb.DESCRIPTOR.fields}
    if cid and "customer_id" in fields and "customer_id" not in body:
        body["customer_id"] = cid
    if validate_only:
        if "validate_only" not in fields:
            raise ToolError(f"{service}.{method} has no validate_only option; it cannot be previewed safely.")
        body["validate_only"] = True
    try:
        json_format.ParseDict(body, req._pb)
        resp = fn(request=req)
    except json_format.ParseError as ex:
        raise ToolError(f"Invalid request for {req_type}: {ex}") from ex
    except GoogleAdsException as ex:
        raise ads_error(ex) from ex
    if hasattr(resp, "__iter__") and not hasattr(resp, "_pb"):
        items = []
        for n, item in enumerate(resp):
            if n >= 2000:
                break
            items.append(to_dict(item))
        return {"results": items}
    return to_dict(resp)


@mcp.tool(annotations=READ_TOOL)
def call_service(service: str, method: str, request: dict[str, Any], customer: str | None = None) -> Any:
    """Calls any read-type Google Ads API service method not covered by `search`,
    e.g. KeywordPlanIdeaService.generate_keyword_ideas, KeywordPlanIdeaService.
    generate_keyword_historical_metrics, ReachPlanService.generate_reach_forecast,
    RecommendationService.generate_recommendations, AudienceInsightsService.*.

    `method` is snake_case; `request` is the request message in API JSON form.
    If `customer` is given, customer_id is filled in. Methods that change data
    (upload_*, apply_*, dismiss_*, mutate_*, ...) must use preview_service_call.
    """
    current_user()
    if not _READ_METHOD.match(method):
        raise ToolError(f"'{method}' may change data. Use preview_service_call and execute_change instead.")
    return _service_call(service, method, request, resolve_customer(customer) if customer else None, False)


@mcp.tool(annotations=PREVIEW)
def preview_service_call(service: str, method: str, request: dict[str, Any], customer: str | None = None) -> dict[str, Any]:
    """Validates a data-changing call to any other Google Ads service WITHOUT applying it,
    e.g. ConversionUploadService.upload_click_conversions, ConversionAdjustmentUploadService.
    upload_conversion_adjustments, RecommendationService.apply_recommendation /
    dismiss_recommendation, CampaignService.mutate_campaigns, ExperimentService.*.

    The call is sent once with validate_only=true. Returns a change_id; run it with
    execute_change(change_id) only after the user approved.
    """
    user = current_user()
    if (MAX_BUDGET_MICROS or MAX_BUDGET_INCREASE_PCT) and "budget" in (service + method).lower():
        raise ToolError("Budget guardrails are active: change budgets with preview_mutate so the caps can be checked.")
    cid = resolve_customer(customer) if customer else None
    if WRITE_CUSTOMERS and not cid:
        raise ToolError("WRITE_CUSTOMERS is set: pass `customer` so the target account can be checked.")
    require_writer(user, cid)
    result = _service_call(service, method, request, cid, validate_only=True)
    payload = {"service": service, "method": method, "request": request, "customer_id": cid}
    summary = {"call": f"{service}.{method}", "customer_id": cid, "request": request, "validation_response": result}
    change_id = _store_pending("service_call", user, payload, summary)
    _audit({"event": "preview", "change_id": change_id, "user": user, "kind": "service_call", **payload})
    return {"change_id": change_id, "validated_by_google": True, "expires_in_minutes": CHANGE_TTL_SECONDS // 60,
            "summary": summary}


def _check_public_https_url(url: str) -> None:
    """Blocks SSRF: only https URLs whose host resolves exclusively to public IP addresses."""
    import ipaddress
    import socket
    from urllib.parse import urlparse

    u = urlparse(url)
    if u.scheme != "https" or not u.hostname:
        raise ToolError("Only https:// image URLs are allowed.")
    try:
        addrs = {ai[4][0] for ai in socket.getaddrinfo(u.hostname, u.port or 443)}
    except socket.gaierror as ex:
        raise ToolError(f"Cannot resolve {u.hostname}: {ex}") from ex
    for a in addrs:
        ip = ipaddress.ip_address(a.split("%")[0])
        if not ip.is_global:
            raise ToolError(f"{u.hostname} resolves to a non-public address; refusing to fetch.")


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):  # redirects could bypass the public-URL check
        raise ToolError("Image URL redirects are not allowed; use the final URL.")


@mcp.tool(annotations=PREVIEW)
def preview_image_asset(customer: str, image_url: str, name: str) -> dict[str, Any]:
    """Downloads an image from a public URL and validates creating it as an image asset
    (WITHOUT creating it). Use execute_change(change_id) after approval. Link the
    resulting asset to campaigns/ad groups afterwards with preview_mutate."""
    user = current_user()
    cid = resolve_customer(customer)
    require_writer(user, cid)
    _check_public_https_url(image_url)
    req = urllib.request.Request(image_url, headers={"User-Agent": "google-ads-mcp-guardrails"})
    with urllib.request.build_opener(_NoRedirect).open(req, timeout=30) as r:
        data = r.read(5 * 1024 * 1024 + 1)
    if len(data) > 5 * 1024 * 1024:
        raise ToolError("Image is larger than 5 MB (Google Ads limit).")
    op = {"asset_operation": {"create": {"name": name, "type_": "IMAGE",
                                         "image_asset": {"data": base64.b64encode(data).decode()}}}}
    client = ads_client()
    parsed = _parse_mutate_operations(client, [op])
    try:
        _mutate(client, cid, parsed, False, validate_only=True)
    except GoogleAdsException as ex:
        raise ads_error(ex) from ex
    payload = {"customer_id": cid, "operations": [to_dict(m) for m in parsed], "partial_failure": False}
    summary = [{"type": "asset_operation", "action": "create", "name": name, "source": image_url, "bytes": len(data)}]
    change_id = _store_pending("mutate", user, payload, summary)
    _audit({"event": "preview", "change_id": change_id, "user": user, "kind": "image_asset",
            "customer_id": cid, "name": name, "source": image_url})
    return {"change_id": change_id, "validated_by_google": True, "changes": summary}


# --------------------------------------------------------------------------
# Write: execute
# --------------------------------------------------------------------------


@mcp.tool(annotations=WRITE)
def execute_change(change_id: str) -> dict[str, Any]:
    """Applies a previously previewed change to the LIVE Google Ads account.

    Only call this after the user has seen the preview and explicitly approved
    this exact change_id. The change runs exactly as previewed; it cannot be
    modified here. Changes expire after the preview TTL (default 30 minutes).
    """
    user = current_user()
    require_writer(user)
    with _pending_lock:
        pending = _pending.get(change_id)
        if not pending or pending["expires"] < time.time():
            _pending.pop(change_id, None)
            raise ToolError(f"Unknown or expired change_id '{change_id}'. Create a new preview.")
        if pending["user"] != user:
            raise ToolError("This change was previewed by another user and can only be executed by them.")
        _pending.pop(change_id)

    p = pending["payload"]
    require_writer(user, p.get("customer_id"))
    try:
        if pending["kind"] == "mutate":
            client = ads_client()
            ops = []
            for d in p["operations"]:
                mo = client.get_type("MutateOperation")
                json_format.ParseDict(d, mo._pb)
                ops.append(mo)
            resp = _mutate(client, p["customer_id"], ops, p["partial_failure"], validate_only=False)
            result = to_dict(resp)
        else:
            result = _service_call(p["service"], p["method"], p["request"], p["customer_id"], validate_only=False)
    except GoogleAdsException as ex:
        err = ads_error(ex)
        _audit({"event": "execute_failed", "change_id": change_id, "user": user, "error": str(err),
                "before": pending["summary"], **p})
        raise err from ex
    except ToolError as err:
        _audit({"event": "execute_failed", "change_id": change_id, "user": user, "error": str(err),
                "before": pending["summary"], **p})
        raise

    _audit({"event": "executed", "change_id": change_id, "user": user, "before": pending["summary"],
            "result": result, **p})
    return {"change_id": change_id, "applied": True, "result": result, "changes": pending["summary"]}


@mcp.tool(annotations=READ_TOOL)
def list_pending_changes() -> list[dict[str, Any]]:
    """Lists your previewed but not yet executed changes."""
    user = current_user()
    now = time.time()
    with _pending_lock:
        return [{"change_id": k, "kind": v["kind"], "expires_in_seconds": int(v["expires"] - now),
                 "summary": v["summary"]}
                for k, v in _pending.items() if v["user"] == user and v["expires"] > now]


@mcp.tool(annotations=READ_TOOL)
def discard_change(change_id: str) -> str:
    """Discards a previewed change without applying it."""
    user = current_user()
    with _pending_lock:
        pending = _pending.get(change_id)
        if pending and pending["user"] == user:
            _pending.pop(change_id)
        else:
            pending = None
    if pending:
        _audit({"event": "discarded", "change_id": change_id, "user": user, "kind": pending["kind"],
                "customer_id": pending["payload"].get("customer_id")})
        return f"{change_id} discarded."
    raise ToolError(f"No pending change '{change_id}' for you.")


# --------------------------------------------------------------------------
# Entry point
# --------------------------------------------------------------------------


def main() -> None:
    if REMOTE:
        mcp.run(transport="streamable-http", host="0.0.0.0", port=int(os.environ.get("PORT", "8080")))
    else:
        mcp.run()


if __name__ == "__main__":
    main()
