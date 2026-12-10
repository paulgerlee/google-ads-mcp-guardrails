# Security

## Reporting a vulnerability

Please **do not** open a public issue. Use GitHub's *Report a vulnerability* (Security → Advisories) on this repository. You'll get an answer within a few days.

## Threat model

| Threat | Mitigation | Residual risk |
|---|---|---|
| Outsider reaches the server | Google login required for every MCP request; OAuth consent screen *Internal*; server-side `ALLOWED_DOMAINS` check; server refuses to start without it | A compromised Workspace account of your domain gets in |
| Insider with too many rights | `WRITE_EMAILS`, `WRITE_CUSTOMERS`, `READ_ONLY` | Without these, every domain user can change every account under the MCC |
| Model executes something the user didn't approve | Execution only by `change_id` of a stored, Google-validated preview; IDs bound to the creating user and expiring; `execute_change` annotated destructive; recommend `ask` permission in clients | A user who approves without reading. Clients that auto-approve tools (configure yours) |
| Prompt injection (e.g. instructions hidden in ad copy, landing pages or search terms the model reads) | Same as above: nothing runs without a preview + human approval | Users must read the preview, not just the model's summary of it |
| Unintended but valid change (e.g. budget × 10) | Preview shows before → after; `MAX_BUDGET_MICROS` / `MAX_BUDGET_INCREASE_PCT` refuse budgets above the limits (fail closed if the current value is unknown) | Bids and moves to a larger shared budget are not capped |
| Leaked credentials | No SA key on Cloud Run; secrets in Secret Manager; `.gitignore` blocks `*.json`, `.env`, `client_secret*` | Local mode with a key file: protect that file |
| Token theft from storage | OAuth registrations in Firestore are Fernet-encrypted with a key derived from `JWT_SIGNING_KEY` | Anyone with project-level Secret Manager access can derive it |
| SSRF via image upload | https only, host must resolve to public IPs, redirects refused, 5 MB limit | DNS rebinding between check and fetch (low impact: response only becomes an image asset) |
| GAQL injection | Resource names and field paths validated before building queries | – |
| Shared service account hides who did what in Google Ads' change history | Audit log with the user's email, before-state and result | Keep Cloud Logging retention long enough for your needs |

## Recommendations

1. Start with `READ_ONLY=true`; then enable writes with budget caps set, for a small `WRITE_EMAILS` list and a `WRITE_CUSTOMERS` allow-list.
2. Give the service account **Standard**, not **Admin**, access in Google Ads.
3. Set up a log-based alert on `jsonPayload.audit.event="executed"` if you want to be notified of every change.
4. Rotate `mcp-jwt-signing-key` if you suspect exposure (this logs everyone out).
5. Never commit `.env` or key files; the `.gitignore` covers the common names.
