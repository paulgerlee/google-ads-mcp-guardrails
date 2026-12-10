#!/usr/bin/env bash
# Deploys google-ads-mcp-guardrails to Cloud Run. Safe to re-run (idempotent).
#
# Required environment variables:
#   PROJECT_ID        Google Cloud project ID
#   SERVICE_ACCOUNT   Email of the service account that has access to your Google Ads MCC
#   MCC_ID            Your Google Ads manager account ID (digits only)
#   ALLOWED_DOMAINS   Comma-separated Google Workspace domains allowed to log in, e.g. "example.com"
# Optional:
#   REGION (default europe-west3), SERVICE (default google-ads-mcp-guardrails),
#   WRITE_EMAILS, WRITE_CUSTOMERS, READ_ONLY=true, MAX_BUDGET_MICROS, MAX_BUDGET_INCREASE_PCT
#
# Before the first run, create the OAuth client (README, step 4) and store it:
#   printf '%s' 'CLIENT_ID'     | gcloud secrets create oauth-client-id     --data-file=- --project "$PROJECT_ID"
#   printf '%s' 'CLIENT_SECRET' | gcloud secrets create oauth-client-secret --data-file=- --project "$PROJECT_ID"
set -euo pipefail

: "${PROJECT_ID:?set PROJECT_ID}"
: "${SERVICE_ACCOUNT:?set SERVICE_ACCOUNT}"
: "${MCC_ID:?set MCC_ID}"
: "${ALLOWED_DOMAINS:?set ALLOWED_DOMAINS}"
REGION="${REGION:-europe-west3}"
SERVICE="${SERVICE:-google-ads-mcp-guardrails}"
cd "$(dirname "$0")/.."
g() { gcloud "$@" --project "$PROJECT_ID" --quiet; }

echo "== Enable APIs"
g services enable run.googleapis.com cloudbuild.googleapis.com artifactregistry.googleapis.com \
  secretmanager.googleapis.com firestore.googleapis.com googleads.googleapis.com

echo "== Firestore (stores OAuth client registrations, encrypted)"
if ! gcloud firestore databases list --project "$PROJECT_ID" --format="value(name)" 2>/dev/null | grep -q "(default)"; then
  g firestore databases create --location="$REGION" --type=firestore-native
fi

echo "== Secrets"
for s in oauth-client-id oauth-client-secret; do
  gcloud secrets describe "$s" --project "$PROJECT_ID" >/dev/null 2>&1 \
    || { echo "Secret '$s' missing. Create it first (see header of this script)."; exit 1; }
done
if ! gcloud secrets describe mcp-jwt-signing-key --project "$PROJECT_ID" >/dev/null 2>&1; then
  head -c 48 /dev/urandom | base64 | tr -d '\n' | g secrets create mcp-jwt-signing-key --replication-policy=automatic --data-file=-
fi

echo "== IAM: runtime service account (least privilege)"
for role in roles/datastore.user roles/secretmanager.secretAccessor roles/logging.logWriter; do
  g projects add-iam-policy-binding "$PROJECT_ID" --member "serviceAccount:$SERVICE_ACCOUNT" --role "$role" --condition=None >/dev/null
done

NUMBER=$(gcloud projects describe "$PROJECT_ID" --format="value(projectNumber)")
echo "== IAM: Cloud Build (projects created after 2024 give the build account no roles)"
g projects add-iam-policy-binding "$PROJECT_ID" --member "serviceAccount:${NUMBER}-compute@developer.gserviceaccount.com" \
  --role roles/run.builder --condition=None >/dev/null

BASE_URL="https://${SERVICE}-${NUMBER}.${REGION}.run.app"
VARS="BASE_URL=$BASE_URL|GOOGLE_CLOUD_PROJECT=$PROJECT_ID|GOOGLE_ADS_LOGIN_CUSTOMER_ID=$MCC_ID"
VARS+="|FIRESTORE_PROJECT=$PROJECT_ID|FIRESTORE_DATABASE=(default)|ALLOWED_DOMAINS=$ALLOWED_DOMAINS"
[[ -n "${WRITE_EMAILS:-}" ]] && VARS+="|WRITE_EMAILS=$WRITE_EMAILS"
[[ -n "${WRITE_CUSTOMERS:-}" ]] && VARS+="|WRITE_CUSTOMERS=$WRITE_CUSTOMERS"
[[ -n "${READ_ONLY:-}" ]] && VARS+="|READ_ONLY=$READ_ONLY"
[[ -n "${MAX_BUDGET_MICROS:-}" ]] && VARS+="|MAX_BUDGET_MICROS=$MAX_BUDGET_MICROS"
[[ -n "${MAX_BUDGET_INCREASE_PCT:-}" ]] && VARS+="|MAX_BUDGET_INCREASE_PCT=$MAX_BUDGET_INCREASE_PCT"

echo "== Deploy to $BASE_URL"
# --no-invoker-iam-check: the app authenticates users itself (Google login + domain check).
# It also works where the org policy "Domain restricted sharing" forbids allUsers.
g run deploy "$SERVICE" --source . --region "$REGION" \
  --service-account "$SERVICE_ACCOUNT" \
  --no-invoker-iam-check \
  --min-instances 0 --max-instances 1 --concurrency 40 --memory 512Mi --timeout 300 \
  --set-env-vars "^|^$VARS" \
  --set-secrets "OAUTH_CLIENT_ID=oauth-client-id:latest,OAUTH_CLIENT_SECRET=oauth-client-secret:latest,JWT_SIGNING_KEY=mcp-jwt-signing-key:latest"

echo
echo "MCP URL:       $BASE_URL/mcp"
echo "Redirect URI:  $BASE_URL/auth/callback   (must be listed in the OAuth client)"
