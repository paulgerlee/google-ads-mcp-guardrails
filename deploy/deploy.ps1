# Deploys google-ads-mcp-guardrails to Cloud Run (Windows PowerShell). Safe to re-run.
#
# Example:
#   powershell -ExecutionPolicy Bypass -File deploy\deploy.ps1 `
#     -Project my-project -ServiceAccount ads-mcp@my-project.iam.gserviceaccount.com `
#     -MccId 1234567890 -AllowedDomains example.com
#
# On the first run you are asked (hidden input) for the OAuth client ID and secret
# from README step 4; they go straight into Secret Manager.

param(
    [Parameter(Mandatory = $true)][string]$Project,
    [Parameter(Mandatory = $true)][string]$ServiceAccount,
    [Parameter(Mandatory = $true)][string]$MccId,
    [Parameter(Mandatory = $true)][string]$AllowedDomains,
    [string]$Region = "europe-west3",
    [string]$Service = "google-ads-mcp-guardrails",
    [string]$WriteEmails = "",
    [string]$WriteCustomers = "",
    [string]$MaxBudgetMicros = "",
    [string]$MaxBudgetIncreasePct = "",
    [switch]$ReadOnly
)

# "Continue", not "Stop": Windows PowerShell 5.1 turns any stderr line of a native
# program into a terminating error under "Stop", even when redirected to $null
# (e.g. the expected NOT_FOUND of "gcloud secrets describe"). Real gcloud failures
# are caught via $LASTEXITCODE in Invoke-Gcloud.
$ErrorActionPreference = "Continue"
Set-Location (Split-Path $PSScriptRoot -Parent)

function Invoke-Gcloud { & gcloud @args --project $Project --quiet; if ($LASTEXITCODE -ne 0) { throw "gcloud $($args -join ' ') failed" } }

Write-Host "== Enable APIs"
Invoke-Gcloud services enable run.googleapis.com cloudbuild.googleapis.com artifactregistry.googleapis.com `
    secretmanager.googleapis.com firestore.googleapis.com googleads.googleapis.com

Write-Host "== Firestore (stores OAuth client registrations, encrypted)"
$db = & gcloud firestore databases list --project $Project --format="value(name)" 2>$null
if (-not ($db -match "\(default\)")) {
    Invoke-Gcloud firestore databases create --location=$Region --type=firestore-native
}

Write-Host "== Secrets"
function Set-SecretIfMissing([string]$Name, [scriptblock]$Value) {
    & gcloud secrets describe $Name --project $Project *> $null
    if ($LASTEXITCODE -eq 0) { return }
    $tmp = New-TemporaryFile
    try {
        [IO.File]::WriteAllText($tmp.FullName, (& $Value))
        Invoke-Gcloud secrets create $Name --replication-policy=automatic --data-file=$($tmp.FullName)
    } finally { Remove-Item $tmp -Force }
}
Set-SecretIfMissing "oauth-client-id" { Read-Host "OAuth client ID" }
Set-SecretIfMissing "oauth-client-secret" { $s = Read-Host "OAuth client secret" -AsSecureString; [Net.NetworkCredential]::new("", $s).Password }
Set-SecretIfMissing "mcp-jwt-signing-key" { $b = New-Object byte[] 48; [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($b); [Convert]::ToBase64String($b) }

Write-Host "== IAM: runtime service account (least privilege)"
foreach ($role in "roles/datastore.user", "roles/secretmanager.secretAccessor", "roles/logging.logWriter") {
    Invoke-Gcloud projects add-iam-policy-binding $Project --member "serviceAccount:$ServiceAccount" --role $role --condition=None | Out-Null
}

$number = & gcloud projects describe $Project --format="value(projectNumber)"
Write-Host "== IAM: Cloud Build (projects created after 2024 give the build account no roles)"
Invoke-Gcloud projects add-iam-policy-binding $Project --member "serviceAccount:$number-compute@developer.gserviceaccount.com" `
    --role roles/run.builder --condition=None | Out-Null

$baseUrl = "https://$Service-$number.$Region.run.app"
$vars = @(
    "BASE_URL=$baseUrl", "GOOGLE_CLOUD_PROJECT=$Project", "GOOGLE_ADS_LOGIN_CUSTOMER_ID=$MccId",
    "FIRESTORE_PROJECT=$Project", "FIRESTORE_DATABASE=(default)", "ALLOWED_DOMAINS=$AllowedDomains"
)
if ($WriteEmails) { $vars += "WRITE_EMAILS=$WriteEmails" }
if ($WriteCustomers) { $vars += "WRITE_CUSTOMERS=$WriteCustomers" }
if ($ReadOnly) { $vars += "READ_ONLY=true" }
if ($MaxBudgetMicros) { $vars += "MAX_BUDGET_MICROS=$MaxBudgetMicros" }
if ($MaxBudgetIncreasePct) { $vars += "MAX_BUDGET_INCREASE_PCT=$MaxBudgetIncreasePct" }
# "^|^" switches gcloud's list separator to "|" so values may contain commas.
$envVars = "^|^" + ($vars -join "|")

Write-Host "== Deploy to $baseUrl"
# --no-invoker-iam-check: the app authenticates users itself (Google login + domain check).
# It also works where the org policy "Domain restricted sharing" forbids allUsers.
Invoke-Gcloud run deploy $Service --source . --region $Region `
    --service-account $ServiceAccount `
    --no-invoker-iam-check `
    --min-instances 0 --max-instances 1 --concurrency 40 --memory 512Mi --timeout 300 `
    --set-env-vars $envVars `
    --set-secrets "OAUTH_CLIENT_ID=oauth-client-id:latest,OAUTH_CLIENT_SECRET=oauth-client-secret:latest,JWT_SIGNING_KEY=mcp-jwt-signing-key:latest"

Write-Host ""
Write-Host "MCP URL:       $baseUrl/mcp"
Write-Host "Redirect URI:  $baseUrl/auth/callback   (must be listed in the OAuth client)"
