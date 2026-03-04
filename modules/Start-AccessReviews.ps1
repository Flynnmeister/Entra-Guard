<#
EntraGuard Identity Security Assessment
Module: Access Governance & Reviews (Access Reviews)
CIS Controls: 5.3.2, 5.3.3
#>

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

# ----------------------- Config -----------------------
$ModuleName   = "EntraGuard_AccessReviews"
$CisControls  = "5.3.2, 5.3.3"
$ScopesNeeded = @(
  "IdentityGovernance.Read.All",
  "Directory.Read.All"
)

# Output folder (mac-friendly): $HOME/Desktop/<ModuleName>_YYYYMMDD_HHMMSS
$ts     = Get-Date -Format "yyyyMMdd_HHmmss"
$outDir = Join-Path (Join-Path $HOME "Desktop") ("{0}_{1}" -f $ModuleName, $ts)
New-Item -ItemType Directory -Path $outDir -Force | Out-Null

# ----------------------- Helpers -----------------------
$findings = New-Object System.Collections.Generic.List[object]

function Add-Finding {
  param(
    [Parameter(Mandatory)] [ValidateSet("PASS","FAIL","WARNING","INFO")] [string] $Status,
    [Parameter(Mandatory)] [string] $Control,
    [Parameter(Mandatory)] [string] $Check,
    [Parameter(Mandatory)] [string] $Details
  )

  $findings.Add([pscustomobject]@{
    Timestamp = (Get-Date).ToString("s")
    Status    = $Status
    CIS       = $Control
    Check     = $Check
    Details   = $Details
  }) | Out-Null
}

function Safe-Run {
  param(
    [Parameter(Mandatory)] [string] $Control,
    [Parameter(Mandatory)] [string] $Check,
    [Parameter(Mandatory)] [scriptblock] $Block
  )
  try {
    & $Block
  }
  catch {
    # If Graph blocks the call (403 / insufficient privileges / licensing), we still want usable output.
    Add-Finding -Status "WARNING" -Control $Control -Check $Check -Details ("Graph query failed: {0}" -f $_.Exception.Message)
    return $null
  }
}

function Write-TagLine {
  param(
    [Parameter(Mandatory)] [ValidateSet("PASS","FAIL","WARNING","INFO")] [string] $Status,
    [Parameter(Mandatory)] [string] $Text
  )
  $color = switch ($Status) {
    "PASS"    { "Green" }
    "FAIL"    { "Red" }
    "WARNING" { "Yellow" }
    default   { "Gray" }
  }
  Write-Host ("[{0}] {1}" -f $Status, $Text) -ForegroundColor $color
}

function Ensure-GraphConnection {
  # If you're already connected, keep it.
  $ctx = $null
  try { $ctx = Get-MgContext } catch { $ctx = $null }

  if ($null -ne $ctx -and $null -ne $ctx.Account) {
    return
  }

  Write-Host "[*] Connecting to Microsoft Graph..." -ForegroundColor Gray
  try {
    Connect-MgGraph -Scopes $ScopesNeeded -NoWelcome | Out-Null
  } catch {
    throw "Unable to connect to Microsoft Graph. Error: $($_.Exception.Message)"
  }
}

# ----------------------- Banner -----------------------
Write-Host "============================================================" -ForegroundColor Cyan
Write-Host "EntraGuard Identity Security Assessment" -ForegroundColor Cyan
Write-Host "Module: Access Governance & Reviews" -ForegroundColor Cyan
Write-Host "CIS Controls: $CisControls" -ForegroundColor Cyan
Write-Host "============================================================" -ForegroundColor Cyan
Write-Host ""

# ----------------------- Main -----------------------
Ensure-GraphConnection

Write-Host "[*] Fetching Access Review definitions..." -ForegroundColor Gray

$defs = Safe-Run -Control "5.3.2, 5.3.3" -Check "Access review definitions query" -Block {
  # Requires Identity Governance permissions; returns empty if none exist.
  Get-MgIdentityGovernanceAccessReviewDefinition -All
}

# Normalize: treat $null as empty array so scoring continues
if ($null -eq $defs) { $defs = @() }

# Save evidence (even if empty)
try {
  $defs | ConvertTo-Json -Depth 10 | Out-File (Join-Path $outDir "entraguard_access_review_definitions.json") -Encoding utf8
} catch {
  # JSON may fail if objects contain circular refs; fallback to CSV-like export of key fields
}

# Also export a lightweight definitions CSV (if any)
if (($defs | Measure-Object).Count -gt 0) {
  $defs |
    Select-Object Id, DisplayName, Description, Status, CreatedDateTime |
    Export-Csv (Join-Path $outDir "entraguard_access_review_definitions.csv") -NoTypeInformation
} else {
  # create an empty placeholder CSV for consistency
  @() | Export-Csv (Join-Path $outDir "entraguard_access_review_definitions.csv") -NoTypeInformation
}

# ----------------------- CIS Logic -----------------------
# Simulation expectation: reviews disabled => NO definitions => FAIL both controls.
if (($defs | Measure-Object).Count -eq 0) {
  Add-Finding -Status "FAIL" -Control "5.3.2" -Check "Access reviews for Guest Users configured" `
    -Details "No access review definitions found in tenant (simulation: reviews disabled)."

  Add-Finding -Status "FAIL" -Control "5.3.3" -Check "Access reviews for privileged roles configured" `
    -Details "No access review definitions found in tenant (simulation: reviews disabled)."
}
else {
  # Basic heuristic checks (test-scale): look for anything that appears to cover Guests and Privileged Roles.
  $guestReview = $defs | Where-Object { ($_.DisplayName -match "guest") -or ($_.Description -match "guest") } | Select-Object -First 1
  $privReview  = $defs | Where-Object { ($_.DisplayName -match "priv|admin|role") -or ($_.Description -match "priv|admin|role") } | Select-Object -First 1

  if ($null -ne $guestReview) {
    Add-Finding -Status "PASS" -Control "5.3.2" -Check "Access reviews for Guest Users configured" `
      -Details ("Found review definition: {0} ({1})" -f $guestReview.DisplayName, $guestReview.Id)
  } else {
    Add-Finding -Status "WARNING" -Control "5.3.2" -Check "Access reviews for Guest Users configured" `
      -Details "Access review definitions exist, but none clearly indicate Guest scope by name/description (heuristic check)."
  }

  if ($null -ne $privReview) {
    Add-Finding -Status "PASS" -Control "5.3.3" -Check "Access reviews for privileged roles configured" `
      -Details ("Found review definition: {0} ({1})" -f $privReview.DisplayName, $privReview.Id)
  } else {
    Add-Finding -Status "WARNING" -Control "5.3.3" -Check "Access reviews for privileged roles configured" `
      -Details "Access review definitions exist, but none clearly indicate Privileged Roles/Admin scope by name/description (heuristic check)."
  }
}

# ----------------------- Scoring -----------------------
$pass = @($findings | Where-Object { $_.Status -eq "PASS" }).Count
$fail = @($findings | Where-Object { $_.Status -eq "FAIL" }).Count
$warn = @($findings | Where-Object { $_.Status -eq "WARNING" }).Count

$totalControls = $pass + $fail + $warn
$compliance = if ($totalControls -gt 0) { [math]::Round(($pass / $totalControls) * 100) } else { 0 }
$risk = if ($fail -gt 0) { "HIGH" } elseif ($warn -gt 0) { "MEDIUM" } else { "LOW" }

# ----------------------- Export Findings -----------------------
$findingsPath = Join-Path $outDir "entraguard_access_reviews_findings.csv"
$findings | Export-Csv $findingsPath -NoTypeInformation

# ----------------------- Output Summary (colored) -----------------------
Write-Host ""
Write-Host "---------------- EntraGuard Assessment Summary ----------------" -ForegroundColor Cyan

foreach ($f in $findings) {
  Write-TagLine -Status $f.Status -Text ("{0} – {1}" -f $f.CIS, $f.Check)
}

Write-Host ""
Write-Host ("Results: {0} Pass | {1} Fail | {2} Warning" -f $pass, $fail, $warn) -ForegroundColor Cyan
Write-Host "CIS Compliance: $compliance%" -ForegroundColor Green
Write-Host "Risk Rating: $risk" -ForegroundColor Yellow
Write-Host ""

Write-Host "[+] Evidence folder: $outDir" -ForegroundColor Green
Write-Host "[+] Findings saved:  $findingsPath" -ForegroundColor Green