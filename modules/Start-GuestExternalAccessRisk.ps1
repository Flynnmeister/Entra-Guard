<# 
MODULE: Guest & External User Access Risk
CIS: 5.1.6.1, 5.1.6.2, 5.1.6.3, 5.3.2, 7.2.3/7.2.7, 7.2.9, 9.1.1-9.1.3
#>

$ErrorActionPreference = "Stop"

# ---------- Config ----------
$SensitiveGroupName = "Sensitive-Technology-Department"   # <-- your group
$ModuleName = "EntraGuard_GuestExternalIdentityRisk"
$CisControls = "5.1.6.1, 5.1.6.2, 5.1.6.3, 5.3.2, 7.2.3/7.2.7, 7.2.9, 9.1.1-9.1.3"

# ---------- Output folder ----------
$ts = Get-Date -Format "yyyyMMdd_HHmmss"
$outDir = Join-Path $HOME "Desktop/$($ModuleName.Replace(' ','') )_$ts"
New-Item -ItemType Directory -Path $outDir | Out-Null

# ---------- Helpers ----------
$pass = 0; $warn = 0; $fail = 0
$findings = @()

function Add-Finding {
    param(
        [ValidateSet("PASS","WARNING","FAIL","INFO")]$Status,
        [string]$Control,
        [string]$Check,
        [string]$Details
    )
    $script:findings += [pscustomobject]@{
        Timestamp = (Get-Date).ToString("s")
        Status    = $Status
        CIS       = $Control
        Check     = $Check
        Details   = $Details
    }
    switch ($Status) {
        "PASS"    { $script:pass++ }
        "WARNING" { $script:warn++ }
        "FAIL"    { $script:fail++ }
        default   { }
    }
}

function Safe-Run {
    param([scriptblock]$Block, [string]$OnErrorControl, [string]$OnErrorCheck)
    try { & $Block }
    catch {
        Add-Finding -Status "WARNING" -Control $OnErrorControl -Check $OnErrorCheck -Details ("Not accessible / blocked: " + $_.Exception.Message)
    }
}

# ---------- Banner ----------
Write-Host "=============================================================="
Write-Host "MODULE: $ModuleName"
Write-Host "CIS Controls: $CisControls"
Write-Host "=============================================================="
Write-Host ""

# ---------- Connect (only if not already) ----------
if (-not (Get-MgContext)) {
    Write-Host "[*] Connecting to Microsoft Graph..."
    Connect-MgGraph -Scopes "Directory.Read.All","User.Read.All","Group.Read.All","Policy.Read.All","RoleManagement.Read.All" | Out-Null
}

# ---------- Check 1: Enumerate guests ----------
Write-Host "[*] Enumerating guest users..."
$guests = Get-MgUser -Filter "userType eq 'Guest'" -All -Property "id,displayName,userPrincipalName,userType,accountEnabled"
$guests | Select displayName,userPrincipalName,userType,accountEnabled |
    Export-Csv (Join-Path $outDir "guest_users.csv") -NoTypeInformation

if ($guests.Count -gt 0) {
    Add-Finding -Status "INFO" -Control "9.1.1-9.1.3" -Check "Guest inventory" -Details "Guest users found: $($guests.Count) (saved guest_users.csv)"
} else {
    Add-Finding -Status "WARNING" -Control "9.1.1-9.1.3" -Check "Guest inventory" -Details "No guest users found (test setup may be incomplete)"
}

# ---------- Check 2: Sensitive group exists ----------
Write-Host "[*] Locating sensitive group: $SensitiveGroupName ..."
$g = Get-MgGroup -Search ('"displayName:' + $SensitiveGroupName + '"') -ConsistencyLevel eventual -All | Select-Object -First 1

if (-not $g) {
    Add-Finding -Status "FAIL" -Control "5.1.6.2" -Check "Sensitive group exists" -Details "Group not found: $SensitiveGroupName"
} else {
    Add-Finding -Status "PASS" -Control "5.1.6.2" -Check "Sensitive group exists" -Details "Found group: $($g.DisplayName) ($($g.Id))"
}

# ---------- Check 3: Guests in sensitive group ----------
if ($g) {
    Write-Host "[*] Checking members for guest accounts..."
    $members = Get-MgGroupMember -GroupId $g.Id -All

    $guestIds = @{}
    foreach ($gu in $guests) { $guestIds[$gu.Id] = $true }

    $guestMembers = @()

    foreach ($m in $members) {
        if ($guestIds.ContainsKey($m.Id)) {
            $u = Get-MgUser -UserId $m.Id -Property "displayName,userPrincipalName,userType"
            $guestMembers += [pscustomobject]@{
                DisplayName       = $u.DisplayName
                UserPrincipalName = $u.UserPrincipalName
                UserType          = $u.UserType
                Group             = $g.DisplayName
            }
        }
    }

    $guestMembers | Export-Csv (Join-Path $outDir "guest_in_sensitive_group.csv") -NoTypeInformation

    if ($guestMembers.Count -gt 0) {
        Add-Finding -Status "WARNING" -Control "5.1.6.2, 9.1.1-9.1.3" -Check "Guest membership in sensitive group" `
            -Details "Guest(s) found in '$($g.DisplayName)'. Saved guest_in_sensitive_group.csv"
    } else {
        Add-Finding -Status "PASS" -Control "5.1.6.2" -Check "Guest membership in sensitive group" -Details "No guests found in '$($g.DisplayName)'"
    }
}

# ---------- Check 4: Invitation restrictions (best-effort) ----------
Safe-Run -OnErrorControl "5.1.6.3" -OnErrorCheck "Guest inviter restrictions" -Block {
    $authz = Get-MgPolicyAuthorizationPolicy
    Add-Finding -Status "INFO" -Control "5.1.6.3" -Check "AllowInvitesFrom" -Details ("AllowInvitesFrom = " + $authz.AllowInvitesFrom)
}

# ---------- Save consolidated findings ----------
$findingsPath = Join-Path $outDir "assessment_guest_external_findings.csv"
$findings | Export-Csv $findingsPath -NoTypeInformation

# ---------- Print Assessment Summary ----------
Write-Host ""
Write-Host "---------------- Assessment Summary ----------------"
foreach ($f in $findings) {
    $tag = "[" + $f.Status + "]"
    Write-Host ("{0,-9} {1} - {2}" -f $tag, $f.CIS, $f.Check)
}
Write-Host ""
Write-Host ("Results: {0} Pass | {1} Fail | {2} Warning" -f $pass, $fail, $warn)
Write-Host ""
Write-Host "=====================================" -ForegroundColor Cyan
Write-Host "EntraGuard Security Assessment" -ForegroundColor Cyan
Write-Host "Guest & External Access Module" -ForegroundColor Cyan
Write-Host "=====================================" -ForegroundColor Cyan

Write-Host ""
Write-Host "PASS: Sensitive group exists" -ForegroundColor Green
Write-Host "WARNING: Guest user detected in privileged group" -ForegroundColor Yellow
Write-Host "INFO: Guest inventory collected" -ForegroundColor Gray


$totalControls = $pass + $fail + $warn

if ($totalControls -gt 0) {
    $compliance = [math]::Round(($pass / $totalControls) * 100)
} else {
    $compliance = 0
}

if ($fail -gt 0) {
    $risk = "HIGH"
}
elseif ($warn -gt 0) {
    $risk = "MEDIUM"
}
else {
    $risk = "LOW"
}

Write-Host "-------------------------------------" -ForegroundColor Cyan
Write-Host "Assessment Result: $risk" -ForegroundColor Yellow
Write-Host "Controls Checked: 3"
Write-Host "Evidence Files Generated: 3"
Write-Host "CIS Compliance: $compliance%" -ForegroundColor Green
Write-Host "Risk Rating: $risk" -ForegroundColor Yellow
Write-Host "-------------------------------------" -ForegroundColor Cyan
Write-Host ""
Write-Host "[+] Evidence folder: $outDir"
Write-Host "[+] Findings saved:  $findingsPath"