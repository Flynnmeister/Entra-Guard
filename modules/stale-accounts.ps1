# modules/stale-accounts.ps1
# Detects inactive, stale privileged, and stale guest accounts.
# Never call Connect-MgGraph inside a module — that lives in menu.ps1 / Start-Assessment.ps1.

. "$PSScriptRoot\..\core\config.ps1"
. "$PSScriptRoot\..\core\reporting-helpers.ps1"

function Invoke-StaleAccountsAssessment {
    Write-Host "`n============================================" -ForegroundColor Yellow
    Write-Host "  MODULE: Stale Accounts"                       -ForegroundColor Yellow
    Write-Host "  CIS Controls: 5.3.2 | 5.3.3"                 -ForegroundColor Yellow
    Write-Host "============================================`n" -ForegroundColor Yellow

    # ── Configuration ──────────────────────────────────────
    $inactivityThresholdDays = 90

    # ── Step 1: Pull all users ─────────────────────────────
    Write-Host "[*] Fetching all users..." -ForegroundColor Cyan
    $allUsers = Get-MgUser -All -Property Id, DisplayName, UserPrincipalName, AccountEnabled, UserType

    # ── Step 2: Pull sign-in logs for the threshold window ─
    Write-Host "[*] Fetching sign-in logs for the last $inactivityThresholdDays days..." -ForegroundColor Cyan
    $cutoff   = (Get-Date).AddDays(-$inactivityThresholdDays).ToString("yyyy-MM-ddTHH:mm:ssZ")
    $signIns  = Get-MgAuditLogSignIn -Filter "createdDateTime ge $cutoff" -All

    # Build a list of UPNs that have signed in
    $activeUPNs = $signIns | Select-Object -ExpandProperty UserPrincipalName -Unique

    # ── Step 3: Identify stale users ──────────────────────
    Write-Host "[*] Identifying stale accounts..." -ForegroundColor Cyan
    $staleUsers = $allUsers | Where-Object { $_.UserPrincipalName -notin $activeUPNs }

    # ── Step 4: Pull privileged role assignments ──────────
    Write-Host "[*] Fetching privileged role assignments..." -ForegroundColor Cyan
    $roles           = Get-MgDirectoryRole -All
    $privilegedUsers = @()

    foreach ($role in $roles) {
        $members = Get-MgDirectoryRoleMember -DirectoryRoleId $role.Id
        foreach ($member in $members) {
            $privilegedUsers += [PSCustomObject]@{
                UserPrincipalName = $member.AdditionalProperties.userPrincipalName
                DisplayName       = $member.AdditionalProperties.displayName
                Role              = $role.DisplayName
            }
        }
    }

    # ── Step 5: Cross-reference stale + privileged ────────
    $stalePrivileged = $privilegedUsers | Where-Object { $_.UserPrincipalName -in $staleUsers.UserPrincipalName }

    # ── Step 6: Identify stale guests ─────────────────────
    $staleGuests = $staleUsers | Where-Object { $_.UserType -eq "Guest" }

    # ── Step 7: Identify disabled but not removed ─────────
    $disabledNotRemoved = $staleUsers | Where-Object { $_.AccountEnabled -eq $false }

    # ── Build Findings ────────────────────────────────────
    $allFindings = @()

    # --- Finding 1: Overall stale account count -----------
    $staleCount = ($staleUsers | Measure-Object).Count
    $totalCount = ($allUsers  | Measure-Object).Count

    if ($staleCount -eq 0) {
        $allFindings += New-FindingObject `
            -CISControl  "5.3.3" `
            -CISLevel    "L1" `
            -Title       "Inactive Account Detection" `
            -Status      "Pass" `
            -Severity    "Informational" `
            -Module      "StaleAccounts" `
            -Detail      "All $totalCount accounts have signed in within the last $inactivityThresholdDays days." `
            -Evidence    "Active accounts: $totalCount / $totalCount" `
            -Remediation "No action required."
    }
    else {
        $staleNames = ($staleUsers | Select-Object -First 10 | ForEach-Object { $_.DisplayName }) -join ", "
        $allFindings += New-FindingObject `
            -CISControl  "5.3.3" `
            -CISLevel    "L1" `
            -Title       "Inactive Account Detection" `
            -Status      "Fail" `
            -Severity    "Medium" `
            -Module      "StaleAccounts" `
            -Detail      "$staleCount of $totalCount accounts have not signed in within the last $inactivityThresholdDays days." `
            -Evidence    "Stale accounts (up to 10): $staleNames" `
            -Remediation "Review inactive accounts and disable or remove those no longer needed."
    }

    # --- Finding 2: Stale privileged accounts -------------
    $stalePrivCount = ($stalePrivileged | Measure-Object).Count

    if ($stalePrivCount -eq 0) {
        $allFindings += New-FindingObject `
            -CISControl  "5.3.3" `
            -CISLevel    "L1" `
            -Title       "Stale Privileged Account Detection" `
            -Status      "Pass" `
            -Severity    "Informational" `
            -Module      "StaleAccounts" `
            -Detail      "No privileged accounts are inactive." `
            -Evidence    "All privileged role holders have signed in within $inactivityThresholdDays days." `
            -Remediation "No action required."
    }
    else {
        $stalePrivDetails = ($stalePrivileged | ForEach-Object { "$($_.DisplayName) [$($_.Role)]" }) -join "; "
        $allFindings += New-FindingObject `
            -CISControl  "5.3.3" `
            -CISLevel    "L1" `
            -Title       "Stale Privileged Account Detection" `
            -Status      "Fail" `
            -Severity    "High" `
            -Module      "StaleAccounts" `
            -Detail      "$stalePrivCount privileged account(s) have not signed in within the last $inactivityThresholdDays days." `
            -Evidence    "Stale privileged accounts: $stalePrivDetails" `
            -Remediation "Immediately review and remove privileged roles from inactive accounts. Consider using Privileged Identity Management (PIM) for just-in-time access."
    }

    # --- Finding 3: Stale guest accounts ------------------
    $staleGuestCount = ($staleGuests | Measure-Object).Count

    if ($staleGuestCount -eq 0) {
        $allFindings += New-FindingObject `
            -CISControl  "5.3.2" `
            -CISLevel    "L1" `
            -Title       "Stale Guest Account Detection" `
            -Status      "Pass" `
            -Severity    "Informational" `
            -Module      "StaleAccounts" `
            -Detail      "No guest accounts are inactive." `
            -Evidence    "All guest accounts have signed in within $inactivityThresholdDays days." `
            -Remediation "No action required."
    }
    else {
        $staleGuestNames = ($staleGuests | Select-Object -First 10 | ForEach-Object { $_.DisplayName }) -join ", "
        $allFindings += New-FindingObject `
            -CISControl  "5.3.2" `
            -CISLevel    "L1" `
            -Title       "Stale Guest Account Detection" `
            -Status      "Fail" `
            -Severity    "High" `
            -Module      "StaleAccounts" `
            -Detail      "$staleGuestCount guest account(s) have not signed in within the last $inactivityThresholdDays days." `
            -Evidence    "Stale guests (up to 10): $staleGuestNames" `
            -Remediation "Review guest access and remove accounts that are no longer needed. Configure recurring access reviews for guest users per CIS 5.3.2."
    }

    # --- Finding 4: Disabled but not removed accounts -----
    $disabledCount = ($disabledNotRemoved | Measure-Object).Count

    if ($disabledCount -eq 0) {
        $allFindings += New-FindingObject `
            -CISControl  "5.3.3" `
            -CISLevel    "L1" `
            -Title       "Disabled Account Cleanup" `
            -Status      "Pass" `
            -Severity    "Informational" `
            -Module      "StaleAccounts" `
            -Detail      "No disabled accounts found lingering in the directory." `
            -Evidence    "All disabled accounts have been removed." `
            -Remediation "No action required."
    }
    else {
        $disabledNames = ($disabledNotRemoved | Select-Object -First 10 | ForEach-Object { $_.DisplayName }) -join ", "
        $allFindings += New-FindingObject `
            -CISControl  "5.3.3" `
            -CISLevel    "L1" `
            -Title       "Disabled Account Cleanup" `
            -Status      "Warning" `
            -Severity    "Low" `
            -Module      "StaleAccounts" `
            -Detail      "$disabledCount account(s) are disabled but still present in the directory." `
            -Evidence    "Disabled accounts (up to 10): $disabledNames" `
            -Remediation "Consider removing disabled accounts that are no longer needed to reduce directory clutter and attack surface."
    }

    # ── Summary Output ────────────────────────────────────
    $passCount    = ($allFindings | Where-Object { $_.Status -eq "Pass"    }).Count
    $failCount    = ($allFindings | Where-Object { $_.Status -eq "Fail"    }).Count
    $warningCount = ($allFindings | Where-Object { $_.Status -eq "Warning" }).Count

    Write-Host "`n--- Assessment Summary ---" -ForegroundColor Yellow
    foreach ($finding in $allFindings) {
        $color = switch ($finding.Status) {
            "Pass"    { "Green"  }
            "Fail"    { "Red"    }
            "Warning" { "Yellow" }
            default   { "White"  }
        }
        Write-Host "  [$($finding.Status.ToUpper().PadRight(7))] CIS $($finding.CISControl) - $($finding.Title)" -ForegroundColor $color
    }

    Write-Host "`n  Results: $passCount Pass | $failCount Fail | $warningCount Warning" -ForegroundColor Cyan
    Write-Host "[*] StaleAccounts module complete.`n" -ForegroundColor Cyan

    return $allFindings
}
