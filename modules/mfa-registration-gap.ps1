# modules/mfa-registration-gap.ps1
# CIS 5.2.3.4 - Ensure MFA registration is required and completed for all users
# CIS 5.2.2.1 - Ensure MFA is enabled for all users in administrative roles (corroborating)
# Never call Connect-MgGraph inside a module - that lives in Start-Assessment.ps1 only.

. "$PSScriptRoot\..\core\config.ps1"
. "$PSScriptRoot\..\core\reporting-helpers.ps1"

# --------------------------------------------------------------------
# Test-CIS5234-UnregisteredAdmins
# Emits one Critical Fail finding per admin (IsAdmin=True) who has not
# registered any MFA method. Admins are flagged regardless of license
# status because unlicensed admin accounts can still authenticate.
# --------------------------------------------------------------------
function Test-CIS5234-UnregisteredAdmins {
    param(
        [Parameter(Mandatory=$true)] $RegistrationDetails,
        [Parameter(Mandatory=$true)] $UserLookup
    )

    $findings = @()
    $unregisteredAdmins = @($RegistrationDetails | Where-Object {
        $_.IsMfaRegistered -eq $false -and $_.IsAdmin -eq $true
    })

    Write-Host "  [*] Found $($unregisteredAdmins.Count) unregistered admin account(s)." -ForegroundColor Cyan

    foreach ($admin in $unregisteredAdmins) {
        $userObj       = $UserLookup[$admin.Id]
        $licenseStatus = if ($userObj -and $userObj.AssignedLicenses.Count -gt 0) { "Licensed ($($userObj.AssignedLicenses.Count))" } else { "Unlicensed" }
        $enabledStatus = if ($userObj -and $userObj.AccountEnabled) { "Enabled" } else { "Disabled" }
        $methodsList   = if ($admin.MethodsRegistered.Count -eq 0) { "None" } else { ($admin.MethodsRegistered -join ", ") }

        $detail = "Admin '$($admin.UserPrincipalName)' holds a privileged role but has not registered any MFA methods. " +
                  "Conditional Access MFA enforcement provides no protection for this account because there is no method to challenge with. " +
                  "An attacker with valid credentials would bypass MFA on first sign-in and could complete registration themselves."

        $evidence = "DisplayName: $($admin.UserDisplayName) | " +
                    "UPN: $($admin.UserPrincipalName) | " +
                    "ObjectId: $($admin.Id) | " +
                    "IsAdmin: True | " +
                    "IsMfaRegistered: False | " +
                    "IsMfaCapable: $($admin.IsMfaCapable) | " +
                    "UserType: $($admin.UserType) | " +
                    "AccountStatus: $enabledStatus | " +
                    "LicenseStatus: $licenseStatus | " +
                    "MethodsRegistered: $methodsList"

        $remediation = "Direct the user to https://aka.ms/mfasetup to register an authentication method. " +
                       "For break-glass or automation accounts, document the exclusion rationale in the tenant's privileged access policy and consider replacing with a managed identity or workload identity where possible. " +
                       "Verify completion with: Get-MgReportAuthenticationMethodUserRegistrationDetail -UserRegistrationDetailsId '$($admin.Id)'"

        $findings += New-FindingObject `
            -CISControl "5.2.3.4" `
            -CISLevel "L1" `
            -Title "Privileged account has not registered MFA methods" `
            -Status "Fail" `
            -Severity "Critical" `
            -Module "MfaRegistrationGap" `
            -Detail $detail `
            -Evidence $evidence `
            -Remediation $remediation
    }

    return $findings
}

# --------------------------------------------------------------------
# Test-CIS5234-TenantCoverage
# Emits a single finding for tenant-wide MFA registration coverage.
# Denominator is licensed + enabled users only (excludes sync placeholders,
# decommissioned accounts, and unlicensed shells). Thresholds:
#   Pass   = 100%
#   Warning = 95-99%
#   Fail   = below 95%
# --------------------------------------------------------------------
function Test-CIS5234-TenantCoverage {
    param(
        [Parameter(Mandatory=$true)] $RegistrationDetails,
        [Parameter(Mandatory=$true)] $UserLookup
    )

    $inScopeUsers = @()
    foreach ($r in $RegistrationDetails) {
        $u = $UserLookup[$r.Id]
        if ($u -and $u.AccountEnabled -eq $true -and $u.AssignedLicenses.Count -gt 0) {
            $inScopeUsers += $r
        }
    }

    $totalInScope            = $inScopeUsers.Count
    $registeredInScope       = @($inScopeUsers | Where-Object { $_.IsMfaRegistered -eq $true }).Count
    $unregisteredInScopeList = @($inScopeUsers | Where-Object { $_.IsMfaRegistered -eq $false })

    if ($totalInScope -eq 0) {
        $status   = "Warning"
        $severity = "Medium"
        $detail   = "No licensed and enabled users were found in the tenant. Registration coverage cannot be calculated. This may indicate a sandbox or unconfigured tenant."
        $evidence = "Total licensed + enabled users: 0"
    }
    else {
        $coveragePct = [math]::Round(($registeredInScope / $totalInScope) * 100, 2)

        if ($coveragePct -ge 100) {
            $status   = "Pass"
            $severity = "Low"
        }
        elseif ($coveragePct -ge 95) {
            $status   = "Warning"
            $severity = "Medium"
        }
        else {
            $status   = "Fail"
            $severity = "High"
        }

        $detail = "$registeredInScope of $totalInScope licensed and enabled users have registered MFA methods. " +
                  "Tenant-wide coverage is $coveragePct percent. " +
                  "Thresholds: Pass at 100 percent, Warning at 95 to 99 percent, Fail below 95 percent. " +
                  "Disabled accounts and unlicensed accounts are excluded from this metric to avoid noise from sync placeholders and decommissioned users; admin accounts in those categories are still flagged separately."

        if ($unregisteredInScopeList.Count -eq 0) {
            $evidence = "Total in scope: $totalInScope | Registered: $registeredInScope | Unregistered: 0"
        }
        else {
            $upnList  = ($unregisteredInScopeList | ForEach-Object { $_.UserPrincipalName }) -join ", "
            $evidence = "Total in scope: $totalInScope | Registered: $registeredInScope | Unregistered: $($unregisteredInScopeList.Count) | Unregistered UPNs: $upnList"
        }
    }

    return New-FindingObject `
        -CISControl "5.2.3.4" `
        -CISLevel "L1" `
        -Title "Tenant-wide MFA registration coverage" `
        -Status $status `
        -Severity $severity `
        -Module "MfaRegistrationGap" `
        -Detail $detail `
        -Evidence $evidence `
        -Remediation "Deploy a Microsoft Authenticator registration campaign or a Conditional Access policy with the grant control 'Register security information' to drive registration. Track this finding until coverage reaches 100 percent. Reference: https://learn.microsoft.com/entra/identity/authentication/how-to-mfa-registration-campaign"
}

# --------------------------------------------------------------------
# Test-CIS5234-UnlicensedAdmins
# Observability finding. Unlicensed admin accounts can still authenticate
# and exercise privileges. Sometimes legitimate (break-glass, automation)
# but every instance should be reviewed and documented.
# --------------------------------------------------------------------
function Test-CIS5234-UnlicensedAdmins {
    param(
        [Parameter(Mandatory=$true)] $RegistrationDetails,
        [Parameter(Mandatory=$true)] $UserLookup
    )

    $allAdmins        = @($RegistrationDetails | Where-Object { $_.IsAdmin -eq $true })
    $unlicensedAdmins = @()
    foreach ($a in $allAdmins) {
        $u = $UserLookup[$a.Id]
        if ($u -and $u.AssignedLicenses.Count -eq 0) {
            $unlicensedAdmins += $a
        }
    }

    if ($unlicensedAdmins.Count -gt 0) {
        $upnList = ($unlicensedAdmins | ForEach-Object { $_.UserPrincipalName }) -join ", "

        return New-FindingObject `
            -CISControl "5.2.3.4" `
            -CISLevel "L1" `
            -Title "Unlicensed accounts hold administrative roles" `
            -Status "Warning" `
            -Severity "Medium" `
            -Module "MfaRegistrationGap" `
            -Detail "$($unlicensedAdmins.Count) account(s) hold administrative roles but have no assigned licenses. Unlicensed admin accounts can still authenticate and exercise their privileges; lack of a license does not disable sign-in. This pattern is sometimes legitimate (break-glass accounts, automation, service-style admin accounts) but every unlicensed admin should be reviewed and documented." `
            -Evidence "Unlicensed admin count: $($unlicensedAdmins.Count) | Total admins reviewed: $($allAdmins.Count) | Unlicensed admin UPNs: $upnList" `
            -Remediation "Review each unlicensed admin account. For legitimate break-glass accounts, document the exclusion in the tenant's privileged access policy. For accounts that should not have admin privileges, remove the role assignment with Remove-MgDirectoryRoleMemberByRef. For accounts that should be active users, assign appropriate licensing."
    }

    return New-FindingObject `
        -CISControl "5.2.3.4" `
        -CISLevel "L1" `
        -Title "All administrative role holders are licensed" `
        -Status "Pass" `
        -Severity "Low" `
        -Module "MfaRegistrationGap" `
        -Detail "All accounts holding administrative roles have at least one assigned license. No unlicensed admin observability concerns." `
        -Evidence "Total admin accounts reviewed: $($allAdmins.Count) | Unlicensed admin count: 0" `
        -Remediation "No action required."
}

# --------------------------------------------------------------------
# Invoke-MfaRegistrationGapAssessment
# Module entry point called from menu.ps1.
# --------------------------------------------------------------------
function Invoke-MfaRegistrationGapAssessment {
    Write-Host "`n============================================" -ForegroundColor Yellow
    Write-Host "  MODULE: MfaRegistrationGap"                  -ForegroundColor Yellow
    Write-Host "  CIS Controls: 5.2.3.4 | 5.2.2.1"             -ForegroundColor Yellow
    Write-Host "============================================`n" -ForegroundColor Yellow

    # Verify Graph connection (Connect-MgGraph lives in Start-Assessment.ps1)
    if (-not (Get-MgContext)) {
        Write-Host "  [!] No active Microsoft Graph connection." -ForegroundColor Red
        Write-Host "  [!] Required scopes: AuditLog.Read.All, UserAuthenticationMethod.Read.All, User.Read.All, RoleManagement.Read.Directory" -ForegroundColor Red
        return @()
    }

    # ----------------------------------------------------------------
    # Pull data once, pass to every Test- helper
    # ----------------------------------------------------------------
    Write-Host "  [*] Pulling authentication method registration report..." -ForegroundColor Cyan
    try {
        $registrationDetails = Get-MgReportAuthenticationMethodUserRegistrationDetail -All -ErrorAction Stop
    }
    catch {
        Write-Host "  [!] Failed to retrieve registration report: $_" -ForegroundColor Red
        return @()
    }
    Write-Host "  [*] Retrieved $($registrationDetails.Count) registration record(s)." -ForegroundColor Cyan

    Write-Host "  [*] Cross-referencing user license and enabled status..." -ForegroundColor Cyan
    try {
        $allUsers = Get-MgUser -All -Property Id, UserPrincipalName, DisplayName, AccountEnabled, AssignedLicenses -ErrorAction Stop
    }
    catch {
        Write-Host "  [!] Failed to retrieve user directory: $_" -ForegroundColor Red
        return @()
    }

    $userLookup = @{}
    foreach ($u in $allUsers) { $userLookup[$u.Id] = $u }

    # ----------------------------------------------------------------
    # Run all checks. Each Test- function returns either a single
    # finding or an array of findings; array literal flattens both.
    # ----------------------------------------------------------------
    $allFindings = @(
        Test-CIS5234-UnregisteredAdmins -RegistrationDetails $registrationDetails -UserLookup $userLookup
        Test-CIS5234-TenantCoverage     -RegistrationDetails $registrationDetails -UserLookup $userLookup
        Test-CIS5234-UnlicensedAdmins   -RegistrationDetails $registrationDetails -UserLookup $userLookup
    )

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
        Write-Host "  [$($finding.Status.ToUpper().PadRight(7))] CIS $($finding.CISControl) — $($finding.Title)" -ForegroundColor $color
    }

    Write-Host "`n  Results: $passCount Pass | $failCount Fail | $warningCount Warning" -ForegroundColor Cyan
    Write-Host "[*] MfaRegistrationGap module complete.`n" -ForegroundColor Cyan

    return $allFindings
}
