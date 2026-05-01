# modules/mfa-registration-gap.ps1
# CIS 5.2.3.4 / 5.2.2.1 - Ensure MFA is registered for all users, especially privileged accounts




#region --- HELPER: Get-PrivilegedRoleMembers ---
function Get-PrivilegedRoleMembers {
    $privilegedRoleNames = @(
        "Global Administrator",
        "Privileged Role Administrator",
        "User Administrator",
        "SharePoint Administrator",
        "Exchange Administrator",
        "Hybrid Identity Administrator",
        "Application Administrator",
        "Cloud Application Administrator",
        "Conditional Access Administrator",
        "Security Administrator",
        "Billing Administrator"
    )

    $privilegedIds = @{}

    foreach ($roleName in $privilegedRoleNames) {
        $roleDef = Get-MgDirectoryRoleTemplate -All | Where-Object { $_.DisplayName -eq $roleName }
        if (-not $roleDef) { continue }

        try {
            $activeRole = Get-MgDirectoryRole -Filter "displayName eq '$roleName'" -ErrorAction SilentlyContinue
            if (-not $activeRole) { continue }
            $members = Get-MgDirectoryRoleMember -DirectoryRoleId $activeRole.Id -All -ErrorAction SilentlyContinue
            foreach ($m in $members) {
                $privilegedIds[$m.Id] = $roleName
            }
        }
        catch { continue }
    }

    return $privilegedIds
}
#endregion


#region --- TEST: Test-CIS5234-UnregisteredAdmins ---
function Test-CIS5234-UnregisteredAdmins {
    param(
        [Parameter(Mandatory=$true)] $RegistrationDetails,
        [Parameter(Mandatory=$true)] $UserLookup
    )

    Write-Host "  [*] Checking privileged accounts for MFA registration..." -ForegroundColor Cyan

    $privilegedIds = Get-PrivilegedRoleMembers
    $findings      = @()

    foreach ($reg in $RegistrationDetails) {
        if (-not $privilegedIds.ContainsKey($reg.Id)) { continue }

        $user     = $UserLookup[$reg.Id]
        $upn      = if ($user) { $user.UserPrincipalName } else { $reg.UserPrincipalName }
        $roleName = $privilegedIds[$reg.Id]
        $enabled  = if ($user) { $user.AccountEnabled } else { $true }

        if (-not $enabled) { continue }

        $isMfaRegistered = $reg.IsMfaRegistered

        if ($isMfaRegistered) {
            $findings += New-FindingObject `
                -CISControl  "5.2.2.1" `
                -CISLevel    "L1" `
                -Title       "Privileged account has MFA registered: $upn" `
                -Status      "Pass" `
                -Severity    "High" `
                -Module      "MfaRegistrationGap" `
                -Detail      "Privileged user '$upn' (role: $roleName) has at least one MFA method registered, satisfying CIS 5.2.2.1." `
                -Evidence    "UserId: $($reg.Id) | UPN: $upn | Role: $roleName | IsMfaRegistered: $isMfaRegistered | DefaultMfaMethod: $($reg.DefaultMfaMethod)" `
                -Remediation "No action required."
        }
        else {
            $findings += New-FindingObject `
                -CISControl  "5.2.2.1" `
                -CISLevel    "L1" `
                -Title       "Privileged account has no MFA method registered: $upn" `
                -Status      "Fail" `
                -Severity    "High" `
                -Module      "MfaRegistrationGap" `
                -Detail      "Privileged user '$upn' (role: $roleName) has no MFA method registered. A compromised password alone grants full administrative access to this account." `
                -Evidence    "UserId: $($reg.Id) | UPN: $upn | Role: $roleName | IsMfaRegistered: $isMfaRegistered" `
                -Remediation "Require the user to register MFA at https://aka.ms/mfasetup. Enforce via Conditional Access or per-user MFA. Consider blocking sign-in until registration is complete."
        }
    }

    if ($findings.Count -eq 0) {
        $findings += New-FindingObject `
            -CISControl  "5.2.2.1" `
            -CISLevel    "L1" `
            -Title       "No active privileged users found in registration report" `
            -Status      "Warning" `
            -Severity    "High" `
            -Module      "MfaRegistrationGap" `
            -Detail      "No active privileged role members were matched in the authentication registration report. This may indicate the report is incomplete or privileged roles are empty." `
            -Evidence    "RegistrationRecords: $($RegistrationDetails.Count) | PrivilegedIdsFound: $($privilegedIds.Count)" `
            -Remediation "Verify the assessment account has UserAuthenticationMethod.Read.All and RoleManagement.Read.Directory permissions."
    }

    return $findings
}
#endregion


#region --- TEST: Test-CIS5234-TenantCoverage ---
function Test-CIS5234-TenantCoverage {
    param(
        [Parameter(Mandatory=$true)] $RegistrationDetails,
        [Parameter(Mandatory=$true)] $UserLookup
    )

    Write-Host "  [*] Calculating tenant-wide MFA registration coverage..." -ForegroundColor Cyan

    $enabledUsers  = $RegistrationDetails | Where-Object {
        $u = $UserLookup[$_.Id]
        $u -and $u.AccountEnabled -and $u.AssignedLicenses.Count -gt 0
    }

    $total      = $enabledUsers.Count
    $registered = ($enabledUsers | Where-Object { $_.IsMfaRegistered }).Count

    if ($total -eq 0) {
        return New-FindingObject `
            -CISControl  "5.2.3.4" `
            -CISLevel    "L1" `
            -Title       "No licensed enabled users found for MFA coverage calculation" `
            -Status      "Warning" `
            -Severity    "High" `
            -Module      "MfaRegistrationGap" `
            -Detail      "No enabled, licensed users were found in the registration report. Coverage percentage could not be calculated." `
            -Evidence    "TotalRegistrationRecords: $($RegistrationDetails.Count)" `
            -Remediation "Verify the assessment account has UserAuthenticationMethod.Read.All and User.Read.All permissions."
    }

    $coveragePct = [math]::Round(($registered / $total) * 100, 1)
    $unregistered = $total - $registered

    $unregisteredList = ($enabledUsers | Where-Object { -not $_.IsMfaRegistered } | ForEach-Object {
        $u = $UserLookup[$_.Id]
        if ($u) { $u.UserPrincipalName } else { $_.UserPrincipalName }
    }) -join " | "

    if ($coveragePct -ge 100) {
        return New-FindingObject `
            -CISControl  "5.2.3.4" `
            -CISLevel    "L1" `
            -Title       "All licensed users have MFA registered (100% coverage)" `
            -Status      "Pass" `
            -Severity    "High" `
            -Module      "MfaRegistrationGap" `
            -Detail      "All $total licensed, enabled users have at least one MFA method registered. Tenant MFA coverage is 100%." `
            -Evidence    "TotalLicensedEnabledUsers: $total | MfaRegistered: $registered | CoveragePct: $coveragePct%" `
            -Remediation "No action required. Monitor coverage as new users are onboarded."
    }

    return New-FindingObject `
        -CISControl  "5.2.3.4" `
        -CISLevel    "L1" `
        -Title       "MFA registration gap detected: $unregistered of $total licensed users unregistered ($coveragePct% coverage)" `
        -Status      "Fail" `
        -Severity    "High" `
        -Module      "MfaRegistrationGap" `
        -Detail      "$unregistered licensed, enabled user(s) have no MFA method registered. Tenant MFA coverage is $coveragePct%. Unregistered accounts are vulnerable to credential-based attacks." `
        -Evidence    "TotalLicensedEnabledUsers: $total | MfaRegistered: $registered | Unregistered: $unregistered | CoveragePct: $coveragePct% | UnregisteredUsers: $unregisteredList" `
        -Remediation "Require MFA registration via Conditional Access. Use the Authentication Methods Registration Campaign (Entra ID > Protection > Authentication Methods > Registration Campaign) to prompt unregistered users on next sign-in."
}
#endregion


#region --- TEST: Test-CIS5234-UnlicensedAdmins ---
function Test-CIS5234-UnlicensedAdmins {
    param(
        [Parameter(Mandatory=$true)] $RegistrationDetails,
        [Parameter(Mandatory=$true)] $UserLookup
    )

    Write-Host "  [*] Checking for unlicensed privileged accounts..." -ForegroundColor Cyan

    $privilegedIds = Get-PrivilegedRoleMembers
    $findings      = @()

    foreach ($id in $privilegedIds.Keys) {
        $user = $UserLookup[$id]
        if (-not $user) { continue }
        if (-not $user.AccountEnabled) { continue }

        if ($user.AssignedLicenses.Count -eq 0) {
            $findings += New-FindingObject `
                -CISControl  "5.2.3.4" `
                -CISLevel    "L1" `
                -Title       "Privileged account has no assigned license: $($user.UserPrincipalName)" `
                -Status      "Warning" `
                -Severity    "Medium" `
                -Module      "MfaRegistrationGap" `
                -Detail      "The privileged user '$($user.UserPrincipalName)' (role: $($privilegedIds[$id])) has no assigned Microsoft 365 license. Unlicensed admin accounts may not appear in MFA registration reports and could bypass enforcement policies." `
                -Evidence    "UserId: $id | UPN: $($user.UserPrincipalName) | Role: $($privilegedIds[$id]) | AssignedLicenses: 0" `
                -Remediation "Assign an appropriate license to this account, or confirm it is a break-glass/emergency account with MFA enforced via an alternative mechanism (e.g., FIDO2 key, certificate)."
        }
    }

    if ($findings.Count -eq 0) {
        $findings += New-FindingObject `
            -CISControl  "5.2.3.4" `
            -CISLevel    "L1" `
            -Title       "All active privileged accounts have assigned licenses" `
            -Status      "Pass" `
            -Severity    "Medium" `
            -Module      "MfaRegistrationGap" `
            -Detail      "All active privileged role members have at least one assigned Microsoft 365 license. No unlicensed admin accounts detected." `
            -Evidence    "PrivilegedAccountsChecked: $($privilegedIds.Count)" `
            -Remediation "No action required."
    }

    return $findings
}
#endregion


#region --- ENTRY POINT ---
function Invoke-MfaRegistrationGapAssessment {
    Write-Host "`n============================================" -ForegroundColor Yellow
    Write-Host "  MODULE: MfaRegistrationGap"                  -ForegroundColor Yellow
    Write-Host "  CIS Controls: 5.2.3.4 | 5.2.2.1"            -ForegroundColor Yellow
    Write-Host "============================================`n" -ForegroundColor Yellow

    $connectionOk = Test-ModuleConnections -ModuleName "MfaRegistrationGap"
    if (-not $connectionOk) { return @() }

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

    $allFindings = @(
        Test-CIS5234-UnregisteredAdmins -RegistrationDetails $registrationDetails -UserLookup $userLookup
        Test-CIS5234-TenantCoverage     -RegistrationDetails $registrationDetails -UserLookup $userLookup
        Test-CIS5234-UnlicensedAdmins   -RegistrationDetails $registrationDetails -UserLookup $userLookup
    )

    Write-ModuleSummary -Findings $allFindings -ModuleLabel "MfaRegistrationGap"

    return $allFindings
}
#endregion
