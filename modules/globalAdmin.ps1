#global admin role assignments module
#covers CIS M365 Benchmark: 1.1.1, 1.1.2, 1.1.3, 5.2.2.1, 5.3.4


#standardized reporting
. "$PSScriptRoot\..\core\config.ps1"
. "$PSScriptRoot\..\core\reporting-helpers.ps1"


function Get-GlobalAdminMembers {
    #Returns all users/principals assigned the Global Administrator role (active assignments)
    Write-Host "[*] Fetching Global Administrator role members..." -ForegroundColor Cyan

    #Find the activated Global Administrator role in the tenant
    $allRoles = Invoke-MgGraphRequest -Method GET `
        -Uri "https://graph.microsoft.com/v1.0/directoryRoles" |
        Select-Object -ExpandProperty value

    $globalAdminRole = $allRoles | Where-Object { $_.displayName -eq "Global Administrator" }

    if (-not $globalAdminRole) {
        Write-Warning "[!] Global Administrator role not found or not activated in this tenant."
        return @()
    }

    #Retrieve all members of the Global Administrator role
    $members = Invoke-MgGraphRequest -Method GET `
        -Uri "https://graph.microsoft.com/v1.0/directoryRoles/$($globalAdminRole.id)/members" |
        Select-Object -ExpandProperty value

    Write-Host "[+] Found $($members.Count) Global Admin member(s)." -ForegroundColor Green
    return $members
}

######################################################

#region --- CHECK CIS 1.1.1: Cloud-Only Admin Accounts ---
function Test-CIS111-CloudOnlyAdmins {
    <#
    .SYNOPSIS
        CIS 1.1.1 (L1) - Ensure administrative accounts are cloud-only.
    .DESCRIPTION
        Checks each Global Admin for on-premises sync indicators.
        Synced accounts are a risk because on-prem compromise can lead to
        cloud privilege escalation.
    .PARAMETER AdminMembers
        Array of Global Admin member objects returned by Get-GlobalAdminMembers.
    #>
    param (
        [Parameter(Mandatory)][array]$AdminMembers
    )

    Write-Host "[*] CIS 1.1.1 - Checking for cloud-only admin accounts..." -ForegroundColor Cyan

    $findings    = @()
    $syncedAdmins = @()
    $cloudAdmins  = @()

    foreach ($member in $AdminMembers) {
        # Fetch the full user object — we need sync-specific properties
        $user = Invoke-MgGraphRequest -Method GET `
            -Uri "https://graph.microsoft.com/v1.0/users/$($member.id)?`$select=displayName,userPrincipalName,onPremisesSyncEnabled,onPremisesImmutableId"

        if ($user.onPremisesSyncEnabled -eq $true -or $null -ne $user.onPremisesImmutableId) {
            $syncedAdmins += $user.userPrincipalName
        } else {
            $cloudAdmins += $user.userPrincipalName
        }
    }

    # Build evidence snapshot
    $evidenceObj = [PSCustomObject]@{
        TotalAdmins   = $AdminMembers.Count
        CloudOnly     = $cloudAdmins
        SyncedFromAD  = $syncedAdmins
    }

    if ($syncedAdmins.Count -eq 0) {
        $findings += New-FindingObject `
            -CISControl  "1.1.1" `
            -CISLevel    "L1" `
            -Title       "Administrative Accounts Are Cloud-Only" `
            -Status      "Pass" `
            -Severity    "High" `
            -Module      "GlobalAdminRoles" `
            -Detail      "All $($AdminMembers.Count) Global Admin account(s) are cloud-only. No on-premises sync detected." `
            -Evidence    ($evidenceObj | ConvertTo-Json -Compress) `
            -Remediation "No action required."
    } else {
        $findings += New-FindingObject `
            -CISControl  "1.1.1" `
            -CISLevel    "L1" `
            -Title       "Administrative Accounts Are Cloud-Only" `
            -Status      "Fail" `
            -Severity    "High" `
            -Module      "GlobalAdminRoles" `
            -Detail      "$($syncedAdmins.Count) admin account(s) are synced from on-premises AD: $($syncedAdmins -join ', '). On-prem compromise can escalate to cloud." `
            -Evidence    ($evidenceObj | ConvertTo-Json -Compress) `
            -Remediation "Create dedicated cloud-only admin accounts (e.g., admin@domain.com separate from daily-use UPNs). Remove Global Admin from synced accounts. See CIS 1.1.1."
    }

    return $findings
}
#endregion

#region --- CHECK CIS 1.1.2: Emergency Access (Break-Glass) Accounts ---
function Test-CIS112-EmergencyAccessAccounts {
    <#
    .SYNOPSIS
        CIS 1.1.2 (L1) - Ensure two emergency access accounts have been defined.
    .DESCRIPTION
        Uses a keyword heuristic against UPN and DisplayName to identify break-glass
        accounts. Update $emergencyKeywords to match your organization's naming convention.
    .PARAMETER AdminMembers
        Array of Global Admin member objects returned by Get-GlobalAdminMembers.
    #>
    param (
        [Parameter(Mandatory)][array]$AdminMembers
    )

    Write-Host "[*] CIS 1.1.2 - Checking for emergency access (break-glass) accounts..." -ForegroundColor Cyan

    # !! Customize these keywords to match your org's naming convention !!
    $emergencyKeywords = @("emergency", "breakglass", "break-glass", "bglass", "e-admin")

    $emergencyAccounts = $AdminMembers | Where-Object {
        $upn     = $_.userPrincipalName.ToLower()
        $display = $_.displayName.ToLower()
        $emergencyKeywords | Where-Object { $upn -like "*$_*" -or $display -like "*$_*" }
    }

    $count = ($emergencyAccounts | Measure-Object).Count

    $evidenceObj = [PSCustomObject]@{
        DetectedEmergencyAccounts = ($emergencyAccounts | Select-Object -ExpandProperty userPrincipalName)
        KeywordsUsed              = $emergencyKeywords
        TotalGlobalAdmins         = $AdminMembers.Count
    }

    if ($count -ge 2) {
        return New-FindingObject `
            -CISControl  "1.1.2" `
            -CISLevel    "L1" `
            -Title       "Emergency Access Accounts Defined" `
            -Status      "Pass" `
            -Severity    "High" `
            -Module      "GlobalAdminRoles" `
            -Detail      "Found $count emergency/break-glass account(s): $($emergencyAccounts.userPrincipalName -join ', ')." `
            -Evidence    ($evidenceObj | ConvertTo-Json -Compress) `
            -Remediation "No action required. Verify these accounts are excluded from all Conditional Access policies and credentials are stored securely (e.g., physical safe or Azure Key Vault)."

    } elseif ($count -eq 1) {
        return New-FindingObject `
            -CISControl  "1.1.2" `
            -CISLevel    "L1" `
            -Title       "Emergency Access Accounts Defined" `
            -Status      "Warning" `
            -Severity    "High" `
            -Module      "GlobalAdminRoles" `
            -Detail      "Only 1 emergency/break-glass account detected: $($emergencyAccounts.userPrincipalName -join ', '). CIS 1.1.2 requires at least 2 for redundancy." `
            -Evidence    ($evidenceObj | ConvertTo-Json -Compress) `
            -Remediation "Create a second emergency access account. Use a consistent naming convention (e.g., 'emergency-admin01@domain.com'). Store credentials in a secure vault. See CIS 1.1.2."

    } else {
        return New-FindingObject `
            -CISControl  "1.1.2" `
            -CISLevel    "L1" `
            -Title       "Emergency Access Accounts Defined" `
            -Status      "Fail" `
            -Severity    "High" `
            -Module      "GlobalAdminRoles" `
            -Detail      "No emergency/break-glass accounts detected among Global Admins using keyword heuristic ($($emergencyKeywords -join ', ')). Manual review recommended." `
            -Evidence    ($evidenceObj | ConvertTo-Json -Compress) `
            -Remediation "Define at least 2 emergency access accounts assigned Global Admin. Exclude them from Conditional Access. Use a consistent naming convention. See CIS 1.1.2."
    }
}
#endregion

#region --- CHECK CIS 1.1.3: Global Admin Count (2-4) ---
function Test-CIS113-AdminCount {
    <#
    .SYNOPSIS
        CIS 1.1.3 (L1) - Ensure that between two and four global admins are designated.
    .DESCRIPTION
        Validates the total count of Global Admin role members against CIS's
        recommended range of 2–4. Too few creates a lockout risk; too many
        expands the attack surface.
    .PARAMETER AdminMembers
        Array of Global Admin member objects returned by Get-GlobalAdminMembers.
    #>
    param (
        [Parameter(Mandatory)][array]$AdminMembers
    )

    Write-Host "[*] CIS 1.1.3 - Checking Global Admin count (required: 2-4)..." -ForegroundColor Cyan

    $count   = $AdminMembers.Count
    $upnList = ($AdminMembers | Select-Object -ExpandProperty userPrincipalName) -join ', '

    $evidenceObj = [PSCustomObject]@{
        GlobalAdminCount   = $count
        GlobalAdminAccounts = ($AdminMembers | Select-Object displayName, userPrincipalName)
        CISRequiredRange   = "2-4"
    }

    if ($count -ge 2 -and $count -le 4) {
        return New-FindingObject `
            -CISControl  "1.1.3" `
            -CISLevel    "L1" `
            -Title       "Global Admin Count Within Recommended Range (2-4)" `
            -Status      "Pass" `
            -Severity    "High" `
            -Module      "GlobalAdminRoles" `
            -Detail      "Global Admin count: $count — within CIS recommended range of 2-4. Accounts: $upnList." `
            -Evidence    ($evidenceObj | ConvertTo-Json -Compress) `
            -Remediation "No action required."

    } elseif ($count -lt 2) {
        return New-FindingObject `
            -CISControl  "1.1.3" `
            -CISLevel    "L1" `
            -Title       "Global Admin Count Within Recommended Range (2-4)" `
            -Status      "Fail" `
            -Severity    "High" `
            -Module      "GlobalAdminRoles" `
            -Detail      "Only $count Global Admin(s) found — below the minimum of 2. Risk of admin lockout if the sole account is lost. Accounts: $upnList." `
            -Evidence    ($evidenceObj | ConvertTo-Json -Compress) `
            -Remediation "Designate at least one additional Global Admin to ensure redundancy. Include a break-glass account. See CIS 1.1.3."

    } else {
        return New-FindingObject `
            -CISControl  "1.1.3" `
            -CISLevel    "L1" `
            -Title       "Global Admin Count Within Recommended Range (2-4)" `
            -Status      "Fail" `
            -Severity    "High" `
            -Module      "GlobalAdminRoles" `
            -Detail      "$count Global Admin(s) assigned — exceeds the maximum of 4. Expanded blast radius if any account is compromised. Accounts: $upnList." `
            -Evidence    ($evidenceObj | ConvertTo-Json -Compress) `
            -Remediation "Reduce Global Admin assignments to 4 or fewer. Replace with least-privilege roles (e.g., Exchange Admin, User Admin, Security Admin) where full Global Admin is not needed. See CIS 1.1.3."
    }
}
#endregion

#region --- CHECK CIS 5.2.2.1: MFA for All Admin Role Members ---
function Test-CIS5221-MFAForAdmins {
    <#
    .SYNOPSIS
        CIS 5.2.2.1 (L1) - Ensure MFA is enabled for all users in administrative roles.
    .DESCRIPTION
        Queries each Global Admin's registered authentication methods via Graph API.
        A user is MFA-enabled if they have at least one strong method beyond password
        (Authenticator app, FIDO2, phone, Windows Hello, or OATH software token).
    .PARAMETER AdminMembers
        Array of Global Admin member objects returned by Get-GlobalAdminMembers.
    #>
    param (
        [Parameter(Mandatory)][array]$AdminMembers
    )

    Write-Host "[*] CIS 5.2.2.1 - Checking MFA registration for all Global Admins..." -ForegroundColor Cyan

    # Recognized strong MFA @odata.type values from Graph authentication/methods
    $strongMfaTypes = @(
        "#microsoft.graph.microsoftAuthenticatorAuthenticationMethod",
        "#microsoft.graph.fido2AuthenticationMethod",
        "#microsoft.graph.phoneAuthenticationMethod",
        "#microsoft.graph.windowsHelloForBusinessAuthenticationMethod",
        "#microsoft.graph.softwareOathAuthenticationMethod"
    )

    $mfaPresent = @()
    $mfaMissing = @()
    $mfaDetail  = @()

    foreach ($member in $AdminMembers) {
        $methods = Invoke-MgGraphRequest -Method GET `
            -Uri "https://graph.microsoft.com/v1.0/users/$($member.id)/authentication/methods" |
            Select-Object -ExpandProperty value

        $strongMethods = $methods | Where-Object { $_.'@odata.type' -in $strongMfaTypes }
        $methodNames   = ($strongMethods | Select-Object -ExpandProperty '@odata.type') -replace '#microsoft.graph.', '' -join ', '

        if ($strongMethods) {
            $mfaPresent += $member.userPrincipalName
        } else {
            $mfaMissing += $member.userPrincipalName
        }

        # Per-user detail row for evidence
        $mfaDetail += [PSCustomObject]@{
            UPN        = $member.userPrincipalName
            MFAEnabled = ($null -ne $strongMethods -and $strongMethods.Count -gt 0)
            Methods    = if ($methodNames) { $methodNames } else { "Password only" }
        }
    }

    $evidenceObj = [PSCustomObject]@{
        TotalAdmins      = $AdminMembers.Count
        MFACompliant     = $mfaPresent
        MFANonCompliant  = $mfaMissing
        PerUserBreakdown = $mfaDetail
    }

    if ($mfaMissing.Count -eq 0) {
        return New-FindingObject `
            -CISControl  "5.2.2.1" `
            -CISLevel    "L1" `
            -Title       "MFA Enabled for All Global Admins" `
            -Status      "Pass" `
            -Severity    "High" `
            -Module      "GlobalAdminRoles" `
            -Detail      "All $($AdminMembers.Count) Global Admin(s) have at least one strong MFA method registered." `
            -Evidence    ($evidenceObj | ConvertTo-Json -Compress) `
            -Remediation "No action required. Consider enforcing phishing-resistant MFA (FIDO2 or Authenticator with number matching) via Conditional Access Authentication Strength policy."

    } else {
        return New-FindingObject `
            -CISControl  "5.2.2.1" `
            -CISLevel    "L1" `
            -Title       "MFA Enabled for All Global Admins" `
            -Status      "Fail" `
            -Severity    "High" `
            -Module      "GlobalAdminRoles" `
            -Detail      "$($mfaMissing.Count) of $($AdminMembers.Count) Global Admin(s) have NO strong MFA method registered: $($mfaMissing -join ', ')." `
            -Evidence    ($evidenceObj | ConvertTo-Json -Compress) `
            -Remediation "Enforce MFA registration via a Conditional Access policy targeting all users with admin roles. Use Authentication Strength requiring phishing-resistant MFA. See CIS 5.2.2.1."
    }
}
#endregion

#region --- CHECK CIS 5.3.4: PIM Approval Required for Global Admin Activation ---
function Test-CIS534-PIMApprovalRequired {
    <#
    .SYNOPSIS
        CIS 5.3.4 (L2) - Ensure approval is required for Global Administrator role activation via PIM.
    .DESCRIPTION
        Queries the PIM role management policy assigned to the Global Administrator role
        and checks whether the Approval_EndUser_Assignment rule has isApprovalRequired = true.
        Returns Warning (not Fail) if PIM is unlicensed or not configured, since the
        absence may reflect licensing rather than misconfiguration.
    .NOTES
        Requires Azure AD P2 / Entra ID Governance license for PIM.
    #>

    Write-Host "[*] CIS 5.3.4 - Checking PIM approval requirement for Global Admin activation..." -ForegroundColor Cyan

    $findings = @()

    # Step 1: Get Global Administrator role definition ID
    $globalAdminRole = Invoke-MgGraphRequest -Method GET `
        -Uri "https://graph.microsoft.com/v1.0/roleManagement/directory/roleDefinitions?`$filter=displayName eq 'Global Administrator'" |
        Select-Object -ExpandProperty value | Select-Object -First 1

    if (-not $globalAdminRole) {
        return New-FindingObject `
            -CISControl  "5.3.4" `
            -CISLevel    "L2" `
            -Title       "PIM Approval Required for Global Admin Activation" `
            -Status      "Warning" `
            -Severity    "High" `
            -Module      "GlobalAdminRoles" `
            -Detail      "Could not retrieve Global Administrator role definition. PIM may not be licensed or the role definition API is unavailable." `
            -Evidence    "" `
            -Remediation "Ensure Azure AD P2 or Entra ID Governance license is active. Verify PIM is enabled in the tenant."
    }

    # Step 2: Find the PIM policy assignment for this role
    $policyAssignment = Invoke-MgGraphRequest -Method GET `
        -Uri "https://graph.microsoft.com/v1.0/policies/roleManagementPolicyAssignments?`$filter=roleDefinitionId eq '$($globalAdminRole.id)' and scopeType eq 'DirectoryRole' and scopeId eq '/'" |
        Select-Object -ExpandProperty value | Select-Object -First 1

    if (-not $policyAssignment) {
        return New-FindingObject `
            -CISControl  "5.3.4" `
            -CISLevel    "L2" `
            -Title       "PIM Approval Required for Global Admin Activation" `
            -Status      "Warning" `
            -Severity    "High" `
            -Module      "GlobalAdminRoles" `
            -Detail      "No PIM policy assignment found for Global Administrator. The role may be permanently assigned with no PIM eligibility configured." `
            -Evidence    ($globalAdminRole | ConvertTo-Json -Compress) `
            -Remediation "Enable PIM for the Global Administrator role. Convert permanent assignments to eligible assignments. See CIS 5.3.4."
    }

    # Step 3: Pull the policy rules
    $policyRules = Invoke-MgGraphRequest -Method GET `
        -Uri "https://graph.microsoft.com/v1.0/policies/roleManagementPolicies/$($policyAssignment.policyId)/rules" |
        Select-Object -ExpandProperty value

    $approvalRule    = $policyRules | Where-Object { $_.id -eq "Approval_EndUser_Assignment" }
    $approvalEnabled = $approvalRule.setting.isApprovalRequired

    $evidenceObj = [PSCustomObject]@{
        RoleDefinitionId  = $globalAdminRole.id
        PolicyId          = $policyAssignment.policyId
        ApprovalRuleId    = $approvalRule.id
        IsApprovalRequired = $approvalEnabled
    }

    if ($approvalEnabled -eq $true) {
        return New-FindingObject `
            -CISControl  "5.3.4" `
            -CISLevel    "L2" `
            -Title       "PIM Approval Required for Global Admin Activation" `
            -Status      "Pass" `
            -Severity    "High" `
            -Module      "GlobalAdminRoles" `
            -Detail      "PIM policy requires approval before Global Administrator role can be activated. isApprovalRequired = true." `
            -Evidence    ($evidenceObj | ConvertTo-Json -Compress) `
            -Remediation "No action required. Periodically review the designated approvers to ensure they are current."

    } else {
        return New-FindingObject `
            -CISControl  "5.3.4" `
            -CISLevel    "L2" `
            -Title       "PIM Approval Required for Global Admin Activation" `
            -Status      "Fail" `
            -Severity    "High" `
            -Module      "GlobalAdminRoles" `
            -Detail      "PIM policy does NOT require approval for Global Administrator activation. isApprovalRequired = false. Any eligible user can self-activate the role." `
            -Evidence    ($evidenceObj | ConvertTo-Json -Compress) `
            -Remediation "In Entra ID > PIM > Roles > Global Administrator > Settings, enable 'Require approval to activate' and designate at least one approver. See CIS 5.3.4."
    }
}

#######################################
#region --- MAIN: Invoke-GlobalAdminAssessment ---
function Invoke-GlobalAdminAssessment {
    <#
    .SYNOPSIS
        Main entry point for the Global Admin Role Assignments assessment module.
    .DESCRIPTION
        Orchestrates all CIS checks for Global Administrator role assignments.
        Returns a unified findings array compatible with the toolkit reporting framework.
    .OUTPUTS
        Array of PSCustomObjects (finding objects) for all 5 CIS controls.
    .EXAMPLE
        Connect-MgGraph -Scopes "RoleManagement.Read.All","Directory.Read.All",
                                 "UserAuthenticationMethod.Read.All",
                                 "RoleManagementPolicy.Read.AzureAD"
        $findings = Invoke-GlobalAdminAssessment
        $findings | Export-Csv -Path ".\reports\GlobalAdmin_Findings.csv" -NoTypeInformation
    #>

    Write-Host "`n============================================" -ForegroundColor Yellow
    Write-Host "  MODULE: Global Admin Role Assignments"      -ForegroundColor Yellow
    Write-Host "  Severity: HIGH"                             -ForegroundColor Yellow
    Write-Host "  CIS Controls: 1.1.1 | 1.1.2 | 1.1.3 | 5.2.2.1 | 5.3.4" -ForegroundColor Yellow
    Write-Host "============================================`n" -ForegroundColor Yellow

    $allFindings = @()

    # --- Data Collection (one API call, shared across checks) ---
    $globalAdmins = Get-GlobalAdminMembers

    # --- Run CIS Checks ---
    $allFindings += Test-CIS111-CloudOnlyAdmins          -AdminMembers $globalAdmins
    $allFindings += Test-CIS112-EmergencyAccessAccounts  -AdminMembers $globalAdmins
    $allFindings += Test-CIS113-AdminCount               -AdminMembers $globalAdmins
    $allFindings += Test-CIS5221-MFAForAdmins            -AdminMembers $globalAdmins
    $allFindings += Test-CIS534-PIMApprovalRequired      # Queries PIM independently

    # --- Console Summary ---
    Write-Host "`n--- Assessment Summary ---" -ForegroundColor Yellow
    $passCount    = ($allFindings | Where-Object { $_.Status -eq "Pass"    }).Count
    $failCount    = ($allFindings | Where-Object { $_.Status -eq "Fail"    }).Count
    $warningCount = ($allFindings | Where-Object { $_.Status -eq "Warning" }).Count

    $allFindings | ForEach-Object {
        $color = switch ($_.Status) {
            "Pass"    { "Green"  }
            "Fail"    { "Red"    }
            "Warning" { "Yellow" }
            default   { "White"  }
        }
        Write-Host "  [$($_.Status.ToUpper().PadRight(7))] CIS $($_.CISControl) — $($_.Title)" -ForegroundColor $color
    }

    Write-Host "`n  Results: $passCount Pass | $failCount Fail | $warningCount Warning" -ForegroundColor Cyan
    Write-Host "[*] Global Admin module complete.`n" -ForegroundColor Cyan

    return $allFindings
}
#endregion



# 1. Connect to Microsoft Graph
Connect-MgGraph -Scopes "RoleManagement.Read.All","Directory.Read.All","UserAuthenticationMethod.Read.All","RoleManagementPolicy.Read.Directory" -TenantId "0f7c66dd-58b8-443f-98b6-f6086afd779a" -Environment Global -UseDeviceAuthentication

# 2. Dot-source the module
. "C:\Users\sbrown\Desktop\entraguard\modules\globalAdmin.ps1"

# 3. Run the assessment
$findings = Invoke-GlobalAdminAssessment

# 4. Export results
$findings | Export-Csv -Path "C:\Users\sbrown\Desktop\entraguard\reports\GlobalAdmin_Findings.csv" -NoTypeInformation

# 5. Preview in console
$findings | Format-Table CISControl, Status, Title -AutoSize




#Connect-MgGraph -Scopes "RoleManagement.Read.All","Directory.Read.All","UserAuthenticationMethod.Read.All","RoleManagementPolicy.Read.Directory" -TenantId "0f7c66dd-58b8-443f-98b6-f6086afd779a" -Environment Global -UseDeviceAuthentication

