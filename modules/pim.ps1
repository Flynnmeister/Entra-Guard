# modules/pim.ps1
# CIS M365 Benchmark: 5.3.1 | 5.3.4 | 5.3.5

. "$PSScriptRoot\..\core\config.ps1"
. "$PSScriptRoot\..\core\reporting-helpers.ps1"

#region --- HELPER: Get PIM Role Eligibility Schedules ---
function Get-PIMEligibleRoles {
    <#
    .SYNOPSIS
        Fetches all PIM eligible role assignment schedules from the directory.
    .DESCRIPTION
        Retrieves role eligibility schedules via the roleManagement Graph API with
        pagination support. Used by Test-CIS531 to confirm PIM is actively in use.
    #>
    Write-Host "[*] Fetching PIM eligible role schedules..." -ForegroundColor Cyan

    $uri           = "https://graph.microsoft.com/v1.0/roleManagement/directory/roleEligibilitySchedules"
    $allSchedules  = @()
    do {
        $response      = Invoke-MgGraphRequest -Method GET -Uri $uri
        $allSchedules += $response.value
        $uri           = $response.'@odata.nextLink'
    } while ($uri)

    if ($allSchedules.Count -eq 0) {
        Write-Warning "[!] No eligible role schedules found or PIM is not configured in this tenant."
        return @()
    }

    Write-Host "[+] Found $($allSchedules.Count) eligible role schedule(s)." -ForegroundColor Green
    return $allSchedules
}
#endregion

#region --- HELPER: Get All Role Definitions ---
function Get-AllRoleDefinitions {
    <#
    .SYNOPSIS
        Fetches all directory role definitions with pagination support.
    .DESCRIPTION
        Pre-fetches role definitions once at the Invoke- level and passes them
        into helper functions to avoid redundant API calls per CIS check.
    #>
    Write-Host "[*] Fetching directory role definitions..." -ForegroundColor Cyan

    $uri         = "https://graph.microsoft.com/v1.0/roleManagement/directory/roleDefinitions"
    $allRoleDefs = @()
    do {
        $response     = Invoke-MgGraphRequest -Method GET -Uri $uri
        $allRoleDefs += $response.value
        $uri          = $response.'@odata.nextLink'
    } while ($uri)

    Write-Host "[+] Found $($allRoleDefs.Count) role definition(s)." -ForegroundColor Green
    return $allRoleDefs
}
#endregion

#region --- HELPER: Get PIM Approval Rule for a Role ---
function Get-PIMApprovalRule {
    <#
    .SYNOPSIS
        Retrieves the PIM Approval_EndUser_Assignment rule for a given role name.
    .DESCRIPTION
        Looks up the role definition ID from a pre-fetched list, finds the PIM policy
        assignment scoped to that role, then returns the approval rule object.
        Returns null if the role is not found or PIM is not licensed.
    .PARAMETER RoleName
        Display name of the role to check (e.g., "Global Administrator").
    .PARAMETER RoleDefinitions
        Array of role definition objects pre-fetched by Get-AllRoleDefinitions.
    #>
    param (
        [Parameter(Mandatory)][string]$RoleName,
        [Parameter(Mandatory)][array]$RoleDefinitions
    )

    $roleDef = $RoleDefinitions | Where-Object { $_.displayName -eq $RoleName }
    if (-not $roleDef) { return $null }

    try {
        $policyAssignment = (Invoke-MgGraphRequest -Method GET -Uri `
            "https://graph.microsoft.com/v1.0/policies/roleManagementPolicyAssignments?`$filter=scopeId eq '/' and scopeType eq 'DirectoryRole' and roleDefinitionId eq '$($roleDef.id)'").value |
            Select-Object -First 1

        if (-not $policyAssignment) { return $null }

        $rules = (Invoke-MgGraphRequest -Method GET -Uri `
            "https://graph.microsoft.com/v1.0/policies/roleManagementPolicies/$($policyAssignment.policyId)/rules").value

        return $rules | Where-Object { $_.id -eq "Approval_EndUser_Assignment" }
    } catch {
        Write-Warning "[!] Failed to retrieve PIM policy for '$RoleName'. Entra ID P2 or Governance license may be required. Error: $_"
        return $null
    }
}
#endregion

#region --- CIS 5.3.1: Ensure PIM is used to manage roles ---
function Test-CIS531-PIMInUse {
    <#
    .SYNOPSIS
        CIS 5.3.1 (L2) - Ensure Privileged Identity Management is used to manage roles.
    .DESCRIPTION
        Validates that at least one PIM eligible role schedule exists in the tenant.
        The presence of eligible schedules confirms PIM is actively configured and
        being used to govern privileged role assignments with just-in-time activation
        rather than permanent standing access.
    .PARAMETER EligibleRoles
        Array of PIM eligible role schedule objects pre-fetched by Invoke-PIMAssessment.
    #>
    param (
        [Parameter(Mandatory)][array]$EligibleRoles
    )

    Write-Host "[*] CIS 5.3.1 - Checking if PIM is in use for role management..." -ForegroundColor Cyan

    $evidence = [PSCustomObject]@{
        EligibleRoleScheduleCount = $EligibleRoles.Count
    } | ConvertTo-Json -Compress -Depth 5

    if ($EligibleRoles.Count -gt 0) {
        return New-FindingObject `
            -CISControl  "5.3.1" `
            -CISLevel    "L2" `
            -Title       "Privileged Identity Management Is Used to Manage Roles" `
            -Status      "Pass" `
            -Severity    "High" `
            -Module      "PIM" `
            -Detail      "$($EligibleRoles.Count) eligible role schedule(s) detected. PIM is actively in use for just-in-time role activation." `
            -Evidence    $evidence `
            -Remediation "No action required. Periodically review eligible role assignments to ensure all privileged roles are governed through PIM."
    } else {
        return New-FindingObject `
            -CISControl  "5.3.1" `
            -CISLevel    "L2" `
            -Title       "Privileged Identity Management Is Used to Manage Roles" `
            -Status      "Fail" `
            -Severity    "High" `
            -Module      "PIM" `
            -Detail      "No eligible role schedules found. PIM does not appear to be in use. Privileged roles may be permanently assigned as standing access." `
            -Evidence    $evidence `
            -Remediation "Enable PIM in Entra ID and convert standing privileged role assignments to Eligible (just-in-time). Require MFA and approval on activation. See CIS 5.3.1."
    }
}
#endregion

#region --- CIS 5.3.4: Ensure approval is required for Global Administrator activation ---
function Test-CIS534-GlobalAdminApproval {
    <#
    .SYNOPSIS
        CIS 5.3.4 (L2) - Ensure approval is required for Global Administrator role activation.
    .DESCRIPTION
        Retrieves the PIM role management policy for the Global Administrator role and
        checks whether the Approval_EndUser_Assignment rule has isApprovalRequired set
        to true. Without approval enforcement, any eligible user can self-activate the
        most privileged role in the tenant without oversight.
    .PARAMETER RoleDefinitions
        Array of role definition objects pre-fetched by Invoke-PIMAssessment.
    #>
    param (
        [Parameter(Mandatory)][array]$RoleDefinitions
    )

    Write-Host "[*] CIS 5.3.4 - Checking PIM approval requirement for Global Administrator activation..." -ForegroundColor Cyan

    $approvalRule = Get-PIMApprovalRule -RoleName "Global Administrator" -RoleDefinitions $RoleDefinitions

    if (-not $approvalRule) {
        return New-FindingObject `
            -CISControl  "5.3.4" `
            -CISLevel    "L2" `
            -Title       "Approval Required for Global Administrator Activation" `
            -Status      "Warning" `
            -Severity    "High" `
            -Module      "PIM" `
            -Detail      "No PIM policy or approval rule found for Global Administrator. PIM may not be licensed or the role has no eligible assignments configured." `
            -Evidence    "" `
            -Remediation "Ensure Entra ID P2 or Entra ID Governance license is active. Enable PIM and configure the Global Administrator role with an approval requirement. See CIS 5.3.4."
    }

    $evidence = [PSCustomObject]@{
        RoleName          = "Global Administrator"
        IsApprovalRequired = $approvalRule.setting.isApprovalRequired
    } | ConvertTo-Json -Compress -Depth 5

    if ($approvalRule.setting.isApprovalRequired -eq $true) {
        return New-FindingObject `
            -CISControl  "5.3.4" `
            -CISLevel    "L2" `
            -Title       "Approval Required for Global Administrator Activation" `
            -Status      "Pass" `
            -Severity    "High" `
            -Module      "PIM" `
            -Detail      "PIM policy requires approval before the Global Administrator role can be activated. isApprovalRequired = true." `
            -Evidence    $evidence `
            -Remediation "No action required. Periodically review designated approvers to ensure they are current and appropriate."
    } else {
        return New-FindingObject `
            -CISControl  "5.3.4" `
            -CISLevel    "L2" `
            -Title       "Approval Required for Global Administrator Activation" `
            -Status      "Fail" `
            -Severity    "High" `
            -Module      "PIM" `
            -Detail      "PIM policy does NOT require approval for Global Administrator activation. isApprovalRequired = false. Any eligible user can self-activate the role without oversight." `
            -Evidence    $evidence `
            -Remediation "In Entra ID -> PIM -> Roles -> Global Administrator -> Settings, enable 'Require approval to activate' and designate at least one approver. See CIS 5.3.4."
    }
}
#endregion

#region --- CIS 5.3.5: Ensure approval is required for Privileged Role Administrator activation ---
function Test-CIS535-PrivRoleAdminApproval {
    <#
    .SYNOPSIS
        CIS 5.3.5 (L2) - Ensure approval is required for Privileged Role Administrator activation.
    .DESCRIPTION
        Retrieves the PIM role management policy for the Privileged Role Administrator
        role and checks whether the Approval_EndUser_Assignment rule has
        isApprovalRequired set to true. This role can modify other privileged role
        assignments, making unapproved self-activation a critical security gap.
    .PARAMETER RoleDefinitions
        Array of role definition objects pre-fetched by Invoke-PIMAssessment.
    #>
    param (
        [Parameter(Mandatory)][array]$RoleDefinitions
    )

    Write-Host "[*] CIS 5.3.5 - Checking PIM approval requirement for Privileged Role Administrator activation..." -ForegroundColor Cyan

    $approvalRule = Get-PIMApprovalRule -RoleName "Privileged Role Administrator" -RoleDefinitions $RoleDefinitions

    if (-not $approvalRule) {
        return New-FindingObject `
            -CISControl  "5.3.5" `
            -CISLevel    "L2" `
            -Title       "Approval Required for Privileged Role Administrator Activation" `
            -Status      "Warning" `
            -Severity    "High" `
            -Module      "PIM" `
            -Detail      "No PIM policy or approval rule found for Privileged Role Administrator. PIM may not be licensed or the role has no eligible assignments configured." `
            -Evidence    "" `
            -Remediation "Ensure Entra ID P2 or Entra ID Governance license is active. Enable PIM and configure the Privileged Role Administrator role with an approval requirement. See CIS 5.3.5."
    }

    $evidence = [PSCustomObject]@{
        RoleName           = "Privileged Role Administrator"
        IsApprovalRequired = $approvalRule.setting.isApprovalRequired
    } | ConvertTo-Json -Compress -Depth 5

    if ($approvalRule.setting.isApprovalRequired -eq $true) {
        return New-FindingObject `
            -CISControl  "5.3.5" `
            -CISLevel    "L2" `
            -Title       "Approval Required for Privileged Role Administrator Activation" `
            -Status      "Pass" `
            -Severity    "High" `
            -Module      "PIM" `
            -Detail      "PIM policy requires approval before the Privileged Role Administrator role can be activated. isApprovalRequired = true." `
            -Evidence    $evidence `
            -Remediation "No action required. Periodically review designated approvers to ensure they are current and appropriate."
    } else {
        return New-FindingObject `
            -CISControl  "5.3.5" `
            -CISLevel    "L2" `
            -Title       "Approval Required for Privileged Role Administrator Activation" `
            -Status      "Fail" `
            -Severity    "High" `
            -Module      "PIM" `
            -Detail      "PIM policy does NOT require approval for Privileged Role Administrator activation. isApprovalRequired = false. This role can modify other privileged role assignments, making unapproved self-activation a critical risk." `
            -Evidence    $evidence `
            -Remediation "In Entra ID -> PIM -> Roles -> Privileged Role Administrator -> Settings, enable 'Require approval to activate' and designate at least one approver. See CIS 5.3.5."
    }
}
#endregion

#region --- MAIN: Invoke-PIMAssessment ---
function Invoke-PIMAssessment {
    <#
    .SYNOPSIS
        Main entry point for the Privileged Identity Management assessment module.
    .DESCRIPTION
        Orchestrates all CIS checks for PIM configuration, role activation approval
        requirements, and just-in-time access enforcement.
        Returns a unified findings array compatible with the toolkit reporting framework.
    .OUTPUTS
        Array of PSCustomObjects (finding objects) for all 3 CIS controls.
    .EXAMPLE
        $findings = Invoke-PIMAssessment
        $findings | Export-Csv -Path ".\reports\PIM_Findings.csv" -NoTypeInformation
    #>

    Write-Host "`n============================================" -ForegroundColor Yellow
    Write-Host "  MODULE: Privileged Identity Management"     -ForegroundColor Yellow
    Write-Host "  CIS Controls: 5.3.1 | 5.3.4 | 5.3.5"      -ForegroundColor Yellow
    Write-Host "============================================`n" -ForegroundColor Yellow

    $eligibleRoles   = Get-PIMEligibleRoles
    $roleDefinitions = Get-AllRoleDefinitions

    $allFindings = @(
        Test-CIS531-PIMInUse              -EligibleRoles   $eligibleRoles
        Test-CIS534-GlobalAdminApproval   -RoleDefinitions $roleDefinitions
        Test-CIS535-PrivRoleAdminApproval -RoleDefinitions $roleDefinitions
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
    Write-Host "[*] Privileged Identity Management module complete.`n" -ForegroundColor Cyan

    return $allFindings
}
#endregion
