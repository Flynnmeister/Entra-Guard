# modules/over-permissioned-groups.ps1
# MODULE: Over-Permissioned Groups & Role Assignments
# CIS: 1.2.1, 5.3.1 (L2), 5.3.3, 5.3.4/5.3.5
# NOTE: Do NOT call Connect-MgGraph here; connection is handled by menu.ps1.

param(
    [int]$LargeGroupThreshold = 10
)

. "$PSScriptRoot\..\core\config.ps1"
. "$PSScriptRoot\..\core\reporting-helpers.ps1"

function Invoke-OverPermissionedGroupsAssessment {
    Write-Host "`n===============================================" -ForegroundColor Yellow
    Write-Host "  MODULE: Over-Permissioned Groups & Role Assignments" -ForegroundColor Yellow
    Write-Host "  CIS Controls: 1.2.1, 5.3.1 (L2), 5.3.3, 5.3.4/5.3.5"  -ForegroundColor Yellow
    Write-Host "  Threshold: Large group = $LargeGroupThreshold+ members" -ForegroundColor Yellow
    Write-Host "===============================================`n" -ForegroundColor Yellow

    $allFindings = @()

    # ---------- Step 1: Role-assignable groups ----------
    Write-Host "[*] Listing role-assignable groups (isAssignableToRole eq true) ..." -ForegroundColor Cyan

    try {
        $groups = Get-MgGroup -All -Filter "isAssignableToRole eq true" `
            -Property "id,displayName,description,securityEnabled,mailEnabled,groupTypes,isAssignableToRole" |
            Select-Object id,displayName,description,securityEnabled,mailEnabled,
                @{N="groupTypes";E={($_.GroupTypes -join ";")}},
                isAssignableToRole
    }
    catch {
        $errorMessage = $_.Exception.Message

        $allFindings += New-FindingObject `
            -CISControl  "1.2.1" `
            -CISLevel    "L1" `
            -Title       "Role-assignable groups inventory" `
            -Status      "Warning" `
            -Severity    "Medium" `
            -Module      "OverPermissionedGroups" `
            -Detail      "Unable to enumerate role-assignable groups (isAssignableToRole eq true). Graph query failed: $errorMessage" `
            -Evidence    "Get-MgGroup -Filter 'isAssignableToRole eq true' call failed." `
            -Remediation "Ensure Directory.Read.All is granted and retry. Without this inventory, group-based privilege risk cannot be fully assessed."

        # Summary and return early
        $passCount    = 0
        $failCount    = 0
        $warningCount = 1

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
        Write-Host "[*] OverPermissionedGroups module complete (partial evaluation due to API error).`n" -ForegroundColor Cyan

        return $allFindings
    }

    $groupCount = ($groups | Measure-Object).Count

    if ($groupCount -eq 0) {
        $allFindings += New-FindingObject `
            -CISControl  "1.2.1" `
            -CISLevel    "L1" `
            -Title       "Role-assignable groups present" `
            -Status      "Pass" `
            -Severity    "Informational" `
            -Module      "OverPermissionedGroups" `
            -Detail      "No role-assignable groups (isAssignableToRole eq true) were found. Group-based privileged access risk is reduced." `
            -Evidence    "Get-MgGroup -Filter 'isAssignableToRole eq true' returned zero groups." `
            -Remediation "No action required. Continue to enforce least privilege when creating new role-assignable groups."

        # Summary for the no-group scenario
        $passCount    = 1
        $failCount    = 0
        $warningCount = 0

        Write-Host "`n--- Assessment Summary ---" -ForegroundColor Yellow
        foreach ($finding in $allFindings) {
            $color = "Green"
            Write-Host "  [PASS   ] CIS $($finding.CISControl) - $($finding.Title)" -ForegroundColor $color
        }

        Write-Host "`n  Results: $passCount Pass | $failCount Fail | $warningCount Warning" -ForegroundColor Cyan
        Write-Host "[*] OverPermissionedGroups module complete.`n" -ForegroundColor Cyan

        return $allFindings
    }

    # ---------- Step 2: Member counts ----------
    Write-Host "[*] Counting members in each role-assignable group ..." -ForegroundColor Cyan

    $memberCounts = foreach ($g in $groups) {
        $count = (Get-MgGroupMember -All -GroupId $g.id -ErrorAction SilentlyContinue | Measure-Object).Count
        [PSCustomObject]@{
            groupId     = $g.id
            groupName   = $g.displayName
            memberCount = $count
        }
    }

    # Build evidence summary (top 10 by size)
    $topGroupsEvidence = ($memberCounts |
        Sort-Object memberCount -Descending |
        Select-Object -First 10 |
        ForEach-Object { "{0} (Id: {1}, Members: {2})" -f $_.groupName, $_.groupId, $_.memberCount }) -join "; "

    # ---------- Step 3: Role assignments for each group principal ----------
    Write-Host "[*] Mapping directory role assignments to groups (principalId = groupId) ..." -ForegroundColor Cyan

    $roleMap = @()

    foreach ($g in $groups) {
        $assignments = Get-MgRoleManagementDirectoryRoleAssignment -All -Filter "principalId eq '$($g.id)'" `
            -Property "id,principalId,roleDefinitionId,directoryScopeId" -ErrorAction SilentlyContinue

        if (-not $assignments -or $assignments.Count -eq 0) {
            $roleMap += [PSCustomObject]@{
                groupId         = $g.id
                groupName       = $g.displayName
                roleAssignmentId = ""
                roleName        = ""
                roleDefinitionId = ""
                directoryScopeId = ""
            }
            continue
        }

        foreach ($a in $assignments) {
            $roleName = ""
            try {
                $roleName = (Get-MgRoleManagementDirectoryRoleDefinition -UnifiedRoleDefinitionId $a.RoleDefinitionId).DisplayName
            }
            catch {
                $roleName = $a.RoleDefinitionId
            }

            $roleMap += [PSCustomObject]@{
                groupId          = $g.id
                groupName        = $g.displayName
                roleAssignmentId = $a.id
                roleName         = $roleName
                roleDefinitionId = $a.roleDefinitionId
                directoryScopeId = $a.directoryScopeId
            }
        }
    }

    # ---------- Step 4: Flag over-permissioned (>= threshold AND has role) ----------
    Write-Host "[*] Evaluating over-permissioned risk (large membership + privileged role assignment) ..." -ForegroundColor Cyan

    $joined = foreach ($mc in $memberCounts) {
        $roles = $roleMap | Where-Object { $_.groupId -eq $mc.groupId -and $_.roleName -ne "" }
        [PSCustomObject]@{
            groupName    = $mc.groupName
            groupId      = $mc.groupId
            memberCount  = $mc.memberCount
            roles        = (($roles | Select-Object -ExpandProperty roleName -Unique) -join "; ")
            hasRole      = [bool]($roles.Count -gt 0)
            overPermFlag = [bool]($mc.memberCount -ge $LargeGroupThreshold -and $roles.Count -gt 0)
        }
    }

    $overPerm = $joined | Where-Object { $_.overPermFlag -eq $true }
    $overPermCount = ($overPerm | Measure-Object).Count

    if ($overPermCount -gt 0) {
        $overPermEvidence = ($overPerm |
            Select-Object -First 10 |
            ForEach-Object { "{0} (Id: {1}, Members: {2}, Roles: {3})" -f $_.groupName, $_.groupId, $_.memberCount, $_.roles }) -join "; "

        $allFindings += New-FindingObject `
            -CISControl  "1.2.1" `
            -CISLevel    "L1" `
            -Title       "Role-assignable groups grant privileged access too broadly" `
            -Status      "Fail" `
            -Severity    "High" `
            -Module      "OverPermissionedGroups" `
            -Detail      "Detected $overPermCount role-assignable group(s) with >= $LargeGroupThreshold members AND at least one privileged role assignment. This violates least privilege and increases lateral movement risk." `
            -Evidence    "Flagged groups (up to 10): $overPermEvidence" `
            -Remediation "Reduce membership size of role-assignable groups, split duties across smaller scoped groups, and review role assignments to ensure only tightly controlled groups hold privileged roles."
    }
    else {
        $allFindings += New-FindingObject `
            -CISControl  "1.2.1" `
            -CISLevel    "L1" `
            -Title       "Role-assignable groups grant privileged access too broadly" `
            -Status      "Pass" `
            -Severity    "Informational" `
            -Module      "OverPermissionedGroups" `
            -Detail      "No role-assignable groups met the large-membership (>= $LargeGroupThreshold) plus privileged role assignment criteria." `
            -Evidence    "Top role-assignable groups by membership (up to 10): $topGroupsEvidence" `
            -Remediation "No immediate action required. Continue monitoring for group growth and new privileged role assignments."
    }

    # ---------- Governance placeholder findings ----------
    $allFindings += New-FindingObject `
        -CISControl  "5.3.1 (L2)" `
        -CISLevel    "L2" `
        -Title       "Privileged Identity Management used for role assignment" `
        -Status      "Warning" `
        -Severity    "Medium" `
        -Module      "OverPermissionedGroups" `
        -Detail      "PIM enablement and configuration for role-assignable groups is not directly validated by this script." `
        -Evidence    "This module focuses on group size and role assignment mapping only." `
        -Remediation "In Entra ID > Identity Governance > Privileged Identity Management, verify that privileged roles assigned to groups are governed by PIM (eligible, JIT activation, approval, and MFA)."

    $allFindings += New-FindingObject `
        -CISControl  "5.3.3" `
        -CISLevel    "L1" `
        -Title       "Access reviews for privileged roles configured" `
        -Status      "Warning" `
        -Severity    "Medium" `
        -Module      "OverPermissionedGroups" `
        -Detail      "This module does not directly evaluate whether access reviews are configured for role-assignable groups with privileged roles." `
        -Evidence    "Group and role data was collected, but review schedules were not queried." `
        -Remediation "Use the Access Reviews module and Entra ID Identity Governance to ensure recurring access reviews exist for groups with privileged role assignments."

    $allFindings += New-FindingObject `
        -CISControl  "5.3.4/5.3.5" `
        -CISLevel    "L2" `
        -Title       "Approval requirements for privileged activation" `
        -Status      "Warning" `
        -Severity    "Medium" `
        -Module      "OverPermissionedGroups" `
        -Detail      "This module does not directly validate PIM approval workflows for activation of roles assigned to groups." `
        -Evidence    "Role assignments were mapped, but PIM policy settings were not queried." `
        -Remediation "In PIM settings, verify that privileged role activations (especially those assignable via groups) require approval and MFA, with limited activation duration per CIS 5.3.4/5.3.5."

    # ---------- Summary ----------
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
    Write-Host "[*] OverPermissionedGroups module complete.`n" -ForegroundColor Cyan

    return $allFindings
}
