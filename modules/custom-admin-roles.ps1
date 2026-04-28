# modules/custom-admin-roles.ps1
# CIS Azure Foundations Benchmark: 5.23


. "$PSScriptRoot\..\core\config.ps1"
. "$PSScriptRoot\..\core\reporting-helpers.ps1"


#region --- HELPER: Resolve Actions from role (handles Az breaking change) ---
function Get-RoleActions {
    <#
    .SYNOPSIS
        Resolves the Actions array from a role definition, handling both old and new Az schema.
    .DESCRIPTION
        Az.Resources 10.0.0 / Az 16.0.0 moves Actions out of the top-level role object
        into Permissions[n].Actions. This helper reads from whichever location is populated
        so the module works on both old and new Az versions.
    #>
    param ([Parameter(Mandatory)][object]$Role)

    # New schema: Permissions[n].Actions (Az.Resources >= 10.0.0)
    if ($Role.PSObject.Properties['Permissions'] -and $Role.Permissions) {
        $actions = @($Role.Permissions | ForEach-Object { $_.Actions } | Where-Object { $_ })
        if ($actions.Count -gt 0) { return $actions }
    }

    # Old schema: top-level Actions property
    if ($Role.PSObject.Properties['Actions'] -and $Role.Actions) {
        return @($Role.Actions)
    }

    return @()
}

function Get-RoleNotActions {
    param ([Parameter(Mandatory)][object]$Role)

    if ($Role.PSObject.Properties['Permissions'] -and $Role.Permissions) {
        $notActions = @($Role.Permissions | ForEach-Object { $_.NotActions } | Where-Object { $_ })
        if ($notActions.Count -gt 0) { return $notActions }
    }

    if ($Role.PSObject.Properties['NotActions'] -and $Role.NotActions) {
        return @($Role.NotActions)
    }

    return @()
}
#endregion


#region --- HELPER: Get Custom Role Definitions at Subscription Scope ---
function Get-CustomSubscriptionRoles {
    <#
    .SYNOPSIS
        Retrieves all custom RBAC role definitions scoped to the current Azure subscription.
    #>

    if (-not (Get-Command Get-AzRoleDefinition -ErrorAction SilentlyContinue)) {
        Write-Host "[*] Importing Az.Resources module..." -ForegroundColor DarkGray
        Import-Module Az.Resources -ErrorAction Stop
    }

    $ctx      = Get-AzContext
    $subId    = $ctx.Subscription.Id
    $subName  = $ctx.Subscription.Name
    $subScope = "/subscriptions/$subId"

    Write-Host "[*] Fetching custom role definitions for subscription: $subName ($subId)..." -ForegroundColor Cyan

    # Suppress the breaking change warning -- we handle both schemas in Get-RoleActions
    $null = $null
    $subScopedRoles = @(
        Get-AzRoleDefinition -WarningAction SilentlyContinue |
        Where-Object { $_.IsCustom -eq $true } |
        Where-Object {
            $_.AssignableScopes | Where-Object {
                $_ -eq $subScope -or
                $_ -eq "/" -or
                $_ -like "/providers/Microsoft.Management/managementGroups/*"
            }
        }
    )

    Write-Host "[+] Found $($subScopedRoles.Count) custom role(s) scoped to this subscription." -ForegroundColor Green

    return $subScopedRoles
}
#endregion


#region --- CIS 5.23: No Custom Subscription Administrator Roles ---
function Test-CIS523-NoCustomAdminRoles {
    <#
    .SYNOPSIS
        CIS 5.23 (L1) - Ensure that no custom subscription administrator roles exist.
    #>
    param (
        # AllowEmptyCollection: empty array is valid (means no custom roles = PASS)
        [Parameter()][AllowEmptyCollection()][array]$CustomRoles = @()
    )

    Write-Host "[*] CIS 5.23 - Checking for custom roles with wildcard (*) actions..." -ForegroundColor Cyan

    $ctx     = Get-AzContext
    $subId   = $ctx.Subscription.Id
    $subName = $ctx.Subscription.Name

    $exactWildcards = @("*", "*/write", "*/delete", "*/action", "*/*")

    $flaggedRoles = @()

    foreach ($role in $CustomRoles) {

        $actions = Get-RoleActions -Role $role

        # Flag exact wildcards AND any action ending in /* (e.g. Microsoft.KeyVault/vaults/*)
        $offending = @($actions | Where-Object {
            ($exactWildcards -contains $_) -or ($_ -match '/\*$')
        } | Select-Object -Unique)

        if ($offending.Count -eq 0) { continue }

        $notActions  = Get-RoleNotActions -Role $role
        $assignments = @(Get-AzRoleAssignment -RoleDefinitionId $role.Id -ErrorAction SilentlyContinue)

        $assignees = @($assignments | ForEach-Object {
            [PSCustomObject]@{
                DisplayName = $_.DisplayName
                SignInName  = $_.SignInName
                ObjectId    = $_.ObjectId
                ObjectType  = $_.ObjectType
                Scope       = $_.Scope
            }
        })

        $flaggedRoles += [PSCustomObject]@{
            RoleName         = $role.Name
            RoleId           = $role.Id
            OffendingActions = ($offending   -join "; ")
            AllActions       = ($actions     -join "; ")
            NotActions       = ($notActions  -join "; ")
            AssignableScopes = ($role.AssignableScopes -join "; ")
            AssigneeCount    = $assignees.Count
            Assignees        = $assignees
        }
    }

    $evidence = [PSCustomObject]@{
        SubscriptionId   = $subId
        SubscriptionName = $subName
        TotalCustomRoles = $CustomRoles.Count
        FlaggedRoleCount = $flaggedRoles.Count
        FlaggedRoles     = $flaggedRoles
    } | ConvertTo-Json -Compress -Depth 5

    if ($flaggedRoles.Count -eq 0) {
        return New-FindingObject `
            -CISControl  "5.23" `
            -CISLevel    "L1" `
            -Title       "No Custom Subscription Administrator Roles Exist" `
            -Status      "Pass" `
            -Severity    "High" `
            -Module      "CustomAdminRoles" `
            -Detail      "All $($CustomRoles.Count) custom role(s) at subscription scope were inspected -- none contain wildcard (*) actions. CIS 5.23 satisfied." `
            -Evidence    $evidence `
            -Remediation "No action required. Periodically re-audit custom roles as new ones may be created over time."
    }
    else {
        $flaggedNames   = ($flaggedRoles | Select-Object -ExpandProperty RoleName) -join ", "
        $totalAssignees = ($flaggedRoles | Measure-Object -Property AssigneeCount -Sum).Sum

        return New-FindingObject `
            -CISControl  "5.23" `
            -CISLevel    "L1" `
            -Title       "No Custom Subscription Administrator Roles Exist" `
            -Status      "Fail" `
            -Severity    "High" `
            -Module      "CustomAdminRoles" `
            -Detail      "$($flaggedRoles.Count) custom role(s) with wildcard (*) actions detected: $flaggedNames. Currently assigned to $totalAssignees principal(s)." `
            -Evidence    $evidence `
            -Remediation "Remove wildcard actions from all flagged roles. Steps: (1) Get-AzRoleAssignment -RoleDefinitionName <Name> | Remove-AzRoleAssignment. (2) Remove-AzRoleDefinition -Name <Name> -Force. (3) Recreate with least-privilege permissions if needed. See CIS 5.23."
    }
}
#endregion


#region --- MAIN: Invoke-CustomAdminRolesAssessment ---
function Invoke-CustomAdminRolesAssessment {

    Write-Host "`n============================================"  -ForegroundColor Yellow
    Write-Host "  MODULE: Custom Subscription Admin Roles"       -ForegroundColor Yellow
    Write-Host "  CIS Controls: 5.23"                            -ForegroundColor Yellow
    Write-Host "============================================`n"  -ForegroundColor Yellow

    if (-not (Test-ModuleConnections -ModuleName "custom-admin-roles")) { return @() }

    try {
        $customRoles = Get-CustomSubscriptionRoles
    }
    catch {
        Write-Host "[!] Failed to retrieve custom role definitions: $_" -ForegroundColor Red
        Write-Host "[!] Ensure Az.Resources is installed: Install-Module Az.Resources -Scope CurrentUser" -ForegroundColor Yellow
        return @()
    }

    if ($null -eq $customRoles) { $customRoles = @() }

    $allFindings = @(
        Test-CIS523-NoCustomAdminRoles -CustomRoles $customRoles
    )

    if ($allFindings.Count -gt 0) {
        Write-ModuleSummary -ModuleLabel "Custom Subscription Admin Roles" -Findings $allFindings
    }

    Write-Host "[*] Custom Admin Roles module complete.`n" -ForegroundColor Cyan

    return $allFindings
}
#endregion