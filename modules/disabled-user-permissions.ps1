# modules/disabled-user-permissions.ps1
# CIS 5.3.5 - Ensure disabled accounts do not retain Azure RBAC role assignments




#region --- CACHE: Build-DisabledIdentityCache ---
function Build-DisabledIdentityCache {
    Write-Host "  [*] Building disabled identity cache from Entra ID..." -ForegroundColor Cyan

    $disabledUsers = Get-MgUser -All `
        -Filter "accountEnabled eq false" `
        -Property Id, UserPrincipalName, DisplayName, AccountEnabled `
        -ErrorAction Stop

    $disabledSPs = Get-MgServicePrincipal -All `
        -Filter "accountEnabled eq false" `
        -Property Id, DisplayName, AppId, AccountEnabled `
        -ErrorAction Stop

    $cache = @{}

    foreach ($u in $disabledUsers) {
        $cache[$u.Id] = [PSCustomObject]@{
            Id          = $u.Id
            DisplayName = $u.DisplayName
            Identifier  = $u.UserPrincipalName
            ObjectType  = "User"
        }
    }

    foreach ($sp in $disabledSPs) {
        $cache[$sp.Id] = [PSCustomObject]@{
            Id          = $sp.Id
            DisplayName = $sp.DisplayName
            Identifier  = $sp.AppId
            ObjectType  = "ServicePrincipal"
        }
    }

    Write-Host "  [*] Cached $($disabledUsers.Count) disabled user(s) and $($disabledSPs.Count) disabled service principal(s)." -ForegroundColor Cyan
    return $cache
}
#endregion


#region --- TEST: Test-CIS535-SubscriptionRoleAssignments ---
function Test-CIS535-SubscriptionRoleAssignments {
    param(
        [Parameter(Mandatory=$true)][hashtable]$DisabledCache
    )

    $findings = @()

    Write-Host "  [*] Enumerating Azure subscriptions..." -ForegroundColor Cyan
    $subs = Get-AzSubscription -ErrorAction SilentlyContinue

    if (-not $subs -or $subs.Count -eq 0) {
        Write-Host "  [!] No Azure subscriptions found or accessible." -ForegroundColor Yellow
        return $findings
    }

    foreach ($sub in $subs) {
        Write-Host "  [*] Scanning subscription: $($sub.Name)" -ForegroundColor Cyan
        Set-AzContext -SubscriptionId $sub.Id -ErrorAction SilentlyContinue | Out-Null

        try {
            $assignments = @(Get-AzRoleAssignment -Scope "/subscriptions/$($sub.Id)" -ErrorAction Stop)
        }
        catch {
            $findings += New-FindingObject `
                -CISControl  "5.3.5" `
                -CISLevel    "L1" `
                -Title       "Could not retrieve role assignments for subscription '$($sub.Name)'" `
                -Status      "Warning" `
                -Severity    "High" `
                -Module      "DisabledUserPermissions" `
                -Detail      "Role assignment enumeration failed. Disabled identity check could not be completed for this subscription." `
                -Evidence    "SubscriptionId: $($sub.Id) | SubscriptionName: $($sub.Name) | Error: $_" `
                -Remediation "Ensure the assessment principal has Reader access to this subscription and re-run."
            continue
        }

        $matchFound = $false

        foreach ($assignment in $assignments) {
            $principalId = $assignment.ObjectId
            if (-not $principalId) { continue }

            $identity = $DisabledCache[$principalId]
            if (-not $identity) { continue }

            $matchFound = $true

            switch ($identity.ObjectType) {
                "User" {
                    $typeLabel  = "disabled user account"
                    $identifier = $identity.Identifier
                }
                "ServicePrincipal" {
                    $typeLabel  = "disabled service principal"
                    $identifier = "AppId: $($identity.Identifier)"
                }
                default {
                    $typeLabel  = "disabled identity"
                    $identifier = $principalId
                }
            }

            $findings += New-FindingObject `
                -CISControl  "5.3.5" `
                -CISLevel    "L1" `
                -Title       "Disabled identity retains Azure role assignment: $($identity.DisplayName)" `
                -Status      "Fail" `
                -Severity    "High" `
                -Module      "DisabledUserPermissions" `
                -Detail      "The $typeLabel '$($identity.DisplayName)' ($identifier) holds the role '$($assignment.RoleDefinitionName)' on subscription '$($sub.Name)'. Disabled accounts should not retain RBAC assignments as they may be re-enabled or exploited." `
                -Evidence    "SubscriptionId: $($sub.Id) | SubscriptionName: $($sub.Name) | PrincipalId: $principalId | DisplayName: $($identity.DisplayName) | Identifier: $identifier | Role: $($assignment.RoleDefinitionName) | Scope: $($assignment.Scope)" `
                -Remediation "Remove the assignment: Remove-AzRoleAssignment -ObjectId '$principalId' -RoleDefinitionName '$($assignment.RoleDefinitionName)' -Scope '$($assignment.Scope)'"
        }

        if (-not $matchFound) {
            $findings += New-FindingObject `
                -CISControl  "5.3.5" `
                -CISLevel    "L1" `
                -Title       "No disabled identities with role assignments found in subscription '$($sub.Name)'" `
                -Status      "Pass" `
                -Severity    "High" `
                -Module      "DisabledUserPermissions" `
                -Detail      "All role assignments in subscription '$($sub.Name)' belong to enabled identities. No disabled users or service principals retain RBAC access." `
                -Evidence    "SubscriptionId: $($sub.Id) | SubscriptionName: $($sub.Name) | AssignmentsScanned: $($assignments.Count)" `
                -Remediation "No action required. Re-run periodically or after bulk account disable operations."
        }
    }

    return $findings
}
#endregion


#region --- ENTRY POINT ---
function Invoke-DisabledUserPermissionsAssessment {
    Write-Host "`n============================================" -ForegroundColor Yellow
    Write-Host "  MODULE: DisabledUserPermissions"             -ForegroundColor Yellow
    Write-Host "  CIS Control: 5.3.5"                          -ForegroundColor Yellow
    Write-Host "============================================`n" -ForegroundColor Yellow

    $connectionOk = Test-ModuleConnections -ModuleName "DisabledUserPermissions"
    if (-not $connectionOk) { return @() }

    try {
        $disabledCache = Build-DisabledIdentityCache
    }
    catch {
        Write-Host "  [!] Failed to build disabled identity cache: $_" -ForegroundColor Red
        return @()
    }

    if ($disabledCache.Count -eq 0) {
        Write-Host "  [*] No disabled identities found in tenant. Subscription checks will produce all-Pass results." -ForegroundColor Cyan
    }

    $allFindings = @(
        Test-CIS535-SubscriptionRoleAssignments -DisabledCache $disabledCache
    )

    Write-ModuleSummary -Findings $allFindings -ModuleLabel "DisabledUserPermissions"

    return $allFindings
}
#endregion
