# modules/disabled-user-permissions.ps1
# CIS 5.3.5 — Ensure disabled user accounts do not have read, write, or owner permissions.
# Identifies Entra ID users (and service principals) where AccountEnabled = false
# but Azure RBAC role assignments still exist at any scope.
#
# Requires Az.Accounts, Az.Resources, and Microsoft.Graph modules. Both
# Connect-AzAccount and Connect-MgGraph must be run by Start-Assessment.ps1
# before this module executes.

. "$PSScriptRoot\..\core\config.ps1"
. "$PSScriptRoot\..\core\reporting-helpers.ps1"

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
function Get-DUPRoleSeverity {
    param([string]$RoleName)
    if ($RoleName -eq 'Owner')                                       { return 'High'   }
    if ($RoleName -in @('Contributor', 'User Access Administrator')) { return 'Medium' }
    if ($RoleName -match 'Reader')                                   { return 'Low'    }
    return 'Medium'
}

function Get-DUPScopeType {
    param([string]$Scope)
    if ($Scope -match '^/subscriptions/[^/]+/resourceGroups/[^/]+/providers/.+') { return 'Resource'      }
    if ($Scope -match '^/subscriptions/[^/]+/resourceGroups/[^/]+/?$')           { return 'ResourceGroup' }
    if ($Scope -match '^/subscriptions/[^/]+/?$')                                { return 'Subscription'  }
    if ($Scope -eq '/')                                                          { return 'Root'          }
    return 'Other'
}

# ---------------------------------------------------------------------------
# Test functions
# ---------------------------------------------------------------------------
function Test-CIS535-DisabledUserRBAC {
    param([array]$Violations, [int]$SubscriptionCount)
    $findings = @()

    if (-not $Violations -or $Violations.Count -eq 0) {
        $findings += New-FindingObject `
            -Status      "Pass" `
            -Severity    "Informational" `
            -CISControl  "5.3.5" `
            -CISLevel    "L1" `
            -Module      "DisabledUserPermissions" `
            -Title       "No disabled users with active RBAC role assignments" `
            -Detail      "All disabled user accounts were verified to have no active Azure RBAC role assignments at any audited scope." `
            -Evidence    "Audited $SubscriptionCount subscription(s); 0 disabled-user violations." `
            -Remediation "No action required."
        return $findings
    }

    foreach ($v in $Violations) {
        $sev = Get-DUPRoleSeverity -RoleName $v.Role
        $findings += New-FindingObject `
            -Status      "Fail" `
            -Severity    $sev `
            -CISControl  "5.3.5" `
            -CISLevel    "L1" `
            -Module      "DisabledUserPermissions" `
            -Title       "Disabled user has active RBAC role assignment" `
            -Detail      "User '$($v.UPN)' is disabled in Entra ID (AccountEnabled = false) but still holds the '$($v.Role)' role at scope type $($v.ScopeType)." `
            -Evidence    ("DisplayName: $($v.DisplayName) | UPN: $($v.UPN) | ObjectId: $($v.ObjectId) | " +
                          "Role: $($v.Role) | ScopeType: $($v.ScopeType) | Scope: $($v.Scope) | " +
                          "Subscription: $($v.Subscription) | AccountEnabled: False") `
            -Remediation ("Remove the role assignment with: " +
                          "Remove-AzRoleAssignment -ObjectId '$($v.ObjectId)' " +
                          "-RoleDefinitionName '$($v.Role)' -Scope '$($v.Scope)'. " +
                          "If the account is no longer needed, also delete the user from Entra ID.")
    }

    return $findings
}

function Test-CIS535-DisabledServicePrincipalRBAC {
    param([array]$Violations, [int]$SubscriptionCount)
    $findings = @()

    if (-not $Violations -or $Violations.Count -eq 0) {
        $findings += New-FindingObject `
            -Status      "Pass" `
            -Severity    "Informational" `
            -CISControl  "5.3.5" `
            -CISLevel    "L1" `
            -Module      "DisabledUserPermissions" `
            -Title       "No disabled service principals with active RBAC role assignments" `
            -Detail      "All disabled service principals were verified to have no active Azure RBAC role assignments at any audited scope." `
            -Evidence    "Audited $SubscriptionCount subscription(s); 0 disabled-SP violations." `
            -Remediation "No action required."
        return $findings
    }

    foreach ($v in $Violations) {
        $sev = Get-DUPRoleSeverity -RoleName $v.Role
        $findings += New-FindingObject `
            -Status      "Fail" `
            -Severity    $sev `
            -CISControl  "5.3.5" `
            -CISLevel    "L1" `
            -Module      "DisabledUserPermissions" `
            -Title       "Disabled service principal has active RBAC role assignment" `
            -Detail      "Service principal '$($v.DisplayName)' is disabled (AccountEnabled = false) but still holds the '$($v.Role)' role at scope type $($v.ScopeType)." `
            -Evidence    ("DisplayName: $($v.DisplayName) | AppId: $($v.AppId) | ObjectId: $($v.ObjectId) | " +
                          "SP Type: $($v.SpType) | Role: $($v.Role) | ScopeType: $($v.ScopeType) | " +
                          "Scope: $($v.Scope) | Subscription: $($v.Subscription) | AccountEnabled: False") `
            -Remediation ("Remove the role assignment with: " +
                          "Remove-AzRoleAssignment -ObjectId '$($v.ObjectId)' " +
                          "-RoleDefinitionName '$($v.Role)' -Scope '$($v.Scope)'. " +
                          "Confirm whether the SP should be re-enabled or deleted entirely.")
    }

    return $findings
}

# ---------------------------------------------------------------------------
# Main module entry point
# ---------------------------------------------------------------------------
function Invoke-DisabledUserPermissionsAssessment {
    Write-Host "`n============================================" -ForegroundColor Yellow
    Write-Host "  MODULE: DisabledUserPermissions"             -ForegroundColor Yellow
    Write-Host "  CIS Controls: 5.3.5"                          -ForegroundColor Yellow
    Write-Host "============================================`n" -ForegroundColor Yellow

    $allFindings = @()

    # ---- Connection checks ----
    try {
        if (-not (Get-AzContext -ErrorAction Stop)) { throw "No Az context" }
    } catch {
        $allFindings += New-FindingObject `
            -Status "Warning" -Severity "High" -CISControl "5.3.5" -CISLevel "L1" `
            -Module "DisabledUserPermissions" `
            -Title "Azure connection required" `
            -Detail "Module could not query Azure RBAC because no Az session is active." `
            -Evidence "Get-AzContext returned no value." `
            -Remediation "Run Connect-AzAccount before running this module."
        return $allFindings
    }

    try {
        if (-not (Get-MgContext -ErrorAction Stop)) { throw "No MgContext" }
    } catch {
        $allFindings += New-FindingObject `
            -Status "Warning" -Severity "High" -CISControl "5.3.5" -CISLevel "L1" `
            -Module "DisabledUserPermissions" `
            -Title "Microsoft Graph connection required" `
            -Detail "Module could not look up principal account states without a Graph session." `
            -Evidence "Get-MgContext returned no value." `
            -Remediation "Run Connect-MgGraph -Scopes 'User.Read.All','Application.Read.All' before running this module."
        return $allFindings
    }

    # ---- Subscription enumeration ----
    Write-Host "  [*] Enumerating accessible subscriptions..." -ForegroundColor Gray
    $subscriptions = @(Get-AzSubscription -ErrorAction SilentlyContinue)

    if ($subscriptions.Count -eq 0) {
        $allFindings += New-FindingObject `
            -Status "Warning" -Severity "Medium" -CISControl "5.3.5" -CISLevel "L1" `
            -Module "DisabledUserPermissions" `
            -Title "No accessible Azure subscriptions found" `
            -Detail "The signed-in account has no access to any Azure subscriptions, so RBAC assignments cannot be audited." `
            -Evidence "Get-AzSubscription returned no results." `
            -Remediation "Ensure the auditing account has at least Reader on the subscriptions to be audited."
        return $allFindings
    }

    Write-Host "  [*] Found $($subscriptions.Count) subscription(s) to audit." -ForegroundColor Gray

    # ---- Iterate role assignments per subscription ----
    $userCache              = @{}
    $spCache                = @{}
    $disabledUserViolations = @()
    $disabledSpViolations   = @()

    foreach ($sub in $subscriptions) {
        Write-Host "  [*] Auditing subscription: $($sub.Name)" -ForegroundColor Gray

        try {
            Set-AzContext -SubscriptionId $sub.Id -ErrorAction Stop | Out-Null
        } catch {
            $allFindings += New-FindingObject `
                -Status "Warning" -Severity "Low" -CISControl "5.3.5" -CISLevel "L1" `
                -Module "DisabledUserPermissions" `
                -Title "Subscription skipped: cannot set context" `
                -Detail "Could not set Az context to subscription '$($sub.Name)'. RBAC was not audited for this subscription." `
                -Evidence $_.Exception.Message `
                -Remediation "Verify the auditing account has access to subscription '$($sub.Name)'."
            continue
        }

        try {
            $assignments = @(Get-AzRoleAssignment -ErrorAction Stop)
        } catch {
            $allFindings += New-FindingObject `
                -Status "Warning" -Severity "Low" -CISControl "5.3.5" -CISLevel "L1" `
                -Module "DisabledUserPermissions" `
                -Title "Subscription skipped: cannot list role assignments" `
                -Detail "Could not enumerate role assignments in subscription '$($sub.Name)'." `
                -Evidence $_.Exception.Message `
                -Remediation "Grant the auditing account 'Reader' on subscription '$($sub.Name)'."
            continue
        }

        foreach ($a in $assignments) {
            if ([string]::IsNullOrWhiteSpace($a.ObjectId)) { continue }

            switch ($a.ObjectType) {

                'User' {
                    if (-not $userCache.ContainsKey($a.ObjectId)) {
                        try {
                            $userCache[$a.ObjectId] = Get-MgUser -UserId $a.ObjectId `
                                -Property Id,DisplayName,UserPrincipalName,AccountEnabled `
                                -ErrorAction Stop
                        } catch {
                            $userCache[$a.ObjectId] = $null
                        }
                    }
                    $u = $userCache[$a.ObjectId]
                    if ($u -and $u.AccountEnabled -eq $false) {
                        $disabledUserViolations += [PSCustomObject]@{
                            DisplayName  = $u.DisplayName
                            UPN          = $u.UserPrincipalName
                            ObjectId     = $u.Id
                            Role         = $a.RoleDefinitionName
                            Scope        = $a.Scope
                            ScopeType    = (Get-DUPScopeType -Scope $a.Scope)
                            Subscription = $sub.Name
                        }
                    }
                }

                'ServicePrincipal' {
                    if (-not $spCache.ContainsKey($a.ObjectId)) {
                        try {
                            $spCache[$a.ObjectId] = Get-MgServicePrincipal -ServicePrincipalId $a.ObjectId `
                                -Property Id,DisplayName,AccountEnabled,AppId,ServicePrincipalType `
                                -ErrorAction Stop
                        } catch {
                            $spCache[$a.ObjectId] = $null
                        }
                    }
                    $sp = $spCache[$a.ObjectId]
                    if ($sp -and $sp.AccountEnabled -eq $false) {
                        $disabledSpViolations += [PSCustomObject]@{
                            DisplayName  = $sp.DisplayName
                            AppId        = $sp.AppId
                            ObjectId     = $sp.Id
                            SpType       = $sp.ServicePrincipalType
                            Role         = $a.RoleDefinitionName
                            Scope        = $a.Scope
                            ScopeType    = (Get-DUPScopeType -Scope $a.Scope)
                            Subscription = $sub.Name
                        }
                    }
                }
            }
        }
    }

    # ---- Run check functions ----
    $allFindings += Test-CIS535-DisabledUserRBAC `
                        -Violations $disabledUserViolations `
                        -SubscriptionCount $subscriptions.Count

    $allFindings += Test-CIS535-DisabledServicePrincipalRBAC `
                        -Violations $disabledSpViolations `
                        -SubscriptionCount $subscriptions.Count

    # ---- Summary block ----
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
    Write-Host "[*] DisabledUserPermissions module complete.`n" -ForegroundColor Cyan

    return $allFindings
}
