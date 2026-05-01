# modules/subscription-owner-review.ps1
# CIS 5.2.7 - Ensure there are between 2 and 3 subscription owners assigned to your subscription
# Never call Connect-AzAccount inside a module - that lives in Start-Assessment.ps1 only.



# --------------------------------------------------------------------
# Test-CIS527-SubscriptionOwners
# Evaluates owner count for a single subscription.
# CIS requires between 2 and 3 Owner-role principals so that:
#   - At least one backup exists if the primary owner is unavailable
#   - The blast radius of a compromised owner account is bounded
# Emits one Pass or one Fail finding per subscription.
# --------------------------------------------------------------------
function Test-CIS527-SubscriptionOwners {
    param(
        [Parameter(Mandatory=$true)] $Subscription
    )

    Set-AzContext -SubscriptionId $Subscription.Id -ErrorAction SilentlyContinue | Out-Null

    try {
        $owners = @(Get-AzRoleAssignment `
            -RoleDefinitionName "Owner" `
            -Scope "/subscriptions/$($Subscription.Id)" `
            -ErrorAction Stop)
    }
    catch {
        Write-Host "  [!] Could not retrieve role assignments for '$($Subscription.Name)': $_" -ForegroundColor Yellow
        return New-FindingObject `
            -CISControl  "5.2.7" `
            -CISLevel    "L1" `
            -Title       "Could not evaluate subscription owner count" `
            -Status      "Warning" `
            -Severity    "Medium" `
            -Module      "SubscriptionOwnerReview" `
            -Detail      "Role assignment retrieval failed for subscription '$($Subscription.Name)'. Owner count could not be validated against the CIS 2-3 owner threshold." `
            -Evidence    "SubscriptionId: $($Subscription.Id) | SubscriptionName: $($Subscription.Name) | Error: $_" `
            -Remediation "Ensure the assessment principal has Reader or higher access to this subscription. Re-run after confirming scope with Get-AzRoleAssignment."
    }

    $ownerCount = $owners.Count

    $ownerList = $owners | ForEach-Object {
        if ($_.SignInName) { $_.SignInName }
        elseif ($_.DisplayName) { $_.DisplayName }
        else { $_.ObjectId }
    }
    $ownerListStr = if ($ownerList) { $ownerList -join " | " } else { "None" }

    $evidenceBase = "SubscriptionId: $($Subscription.Id) | " +
                    "SubscriptionName: $($Subscription.Name) | " +
                    "OwnerCount: $ownerCount | " +
                    "Owners: $ownerListStr"

    if ($ownerCount -ge 2 -and $ownerCount -le 3) {
        return New-FindingObject `
            -CISControl  "5.2.7" `
            -CISLevel    "L1" `
            -Title       "Subscription owner count is within the CIS 2-3 range" `
            -Status      "Pass" `
            -Severity    "Medium" `
            -Module      "SubscriptionOwnerReview" `
            -Detail      "Subscription '$($Subscription.Name)' has $ownerCount Owner-role assignment(s), which satisfies the CIS requirement of 2 to 3 owners. A minimum of 2 ensures continuity if one account is unavailable; a maximum of 3 limits blast radius from a compromised owner credential." `
            -Evidence    $evidenceBase `
            -Remediation "No action required. Review owner assignments periodically to ensure they remain within the 2-3 range as staff changes occur."
    }

    if ($ownerCount -lt 2) {
        $detail = "Subscription '$($Subscription.Name)' has $ownerCount Owner-role assignment(s), which is below the CIS minimum of 2. " +
                  "A single owner creates a single point of failure - if that account is locked, disabled, or its credentials lost, " +
                  "no other principal can manage the subscription without tenant-level intervention."

        $remediation = "Assign a second Owner using: " +
                       "New-AzRoleAssignment -ObjectId '<PrincipalId>' -RoleDefinitionName 'Owner' -Scope '/subscriptions/$($Subscription.Id)'. " +
                       "Prefer a dedicated admin account or a PIM-eligible group over a shared credential."
    }
    else {
        $detail = "Subscription '$($Subscription.Name)' has $ownerCount Owner-role assignment(s), which exceeds the CIS maximum of 3. " +
                  "Each additional owner widens the attack surface: a compromised owner credential grants full control of all resources in the subscription. " +
                  "Excess owners are often the result of privilege creep from role assignments that were never cleaned up after project completion."

        $remediation = "Remove excess Owner assignments until the count is 3 or fewer: " +
                       "Remove-AzRoleAssignment -ObjectId '<PrincipalId>' -RoleDefinitionName 'Owner' -Scope '/subscriptions/$($Subscription.Id)'. " +
                       "For users who need elevated but non-owner access, consider Contributor or a custom role scoped to specific resource groups."
    }

    return New-FindingObject `
        -CISControl  "5.2.7" `
        -CISLevel    "L1" `
        -Title       "Subscription owner count is outside the CIS 2-3 range" `
        -Status      "Fail" `
        -Severity    "Medium" `
        -Module      "SubscriptionOwnerReview" `
        -Detail      $detail `
        -Evidence    $evidenceBase `
        -Remediation $remediation
}


# --------------------------------------------------------------------
# Invoke-SubscriptionOwnerReviewAssessment
# Module entry point called from menu.ps1.
# --------------------------------------------------------------------
function Invoke-SubscriptionOwnerReviewAssessment {
    Write-Host "`n============================================" -ForegroundColor Yellow
    Write-Host "  MODULE: SubscriptionOwnerReview"             -ForegroundColor Yellow
    Write-Host "  CIS Control: 5.2.7"                          -ForegroundColor Yellow
    Write-Host "============================================`n" -ForegroundColor Yellow

    $connectionOk = Test-ModuleConnections -ModuleName "SubscriptionOwnerReview"
    if (-not $connectionOk) { return @() }

    Write-Host "  [*] Enumerating Azure subscriptions..." -ForegroundColor Cyan
    $subs = Get-AzSubscription -ErrorAction SilentlyContinue

    if (-not $subs -or $subs.Count -eq 0) {
        Write-Host "  [!] No subscriptions returned. Verify the assessment principal has Reader access to at least one subscription." -ForegroundColor Yellow
        return @()
    }

    Write-Host "  [*] Found $($subs.Count) subscription(s)." -ForegroundColor Cyan

    $allFindings = @()
    foreach ($sub in $subs) {
        Write-Host "  [*] Checking subscription: $($sub.Name)" -ForegroundColor Cyan
        $allFindings += Test-CIS527-SubscriptionOwners -Subscription $sub
    }

    Write-ModuleSummary -Findings $allFindings -ModuleLabel "SubscriptionOwnerReview"

    return $allFindings
}
