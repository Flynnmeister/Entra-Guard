# modules/access-reviews.ps1
# Module: Access Governance & Reviews (Access Reviews)
# CIS Controls: 5.3.2, 5.3.3
# NOTE: Do NOT call Connect-MgGraph here; connection is handled by menu.ps1.

. "$PSScriptRoot\..\core\config.ps1"
. "$PSScriptRoot\..\core\reporting-helpers.ps1"

function Invoke-AccessReviewsAssessment {
    Write-Host "`n============================================" -ForegroundColor Yellow
    Write-Host "  MODULE: Access Governance & Reviews"         -ForegroundColor Yellow
    Write-Host "  CIS Controls: 5.3.2 | 5.3.3"                -ForegroundColor Yellow
    Write-Host "============================================`n" -ForegroundColor Yellow

    $allFindings = @()

    # -------------------- Fetch Access Review definitions --------------------
    Write-Host "[*] Fetching Access Review definitions..." -ForegroundColor Cyan

    try {
        # Requires IdentityGovernance.Read.All and Directory.Read.All
        $defs = Get-MgIdentityGovernanceAccessReviewDefinition -All
    }
    catch {
        # If Graph blocks the call (403 / licensing), return Warning findings that explain it
        $errorMessage = $_.Exception.Message

        $allFindings += New-FindingObject `
            -CISControl  "5.3.2" `
            -CISLevel    "L1" `
            -Title       "Access reviews for Guest Users configured" `
            -Status      "Warning" `
            -Severity    "Medium" `
            -Module      "AccessReviews" `
            -Detail      "Unable to query access review definitions for guest users. Graph query failed: $errorMessage" `
            -Evidence    "Get-MgIdentityGovernanceAccessReviewDefinition call failed" `
            -Remediation "Ensure the connected account has IdentityGovernance.Read.All and Directory.Read.All permissions and appropriate licensing for Access Reviews."

        $allFindings += New-FindingObject `
            -CISControl  "5.3.3" `
            -CISLevel    "L1" `
            -Title       "Access reviews for privileged roles configured" `
            -Status      "Warning" `
            -Severity    "Medium" `
            -Module      "AccessReviews" `
            -Detail      "Unable to query access review definitions for privileged roles. Graph query failed: $errorMessage" `
            -Evidence    "Get-MgIdentityGovernanceAccessReviewDefinition call failed" `
            -Remediation "Ensure the connected account has IdentityGovernance.Read.All and Directory.Read.All permissions and appropriate licensing for Access Reviews."

        # Summary and return early
        $passCount    = 0
        $failCount    = 0
        $warningCount = 2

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
        Write-Host "[*] AccessReviews module complete (partial evaluation due to API error).`n" -ForegroundColor Cyan

        return $allFindings
    }

    if ($null -eq $defs) { $defs = @() }

    # -------------------- CIS Logic --------------------
    # Original simulation: if no definitions, treat as "reviews disabled" => FAIL both controls.

    if (($defs | Measure-Object).Count -eq 0) {
        $allFindings += New-FindingObject `
            -CISControl  "5.3.2" `
            -CISLevel    "L1" `
            -Title       "Access reviews for Guest Users configured" `
            -Status      "Fail" `
            -Severity    "Medium" `
            -Module      "AccessReviews" `
            -Detail      "No access review definitions found in the tenant. This indicates access reviews for guest users are not configured." `
            -Evidence    "Get-MgIdentityGovernanceAccessReviewDefinition returned zero definitions." `
            -Remediation "Configure recurring access reviews for guest users (e.g., quarterly) in Entra ID Identity Governance to meet CIS 5.3.2."

        $allFindings += New-FindingObject `
            -CISControl  "5.3.3" `
            -CISLevel    "L1" `
            -Title       "Access reviews for privileged roles configured" `
            -Status      "Fail" `
            -Severity    "Medium" `
            -Module      "AccessReviews" `
            -Detail      "No access review definitions found in the tenant. This indicates access reviews for privileged roles are not configured." `
            -Evidence    "Get-MgIdentityGovernanceAccessReviewDefinition returned zero definitions." `
            -Remediation "Configure recurring access reviews for privileged roles and groups (e.g., Global Admins, Security Admins) to meet CIS 5.3.3."
    }
    else {
        # Basic heuristic checks: look for reviews that appear to cover Guests and Privileged Roles.
        $guestReview = $defs |
            Where-Object { ($_.DisplayName -match "guest") -or ($_.Description -match "guest") } |
            Select-Object -First 1

        $privReview = $defs |
            Where-Object { ($_.DisplayName -match "priv|admin|role") -or ($_.Description -match "priv|admin|role") } |
            Select-Object -First 1

        if ($null -ne $guestReview) {
            $allFindings += New-FindingObject `
                -CISControl  "5.3.2" `
                -CISLevel    "L1" `
                -Title       "Access reviews for Guest Users configured" `
                -Status      "Pass" `
                -Severity    "Informational" `
                -Module      "AccessReviews" `
                -Detail      ("Found at least one access review definition that appears to target guest users: {0} ({1})." -f $guestReview.DisplayName, $guestReview.Id) `
                -Evidence    ("DisplayName = '{0}', Id = '{1}'" -f $guestReview.DisplayName, $guestReview.Id) `
                -Remediation "Verify the review scope includes all relevant guest users and that the review runs on a recurring schedule (e.g., quarterly)."
        }
        else {
            $allFindings += New-FindingObject `
                -CISControl  "5.3.2" `
                -CISLevel    "L1" `
                -Title       "Access reviews for Guest Users configured" `
                -Status      "Warning" `
                -Severity    "Medium" `
                -Module      "AccessReviews" `
                -Detail      "Access review definitions exist, but none clearly indicate guest user scope based on display name or description (heuristic check)." `
                -Evidence    "No access review definition with 'guest' in DisplayName or Description was found." `
                -Remediation "Review existing access reviews and ensure at least one recurring review explicitly targets guest users to satisfy CIS 5.3.2."
        }

        if ($null -ne $privReview) {
            $allFindings += New-FindingObject `
                -CISControl  "5.3.3" `
                -CISLevel    "L1" `
                -Title       "Access reviews for privileged roles configured" `
                -Status      "Pass" `
                -Severity    "Informational" `
                -Module      "AccessReviews" `
                -Detail      ("Found at least one access review definition that appears to target privileged roles/admin groups: {0} ({1})." -f $privReview.DisplayName, $privReview.Id) `
                -Evidence    ("DisplayName = '{0}', Id = '{1}'" -f $privReview.DisplayName, $privReview.Id) `
                -Remediation "Verify the review scope includes all privileged roles and groups (e.g., Global Admins, Security Admins) and that the review runs on a recurring schedule."
        }
        else {
            $allFindings += New-FindingObject `
                -CISControl  "5.3.3" `
                -CISLevel    "L1" `
                -Title       "Access reviews for privileged roles configured" `
                -Status      "Warning" `
                -Severity    "Medium" `
                -Module      "AccessReviews" `
                -Detail      "Access review definitions exist, but none clearly indicate privileged role/admin scope based on display name or description (heuristic check)." `
                -Evidence    "No access review definition with 'priv', 'admin', or 'role' in DisplayName or Description was found." `
                -Remediation "Review existing access reviews and ensure at least one recurring review explicitly targets privileged roles/groups to satisfy CIS 5.3.3."
        }
    }

    # -------------------- Summary Output --------------------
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
    Write-Host "[*] AccessReviews module complete.`n" -ForegroundColor Cyan

    return $allFindings
}
