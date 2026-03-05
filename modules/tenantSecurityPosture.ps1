# modules/tenant-security-posture.ps1
# Reviews baseline tenant hardening settings against CIS benchmarks.
# Never call Connect-MgGraph inside a module — that lives in Start-Assessment.ps1 only.

. "$PSScriptRoot\..\core\config.ps1"
. "$PSScriptRoot\..\core\reporting-helpers.ps1"

function Invoke-TenantSecurityPostureAssessment {
    Write-Host "`n============================================" -ForegroundColor Yellow
    Write-Host "  MODULE: Tenant Security Posture"           -ForegroundColor Yellow
    Write-Host "  CIS Controls: 5.1.2.3 | 5.1.2.4 | 5.1.2.5 | 5.1.2.6" -ForegroundColor Yellow
    Write-Host "============================================`n" -ForegroundColor Yellow

    $allFindings = @()

    # Get the org ID for later API calls
    $org = Invoke-MgGraphRequest -Uri "https://graph.microsoft.com/v1.0/organization"
    $orgId = $org.value[0].id

    # ── CIS 5.1.2.3: Restrict non-admin users from creating tenants ──

    Write-Host "[*] Checking CIS 5.1.2.3 — Restrict tenant creation..." -ForegroundColor Cyan

    try {
        $authPolicy = Invoke-MgGraphRequest -Uri "https://graph.microsoft.com/v1.0/policies/authorizationPolicy"
        $allowedToCreateTenants = $authPolicy.defaultUserRolePermissions.allowedToCreateTenants

        if ($allowedToCreateTenants -eq $false) {
            $allFindings += New-FindingObject `
                -CISControl  "5.1.2.3" `
                -CISLevel    "L1" `
                -Title       "Restrict non-admin users from creating tenants" `
                -Status      "Pass" `
                -Severity    "Informational" `
                -Module      "TenantSecurityPosture" `
                -Detail      "Non-admin users are restricted from creating tenants." `
                -Evidence    "allowedToCreateTenants = False" `
                -Remediation "No action required."
        }
        else {
            $allFindings += New-FindingObject `
                -CISControl  "5.1.2.3" `
                -CISLevel    "L1" `
                -Title       "Restrict non-admin users from creating tenants" `
                -Status      "Fail" `
                -Severity    "High" `
                -Module      "TenantSecurityPosture" `
                -Detail      "Non-admin users are currently allowed to create tenants. This permits any user to provision new Azure AD tenants outside organizational control." `
                -Evidence    "allowedToCreateTenants = True" `
                -Remediation "Set 'Restrict non-admin users from creating tenants' to 'Yes' in Entra ID > Users > User settings, or update via Graph API: PATCH /policies/authorizationPolicy with defaultUserRolePermissions.allowedToCreateTenants = false."
        }
    }
    catch {
        $allFindings += New-FindingObject `
            -CISControl  "5.1.2.3" `
            -CISLevel    "L1" `
            -Title       "Restrict non-admin users from creating tenants" `
            -Status      "Error" `
            -Severity    "Medium" `
            -Module      "TenantSecurityPosture" `
            -Detail      "Unable to retrieve authorization policy. Error: $($_.Exception.Message)" `
            -Evidence    "API call failed" `
            -Remediation "Ensure the connected account has Policy.Read.All permission."
    }

    # ── CIS 5.1.2.4: Ensure access to the Entra admin center is restricted ──

    Write-Host "[*] Checking CIS 5.1.2.4 — Restrict Entra admin center access..." -ForegroundColor Cyan

    try {
        $uxSetting = Invoke-MgGraphRequest -Uri "https://graph.microsoft.com/beta/admin/entra/uxSetting"
        $restrictNonAdmin = $uxSetting.restrictNonAdminAccess

        if ($restrictNonAdmin -eq $true) {
            $allFindings += New-FindingObject `
                -CISControl  "5.1.2.4" `
                -CISLevel    "L1" `
                -Title       "Restrict access to the Entra admin center" `
                -Status      "Pass" `
                -Severity    "Informational" `
                -Module      "TenantSecurityPosture" `
                -Detail      "Access to the Entra admin center is restricted to administrators only." `
                -Evidence    "restrictNonAdminAccess = True" `
                -Remediation "No action required."
        }
        else {
            $allFindings += New-FindingObject `
                -CISControl  "5.1.2.4" `
                -CISLevel    "L1" `
                -Title       "Restrict access to the Entra admin center" `
                -Status      "Fail" `
                -Severity    "High" `
                -Module      "TenantSecurityPosture" `
                -Detail      "Non-admin users can access the Entra admin center. This exposes directory information to all users." `
                -Evidence    "restrictNonAdminAccess = False" `
                -Remediation "Navigate to Entra ID > Users > User settings and set 'Restrict access to Microsoft Entra admin center' to 'Yes'."
        }
    }
    catch {
        $allFindings += New-FindingObject `
            -CISControl  "5.1.2.4" `
            -CISLevel    "L1" `
            -Title       "Restrict access to the Entra admin center" `
            -Status      "Warning" `
            -Severity    "Medium" `
            -Module      "TenantSecurityPosture" `
            -Detail      "This setting cannot be verified via the Graph API. Manual verification required." `
            -Evidence    "API endpoint returned: $($_.Exception.Message)" `
            -Remediation "MANUAL CHECK: Navigate to Entra ID > Users > User settings and verify 'Restrict access to Microsoft Entra admin center' is set to 'Yes'."
    }

    # ── CIS 5.1.2.5: Ensure the option to remain signed in is hidden ──

    Write-Host "[*] Checking CIS 5.1.2.5 — Hide 'remain signed in' option..." -ForegroundColor Cyan

    try {
        $branding = Invoke-MgGraphRequest -Uri "https://graph.microsoft.com/v1.0/organization/$orgId/branding"

        # If branding exists, check for KMSI setting
        # The isKmsiEnabled property controls "Show option to remain signed in"
        if ($branding.PSObject.Properties.Name -contains "isKmsiEnabled" -or $branding.ContainsKey("isKmsiEnabled")) {
            $isKmsiEnabled = $branding.isKmsiEnabled

            if ($isKmsiEnabled -eq $false) {
                $allFindings += New-FindingObject `
                    -CISControl  "5.1.2.5" `
                    -CISLevel    "L1" `
                    -Title       "Hide option to remain signed in" `
                    -Status      "Pass" `
                    -Severity    "Informational" `
                    -Module      "TenantSecurityPosture" `
                    -Detail      "The 'Stay signed in?' prompt is hidden from users." `
                    -Evidence    "Company branding configured with KMSI disabled" `
                    -Remediation "No action required."
            }
            else {
                $allFindings += New-FindingObject `
                    -CISControl  "5.1.2.5" `
                    -CISLevel    "L1" `
                    -Title       "Hide option to remain signed in" `
                    -Status      "Fail" `
                    -Severity    "Medium" `
                    -Module      "TenantSecurityPosture" `
                    -Detail      "The 'Stay signed in?' prompt is visible to users, creating a risk on shared or public devices." `
                    -Evidence    "Company branding configured with KMSI enabled" `
                    -Remediation "Navigate to Entra ID > Users > User settings and set 'Show keep user signed in' to 'No'."
            }
        }
        else {
            # Branding exists but no KMSI property — default behavior (showing)
            $allFindings += New-FindingObject `
                -CISControl  "5.1.2.5" `
                -CISLevel    "L1" `
                -Title       "Hide option to remain signed in" `
                -Status      "Fail" `
                -Severity    "Medium" `
                -Module      "TenantSecurityPosture" `
                -Detail      "Company branding exists but the KMSI setting was not found. The 'Stay signed in?' prompt is likely showing by default." `
                -Evidence    "Branding exists but KMSI property not detected" `
                -Remediation "Navigate to Entra ID > Users > User settings and set 'Show keep user signed in' to 'No'."
        }
    }
    catch {
        # Branding not configured at all — KMSI shows by default
        $allFindings += New-FindingObject `
            -CISControl  "5.1.2.5" `
            -CISLevel    "L1" `
            -Title       "Hide option to remain signed in" `
            -Status      "Fail" `
            -Severity    "Medium" `
            -Module      "TenantSecurityPosture" `
            -Detail      "Company branding is not configured. The 'Stay signed in?' prompt is showing by default, creating a risk on shared or public devices." `
            -Evidence    "Branding endpoint returned NotFound — no branding configured" `
            -Remediation "Navigate to Entra ID > Users > User settings and set 'Show keep user signed in' to 'No'. Note: Company branding may need to be configured first."
    }

    # ── CIS 5.1.2.6: Ensure LinkedIn account connections is disabled ──

    Write-Host "[*] Checking CIS 5.1.2.6 — LinkedIn account connections..." -ForegroundColor Cyan

    try {
        $orgSettings = Invoke-MgGraphRequest -Uri "https://graph.microsoft.com/beta/organization/$orgId/settings"

        # If we can access settings, look for LinkedIn property
        if ($orgSettings.linkedInAccountConnection -eq $false -or $orgSettings.linkedInState -eq "disabled") {
            $allFindings += New-FindingObject `
                -CISControl  "5.1.2.6" `
                -CISLevel    "L1" `
                -Title       "Disable LinkedIn account connections" `
                -Status      "Pass" `
                -Severity    "Informational" `
                -Module      "TenantSecurityPosture" `
                -Detail      "LinkedIn account connections are disabled." `
                -Evidence    "LinkedIn integration is disabled in organization settings" `
                -Remediation "No action required."
        }
        else {
            $allFindings += New-FindingObject `
                -CISControl  "5.1.2.6" `
                -CISLevel    "L1" `
                -Title       "Disable LinkedIn account connections" `
                -Status      "Fail" `
                -Severity    "Medium" `
                -Module      "TenantSecurityPosture" `
                -Detail      "LinkedIn account connections appear to be enabled. This allows data sharing between Microsoft and LinkedIn services." `
                -Evidence    "Organization settings indicate LinkedIn integration is active" `
                -Remediation "Navigate to Entra ID > Users > User settings and set 'LinkedIn account connections' to 'No'."
        }
    }
    catch {
        $allFindings += New-FindingObject `
            -CISControl  "5.1.2.6" `
            -CISLevel    "L1" `
            -Title       "Disable LinkedIn account connections" `
            -Status      "Warning" `
            -Severity    "Medium" `
            -Module      "TenantSecurityPosture" `
            -Detail      "This setting cannot be verified via the Graph API. Manual verification required." `
            -Evidence    "API endpoint returned: $($_.Exception.Message)" `
            -Remediation "MANUAL CHECK: Navigate to Entra ID > Users > User settings and verify 'LinkedIn account connections' is set to 'No'."
    }

    # ── Summary Output ────────────────────────────────────

    $passCount    = ($allFindings | Where-Object { $_.Status -eq "Pass"    }).Count
    $failCount    = ($allFindings | Where-Object { $_.Status -eq "Fail"    }).Count
    $warningCount = ($allFindings | Where-Object { $_.Status -eq "Warning" }).Count
    $errorCount   = ($allFindings | Where-Object { $_.Status -eq "Error"   }).Count

    Write-Host "`n--- Assessment Summary ---" -ForegroundColor Yellow
    foreach ($finding in $allFindings) {
        $color = switch ($finding.Status) {
            "Pass"    { "Green"  }
            "Fail"    { "Red"    }
            "Warning" { "Yellow" }
            "Error"   { "Magenta"}
            default   { "White"  }
        }
        Write-Host "  [$($finding.Status.ToUpper().PadRight(7))] CIS $($finding.CISControl) - $($finding.Title)" -ForegroundColor $color
    }

    Write-Host "`n  Results: $passCount Pass | $failCount Fail | $warningCount Warning | $errorCount Error" -ForegroundColor Cyan
    Write-Host "[*] TenantSecurityPosture module complete.`n" -ForegroundColor Cyan

    return $allFindings
}
