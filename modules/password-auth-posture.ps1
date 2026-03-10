# modules/password-auth-posture.ps1
# MODULE: Auth / MFA / Password Posture
# CIS Controls: 1.3.1, 5.2.3.5, 5.2.3.6, 5.2.4.1
# NOTE: Do NOT call Connect-MgGraph here; connection is handled by menu.ps1.

param(
    [int]$MfaNonComplianceThreshold = 1  # if ANY user not registered, mark FAIL
)

. "$PSScriptRoot\..\core\config.ps1"
. "$PSScriptRoot\..\core\reporting-helpers.ps1"

function Invoke-PasswordAuthPostureAssessment {
    Write-Host "`n===============================================" -ForegroundColor Yellow
    Write-Host "  MODULE: Auth / MFA / Password Posture"          -ForegroundColor Yellow
    Write-Host "  CIS Controls: 1.3.1, 5.2.3.5, 5.2.3.6, 5.2.4.1" -ForegroundColor Yellow
    Write-Host "===============================================`n" -ForegroundColor Yellow

    $allFindings = @()

    # ---------- Step 1: Users (basic) ----------
    Write-Host "[*] Fetching users (basic) ..." -ForegroundColor Cyan
    try {
        $users = Get-MgUser -All -Property "id,displayName,userPrincipalName,accountEnabled"
    }
    catch {
        $errorMessage = $_.Exception.Message
        $users = @()

        $allFindings += New-FindingObject `
            -CISControl  "5.2.3.5" `
            -CISLevel    "L1" `
            -Title       "Weak authentication coverage (MFA registration)" `
            -Status      "Warning" `
            -Severity    "Medium" `
            -Module      "PasswordAuthPosture" `
            -Detail      "Unable to enumerate users for MFA posture analysis. Graph query failed: $errorMessage" `
            -Evidence    "Get-MgUser call failed." `
            -Remediation "Ensure Directory.Read.All and Reports.Read.All (for MFA reports) are granted before rerunning this assessment."

        # We still proceed to other checks where possible.
    }

    $totalUsers    = ($users | Measure-Object).Count
    $disabledUsers = ($users | Where-Object { $_.AccountEnabled -eq $false }).Count
    if ($totalUsers -gt 0) {
        Write-Host "    Found $totalUsers user(s) ($disabledUsers disabled)." -ForegroundColor Gray
    }

    # Try to fetch signInActivity (evidence only)
    $signInOk = $true
    try {
        Write-Host "[*] Fetching sign-in activity (may require AuditLog.Read.All) ..." -ForegroundColor Cyan
        $usersSignin = Get-MgUser -All -Property "id,displayName,userPrincipalName,accountEnabled,signInActivity" |
            Select-Object displayName,userPrincipalName,accountEnabled,
                @{n="lastSignInDateTime";e={$_.SignInActivity.LastSignInDateTime}},
                @{n="lastNonInteractiveSignInDateTime";e={$_.SignInActivity.LastNonInteractiveSignInDateTime}}

        # We won’t export here; use evidence strings instead.
    }
    catch {
        $signInOk = $false
        Write-Host "[WARNING] Sign-in activity could not be queried (likely missing AuditLog.Read.All)." -ForegroundColor Yellow
    }

    # ---------- Step 2: Authentication Methods Policy (system-preferred MFA) ----------
    Write-Host "[*] Fetching Authentication Methods Policy ..." -ForegroundColor Cyan
    try {
        $authPolicy = Get-MgPolicyAuthenticationMethodPolicy

        # Attempt to read system-preferred MFA flag (property name can vary)
        $sysPref = $null
        if ($authPolicy.PSObject.Properties.Name -contains "IsSystemPreferredAuthenticationMethodEnabled") {
            $sysPref = $authPolicy.IsSystemPreferredAuthenticationMethodEnabled
        }
        elseif ($authPolicy.PSObject.Properties.Name -contains "SystemPreferredAuthenticationMethodEnabled") {
            $sysPref = $authPolicy.SystemPreferredAuthenticationMethodEnabled
        }

        if ($null -ne $sysPref) {
            if ($sysPref -eq $true) {
                $allFindings += New-FindingObject `
                    -CISControl  "5.2.3.6" `
                    -CISLevel    "L1" `
                    -Title       "System-preferred multifactor authentication is enabled" `
                    -Status      "Pass" `
                    -Severity    "Informational" `
                    -Module      "PasswordAuthPosture" `
                    -Detail      "System-preferred multifactor authentication is enabled in the tenant." `
                    -Evidence    "SystemPreferredMFA flag = true on Authentication Methods Policy." `
                    -Remediation "No action required. Periodically review policy to ensure strong methods remain preferred."
            }
            else {
                $allFindings += New-FindingObject `
                    -CISControl  "5.2.3.6" `
                    -CISLevel    "L1" `
                    -Title       "System-preferred multifactor authentication is enabled" `
                    -Status      "Fail" `
                    -Severity    "Medium" `
                    -Module      "PasswordAuthPosture" `
                    -Detail      "System-preferred multifactor authentication is NOT enabled." `
                    -Evidence    "SystemPreferredMFA flag = false on Authentication Methods Policy." `
                    -Remediation "Enable system-preferred multifactor authentication in Authentication Methods Policy to align with CIS 5.2.3.6."
            }
        }
        else {
            $allFindings += New-FindingObject `
                -CISControl  "5.2.3.6" `
                -CISLevel    "L1" `
                -Title       "System-preferred multifactor authentication is enabled" `
                -Status      "Warning" `
                -Severity    "Medium" `
                -Module      "PasswordAuthPosture" `
                -Detail      "Could not read a system-preferred MFA flag from Authentication Methods Policy; property not exposed in current API response." `
                -Evidence    "Authentication Methods Policy object lacks IsSystemPreferredAuthenticationMethodEnabled/SystemPreferredAuthenticationMethodEnabled." `
                -Remediation "Manually verify in Entra ID > Authentication methods that system-preferred MFA is enabled in line with CIS 5.2.3.6."
        }
    }
    catch {
        $errorMessage = $_.Exception.Message
        $allFindings += New-FindingObject `
            -CISControl  "5.2.3.6" `
            -CISLevel    "L1" `
            -Title       "System-preferred multifactor authentication is enabled" `
            -Status      "Warning" `
            -Severity    "Medium" `
            -Module      "PasswordAuthPosture" `
            -Detail      "Could not read Authentication Methods Policy (likely missing Policy.Read.All or insufficient permissions)." `
            -Evidence    "Get-MgPolicyAuthenticationMethodPolicy failed: $errorMessage" `
            -Remediation "Grant Policy.Read.All to the assessment identity and retry. Manually verify system-preferred MFA configuration in the portal."

    }

    # ---------- Step 3: MFA & SSPR registration details ----------
    Write-Host "[*] Fetching user registration details (MFA/SSPR) ..." -ForegroundColor Cyan
    try {
        $reg = Get-MgReportAuthenticationMethodUserRegistrationDetail -All
        $total         = $reg.Count
        $mfaRegistered = ($reg | Where-Object { $_.IsMfaRegistered    -eq $true }).Count
        $ssprEnabled   = ($reg | Where-Object { $_.IsSsprEnabled      -eq $true }).Count
        $ssprRegistered= ($reg | Where-Object { $_.IsSsprRegistered   -eq $true }).Count

        $mfaPct  = if ($total -gt 0) { [Math]::Round(($mfaRegistered / $total) * 100, 2) } else { 0 }
        $ssprPct = if ($total -gt 0) { [Math]::Round(($ssprEnabled   / $total) * 100, 2) } else { 0 }

        # CIS 5.2.4.1 – SSPR enabled for all users (approximate by % enabled)
        if ($ssprEnabled -eq $total -and $total -gt 0) {
            $allFindings += New-FindingObject `
                -CISControl  "5.2.4.1" `
                -CISLevel    "L1" `
                -Title       "Self-service password reset is enabled for all users" `
                -Status      "Pass" `
                -Severity    "Informational" `
                -Module      "PasswordAuthPosture" `
                -Detail      "Self-service password reset (SSPR) is enabled for all users." `
                -Evidence    "SSPR enabled: $ssprEnabled/$total users ($ssprPct%)." `
                -Remediation "No action required. Regularly review SSPR configuration and ensure backup methods are robust."
        }
        else {
            $allFindings += New-FindingObject `
                -CISControl  "5.2.4.1" `
                -CISLevel    "L1" `
                -Title       "Self-service password reset is enabled for all users" `
                -Status      "Fail" `
                -Severity    "Medium" `
                -Module      "PasswordAuthPosture" `
                -Detail      "Self-service password reset (SSPR) is not enabled for all users." `
                -Evidence    "SSPR enabled: $ssprEnabled/$total users ($ssprPct%)." `
                -Remediation "Configure SSPR for all users in Entra ID > Password reset to align with CIS 5.2.4.1."
        }

        # MFA coverage (weak authentication coverage)
        if (($total - $mfaRegistered) -ge $MfaNonComplianceThreshold) {
            $allFindings += New-FindingObject `
                -CISControl  "5.2.3.5" `
                -CISLevel    "L1" `
                -Title       "Weak authentication coverage (MFA registration)" `
                -Status      "Fail" `
                -Severity    "High" `
                -Module      "PasswordAuthPosture" `
                -Detail      "One or more users are not registered for MFA, indicating weak authentication coverage." `
                -Evidence    "MFA registered: $mfaRegistered/$total users ($mfaPct%). Non-compliant threshold: $MfaNonComplianceThreshold." `
                -Remediation "Require all users (especially admins and high-risk accounts) to register MFA via Conditional Access or registration policies per CIS 5.2.3.5."
        }
        else {
            $allFindings += New-FindingObject `
                -CISControl  "5.2.3.5" `
                -CISLevel    "L1" `
                -Title       "Weak authentication coverage (MFA registration)" `
                -Status      "Pass" `
                -Severity    "Informational" `
                -Module      "PasswordAuthPosture" `
                -Detail      "MFA registration coverage meets the configured non-compliance threshold." `
                -Evidence    "MFA registered: $mfaRegistered/$total users ($mfaPct%). Non-compliant threshold: $MfaNonComplianceThreshold." `
                -Remediation "No action required. Continue monitoring MFA coverage as new accounts are created."
        }

    }
    catch {
        $errorMessage = $_.Exception.Message

        $allFindings += New-FindingObject `
            -CISControl  "5.2.3.5" `
            -CISLevel    "L1" `
            -Title       "Weak authentication coverage (MFA registration)" `
            -Status      "Warning" `
            -Severity    "Medium" `
            -Module      "PasswordAuthPosture" `
            -Detail      "Could not query MFA registration report (requires Reports.Read.All and AuditLog.Read.All)." `
            -Evidence    "Get-MgReportAuthenticationMethodUserRegistrationDetail failed: $errorMessage" `
            -Remediation "Grant Reports.Read.All and AuditLog.Read.All to the assessment identity and rerun."

        $allFindings += New-FindingObject `
            -CISControl  "5.2.4.1" `
            -CISLevel    "L1" `
            -Title       "Self-service password reset is enabled for all users" `
            -Status      "Warning" `
            -Severity    "Medium" `
            -Module      "PasswordAuthPosture" `
            -Detail      "Could not query SSPR registration status (requires Reports.Read.All and AuditLog.Read.All)." `
            -Evidence    "Get-MgReportAuthenticationMethodUserRegistrationDetail failed: $errorMessage" `
            -Remediation "Grant Reports.Read.All and AuditLog.Read.All to the assessment identity and rerun."
    }

    # ---------- Step 4: Password expiration policy (Domains) ----------
    Write-Host "[*] Checking password expiration policy (Domains) ..." -ForegroundColor Cyan
    try {
        $domains = Get-MgDomain -All -Property "id,passwordValidityPeriodInDays,passwordNotificationWindowInDays" |
            Select-Object Id, PasswordValidityPeriodInDays, PasswordNotificationWindowInDays

        $nonCompliant = @()
        foreach ($d in $domains) {
            if ($null -eq $d.PasswordValidityPeriodInDays) {
                continue
            }
            # CIS 1.3.1: Set passwords to never expire – often mapped to 2147483647
            if ($d.PasswordValidityPeriodInDays -ne 2147483647) {
                $nonCompliant += $d
            }
        }

        if ($domains.Count -eq 0) {
            $allFindings += New-FindingObject `
                -CISControl  "1.3.1" `
                -CISLevel    "L1" `
                -Title       "Password expiration policy set to never expire" `
                -Status      "Warning" `
                -Severity    "Low" `
                -Module      "PasswordAuthPosture" `
                -Detail      "No domain objects were returned when checking password expiration policy." `
                -Evidence    "Get-MgDomain returned zero records." `
                -Remediation "Verify domain configuration in Entra ID and confirm password policies are defined and visible via Graph."
        }
        elseif ($nonCompliant.Count -eq 0) {
            $allFindings += New-FindingObject `
                -CISControl  "1.3.1" `
                -CISLevel    "L1" `
                -Title       "Password expiration policy set to never expire" `
                -Status      "Pass" `
                -Severity    "Informational" `
                -Module      "PasswordAuthPosture" `
                -Detail      "All checked domains appear configured for passwords to never expire, aligned with the recommended setting for cloud accounts." `
                -Evidence    "All domains have PasswordValidityPeriodInDays = 2147483647." `
                -Remediation "No action required. Periodically confirm that passwordless and MFA methods are enforced to compensate for non-expiring passwords."
        }
        else {
            $domainList = ($nonCompliant | Select-Object -ExpandProperty Id) -join "; "
            $allFindings += New-FindingObject `
                -CISControl  "1.3.1" `
                -CISLevel    "L1" `
                -Title       "Password expiration policy set to never expire" `
                -Status      "Fail" `
                -Severity    "Medium" `
                -Module      "PasswordAuthPosture" `
                -Detail      "One or more domains are not configured with 'passwords never expire' for cloud accounts, which may diverge from the CIS 1.3.1 guidance for Entra-only identities." `
                -Evidence    "Non-compliant domains: $domainList" `
                -Remediation "In Entra ID, update password expiration policies for these domains to meet CIS 1.3.1, or document a compensating control."
        }
    }
    catch {
        $errorMessage = $_.Exception.Message
        $allFindings += New-FindingObject `
            -CISControl  "1.3.1" `
            -CISLevel    "L1" `
            -Title       "Password expiration policy set to never expire" `
            -Status      "Warning" `
            -Severity    "Medium" `
            -Module      "PasswordAuthPosture" `
            -Detail      "Could not read domain password policies (requires Domain.Read.All)." `
            -Evidence    "Get-MgDomain failed: $errorMessage" `
            -Remediation "Grant Domain.Read.All and rerun. Manually verify password expiration settings in the portal."
    }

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
    Write-Host "[*] PasswordAuthPosture module complete.`n" -ForegroundColor Cyan

    return $allFindings
}
