# menu.ps1
# EntraGuard Toolkit - CLI entry point

[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$OutputEncoding = [System.Text.Encoding]::UTF8

$root = $PSScriptRoot

. "$root\core\config.ps1"
. "$root\core\reporting-helpers.ps1"
. "$root\modules\global-admin.ps1"
. "$root\modules\app-credentials.ps1"
. "$root\modules\stale-accounts.ps1"
. "$root\modules\over-permissioned-groups.ps1"
. "$root\modules\tenant-security-posture.ps1"
. "$root\modules\guest-access.ps1"
. "$root\modules\access-reviews.ps1"
. "$root\modules\password-auth-posture.ps1"
. "$root\modules\pim.ps1"
. "$root\modules\device-trust.ps1"
. "$root\modules\custom-admin-roles.ps1"
. "$root\modules\audit-log-config.ps1"
. "$root\modules\mfa-registration-gap.ps1"
. "$root\modules\disabled-user-permissions.ps1" 
. "$root\modules\subscription-owner-review.ps1"




#region --- BANNER ---
function Show-EntraGuardBanner {
    $banner = @"

    ╔═══════════════════════════════════════════════════════════════════╗
    ║                                                                   ║
    ║     ███████╗███╗   ██╗████████╗██████╗  █████╗                    ║
    ║     ██╔════╝████╗  ██║╚══██╔══╝██╔══██╗██╔══██╗                   ║
    ║     █████╗  ██╔██╗ ██║   ██║   ██████╔╝███████║                   ║
    ║     ██╔══╝  ██║╚██╗██║   ██║   ██╔══██╗██╔══██║                   ║
    ║     ███████╗██║ ╚████║   ██║   ██║  ██║██║  ██║                   ║
    ║     ╚══════╝╚═╝  ╚═══╝   ╚═╝   ╚═╝  ╚═╝╚═╝  ╚═╝                   ║
    ║                                                                   ║
    ║     ██████╗ ██╗   ██╗ █████╗ ██████╗ ██████╗                      ║
    ║    ██╔════╝ ██║   ██║██╔══██╗██╔══██╗██╔══██╗                     ║
    ║    ██║  ███╗██║   ██║███████║██████╔╝██║  ██║                     ║
    ║    ██║   ██║██║   ██║██╔══██║██╔══██╗██║  ██║                     ║
    ║    ╚██████╔╝╚██████╔╝██║  ██║██║  ██║██████╔╝                     ║
    ║     ╚═════╝  ╚═════╝ ╚═╝  ╚═╝╚═╝  ╚═╝╚═════╝                      ║
    ║                                                                   ║
    ║   Automated Entra ID IAM Assessment Toolkit v1.0                  ║
    ║                                                                   ║
    ║   [1] Connect and Continue                                        ║
    ║   [2] Quit                                                        ║
    ║                                                                   ║
    ╚═══════════════════════════════════════════════════════════════════╝

"@
    Clear-Host
    Write-Host $banner -ForegroundColor Cyan
}
#endregion

#region --- CONNECT ---
function Invoke-ToolkitConnect {
    Write-Host "[*] Connecting to Microsoft Graph..." -ForegroundColor Cyan

    Connect-MgGraph `
        -TenantId    $global:ToolkitConfig.TenantId `
        -Scopes      $global:ToolkitConfig.Scopes `
        -Environment $global:ToolkitConfig.Environment `
        -NoWelcome

    $ctx = Get-MgContext
    if (-not $ctx) {
        Write-Host "[!] Connection failed. Please try again." -ForegroundColor Red
        return $false
    }

    Write-Host "[+] Connected as $($ctx.Account) to tenant $($ctx.TenantId)" -ForegroundColor Green
    Write-Host "[*] Note: Modules 11, 14, and 15 require a separate Az session." -ForegroundColor DarkGray
    Write-Host "[*] Run: Connect-AzAccount -Tenant '$($global:ToolkitConfig.TenantId)' -Environment '$($global:ToolkitConfig.AzConnection.Environment)'" -ForegroundColor DarkGray
    Write-Host "[*] Note: Module 12 requires a separate Exchange Online session." -ForegroundColor DarkGray
    Write-Host "[*] Run: Connect-ExchangeOnline -Organization '$($global:ToolkitConfig.ExchangeOnline.Organization)'" -ForegroundColor DarkGray
    return $true
}
#endregion


#region --- EXPORT ---
function Export-Findings {
    param ([array]$Findings)

    if (-not (Test-Path $global:ToolkitConfig.ReportPath)) {
        New-Item -ItemType Directory -Path $global:ToolkitConfig.ReportPath | Out-Null
    }

    $timestamp  = Get-Date -Format "yyyyMMdd_HHmm"
    $reportFile = Join-Path $global:ToolkitConfig.ReportPath "Assessment_$timestamp.csv"
    $Findings | Export-Csv -Path $reportFile -NoTypeInformation

    Write-Host "`n[+] Report saved: $reportFile" -ForegroundColor Green
    $Findings | Format-Table CISControl, Module, Status, Title -AutoSize
}
#endregion


#region --- MODULES MENU ---
function Show-ModulesMenu {
    while ($true) {
        Clear-Host
        Write-Host ""
        Write-Host "  EntraGuard - Module Selection" -ForegroundColor Cyan
        Write-Host "  ======================================================" -ForegroundColor Cyan
        Write-Host "  [1]  Global Admin Role Assignments      (CIS 1.1.1, 1.1.2, 1.1.3, 5.2.2.1, 5.3.4)"
        Write-Host "  [2]  App Credential Exposure            (CIS 5.1.2.2, 5.1.5.1, 5.1.5.2, 9.1.10, 9.1.11)"
        Write-Host "  [3]  Stale Account Detection            (CIS 5.3.2, 5.3.3)"
        Write-Host "  [4]  Over-Permissioned Groups and Roles (CIS 1.2.1, 5.3.1, 5.3.3, 5.3.4)"
        Write-Host "  [5]  Tenant Security Posture            (CIS 5.1.2.3 - 5.1.2.6)"
        Write-Host "  [6]  Guest and External Access Risk     (CIS 5.1.6, 5.3.2, 7.2.7, 9.1.1 - 9.1.3)"
        Write-Host "  [7]  Access Reviews                     (CIS 5.3.2, 5.3.3)"
        Write-Host "  [8]  Auth / MFA / Password Posture      (CIS 1.3.1, 5.2.3.5, 5.2.3.6, 5.2.4.1)"
        Write-Host "  [9]  Privileged Identity Management     (CIS 5.3.1, 5.3.4, 5.3.5)"
        Write-Host "  [10] Devices and Endpoint Trust         (CIS 4.1, 4.2, 5.2.2.9, 5.2.2.10)"
        Write-Host "  [11] Custom Subscription Admin Roles    (CIS 5.2.3)     * Requires Connect-AzAccount" -ForegroundColor Gray
        Write-Host "  [12] Audit Log Configuration            (CIS 3.1.1)    * Requires Connect-ExchangeOnline" -ForegroundColor Gray
        Write-Host "  [13] MFA Registration Gap               (CIS 5.2.3.4, 5.2.2.1)"
        Write-Host "  [14] Disabled User Permissions          (CIS 5.3.5)    * Requires Connect-AzAccount" -ForegroundColor Gray
        Write-Host "  [15] Subscription Owner Review          (CIS 5.2.7)    * Requires Connect-AzAccount" -ForegroundColor Gray
        Write-Host "  [A]  Run All Modules"
        Write-Host "  [B]  Back"
        Write-Host "  [Q]  Quit"
        Write-Host "  ======================================================" -ForegroundColor Cyan
        Write-Host ""

        $choice = Read-Host "  Enter your choice"

        switch ($choice.ToUpper()) {
            '1' {
                $findings = @(Invoke-GlobalAdminAssessment)
                Export-Findings -Findings $findings
                Read-Host "`n  Press Enter to return to menu"
            }
            '2' {
                $findings = @(Invoke-AppCredentialAssessment)
                Export-Findings -Findings $findings
                Read-Host "`n  Press Enter to return to menu"
            }
            '3' {
                $findings = @(Invoke-StaleAccountsAssessment)
                Export-Findings -Findings $findings
                Read-Host "`n  Press Enter to return to menu"
            }
            '4' {
                $findings = @(Invoke-OverPermissionedGroupsAssessment)
                Export-Findings -Findings $findings
                Read-Host "`n  Press Enter to return to menu"
            }
            '5' {
                $findings = @(Invoke-TenantSecurityPostureAssessment)
                Export-Findings -Findings $findings
                Read-Host "`n  Press Enter to return to menu"
            }
            '6' {
                $findings = @(Invoke-GuestAccessAssessment)
                Export-Findings -Findings $findings
                Read-Host "`n  Press Enter to return to menu"
            }
            '7' {
                $findings = @(Invoke-AccessReviewsAssessment)
                Export-Findings -Findings $findings
                Read-Host "`n  Press Enter to return to menu"
            }
            '8' {
                $findings = @(Invoke-PasswordAuthPostureAssessment)
                Export-Findings -Findings $findings
                Read-Host "`n  Press Enter to return to menu"
            }
            '9' {
                $findings = @(Invoke-PIMAssessment)
                Export-Findings -Findings $findings
                Read-Host "`n  Press Enter to return to menu"
            }
            '10' {
                $findings = @(Invoke-DeviceTrustAssessment)
                Export-Findings -Findings $findings
                Read-Host "`n  Press Enter to return to menu"
            }
            '11' {
                $findings = @(Invoke-CustomAdminRolesAssessment)
                if ($findings.Count -gt 0) { Export-Findings -Findings $findings }
                Read-Host "`n  Press Enter to return to menu"
            }
            '12' {
                $findings = @(Invoke-AuditLogConfigAssessment)
                if ($findings.Count -gt 0) { Export-Findings -Findings $findings }
                Read-Host "`n  Press Enter to return to menu"
            }
            '13' {
                $findings = @(Invoke-MfaRegistrationGapAssessment)
                Export-Findings -Findings $findings
                Read-Host "`n  Press Enter to return to menu"
            }
            '14' {
                $findings = @(Invoke-DisabledUserPermissionsAssessment)
                if ($findings.Count -gt 0) { Export-Findings -Findings $findings }
                Read-Host "`n  Press Enter to return to menu"
            }
            '15' {
                $findings = @(Invoke-SubscriptionOwnerReviewAssessment)
                if ($findings.Count -gt 0) { Export-Findings -Findings $findings }
                Read-Host "`n  Press Enter to return to menu"
            }
            'A' {
                $findings = @()

                if (Get-Command Invoke-GlobalAdminAssessment -ErrorAction SilentlyContinue) {
                    $findings += Invoke-GlobalAdminAssessment
                } else { Write-Host "[!] Invoke-GlobalAdminAssessment not found - skipping." -ForegroundColor Red }

                if (Get-Command Invoke-AppCredentialAssessment -ErrorAction SilentlyContinue) {
                    $findings += Invoke-AppCredentialAssessment
                } else { Write-Host "[!] Invoke-AppCredentialAssessment not found - skipping." -ForegroundColor Red }

                if (Get-Command Invoke-StaleAccountsAssessment -ErrorAction SilentlyContinue) {
                    $findings += Invoke-StaleAccountsAssessment
                } else { Write-Host "[!] Invoke-StaleAccountsAssessment not found - skipping." -ForegroundColor Red }

                if (Get-Command Invoke-OverPermissionedGroupsAssessment -ErrorAction SilentlyContinue) {
                    $findings += Invoke-OverPermissionedGroupsAssessment
                } else { Write-Host "[!] Invoke-OverPermissionedGroupsAssessment not found - skipping." -ForegroundColor Red }

                if (Get-Command Invoke-TenantSecurityPostureAssessment -ErrorAction SilentlyContinue) {
                    $findings += Invoke-TenantSecurityPostureAssessment
                } else { Write-Host "[!] Invoke-TenantSecurityPostureAssessment not found - skipping." -ForegroundColor Red }

                if (Get-Command Invoke-GuestAccessAssessment -ErrorAction SilentlyContinue) {
                    $findings += Invoke-GuestAccessAssessment
                } else { Write-Host "[!] Invoke-GuestAccessAssessment not found - skipping." -ForegroundColor Red }

                if (Get-Command Invoke-AccessReviewsAssessment -ErrorAction SilentlyContinue) {
                    $findings += Invoke-AccessReviewsAssessment
                } else { Write-Host "[!] Invoke-AccessReviewsAssessment not found - skipping." -ForegroundColor Red }

                if (Get-Command Invoke-PasswordAuthPostureAssessment -ErrorAction SilentlyContinue) {
                    $findings += Invoke-PasswordAuthPostureAssessment
                } else { Write-Host "[!] Invoke-PasswordAuthPostureAssessment not found - skipping." -ForegroundColor Red }

                if (Get-Command Invoke-PIMAssessment -ErrorAction SilentlyContinue) {
                    $findings += Invoke-PIMAssessment
                } else { Write-Host "[!] Invoke-PIMAssessment not found - skipping." -ForegroundColor Red }

                if (Get-Command Invoke-DeviceTrustAssessment -ErrorAction SilentlyContinue) {
                    $findings += Invoke-DeviceTrustAssessment
                } else { Write-Host "[!] Invoke-DeviceTrustAssessment not found - skipping." -ForegroundColor Red }

                if (Get-Command Invoke-CustomAdminRolesAssessment -ErrorAction SilentlyContinue) {
                    $findings += Invoke-CustomAdminRolesAssessment
                } else { Write-Host "[!] Invoke-CustomAdminRolesAssessment not found - skipping." -ForegroundColor Red }

                if (Get-Command Invoke-AuditLogConfigAssessment -ErrorAction SilentlyContinue) {
                    $findings += Invoke-AuditLogConfigAssessment
                } else { Write-Host "[!] Invoke-AuditLogConfigAssessment not found - skipping." -ForegroundColor Red }

                if (Get-Command Invoke-MfaRegistrationGapAssessment -ErrorAction SilentlyContinue) {
                    $findings += Invoke-MfaRegistrationGapAssessment
                } else { Write-Host "[!] Invoke-MfaRegistrationGapAssessment not found - skipping." -ForegroundColor Red }

                if (Get-Command Invoke-DisabledUserPermissionsAssessment -ErrorAction SilentlyContinue) {
                    $findings += Invoke-DisabledUserPermissionsAssessment
                } else { Write-Host "[!] Invoke-DisabledUserPermissionsAssessment not found - skipping." -ForegroundColor Red }

                if (Get-Command Invoke-SubscriptionOwnerReviewAssessment -ErrorAction SilentlyContinue) {
                    $findings += Invoke-SubscriptionOwnerReviewAssessment
                } else { Write-Host "[!] Invoke-SubscriptionOwnerReviewAssessment not found - skipping." -ForegroundColor Red }

                Export-Findings -Findings $findings
                Read-Host "`n  Press Enter to return to menu"
            }
            'B' { return }
            'Q' {
                Write-Host "`n  Exiting EntraGuard. Goodbye." -ForegroundColor Yellow
                Start-Sleep -Seconds 1
                exit
            }
            default {
                Write-Host "  Invalid selection." -ForegroundColor Red
                Start-Sleep -Seconds 1
            }
        }
    }
}
#endregion


#region --- MAIN MENU ---
function Show-MainMenu {
    while ($true) {
        Show-EntraGuardBanner

        $choice = Read-Host "  Enter your choice"

        switch ($choice) {
            '1' {
                $connected = Invoke-ToolkitConnect
                if ($connected) {
                    Show-ModulesMenu
                }
            }
            '2' {
                Write-Host "`n  Exiting EntraGuard. Goodbye." -ForegroundColor Yellow
                Start-Sleep -Seconds 1
                exit
            }
            default {
                Write-Host "  Invalid selection. Press 1 to continue or 2 to quit." -ForegroundColor Red
                Start-Sleep -Seconds 1
            }
        }
    }
}
#endregion


# Entry point
Show-MainMenu