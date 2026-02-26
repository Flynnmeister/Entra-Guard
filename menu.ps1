# menu.ps1
# EntraGuard Toolkit — CLI entry point

[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$OutputEncoding = [System.Text.Encoding]::UTF8

$root = $PSScriptRoot

. "$root\core\config.ps1"
. "$root\core\reporting-helpers.ps1"

. "$root\modules\globalAdmin.ps1"
. "$root\modules\appCredentials.ps1"
. "$root\modules\stale-accounts.ps1"
# . "$root\modules\authentication.ps1"
# . "$root\modules\conditionalAccess.ps1"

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
        Write-Host "  EntraGuard — Module Selection" -ForegroundColor Cyan
        Write-Host "  ======================================================" -ForegroundColor Cyan
        Write-Host "  [1] Global Admin Role Assignments  (CIS 1.1.1, 1.1.2, 1.1.3, 5.2.2.1, 5.3.4)"
        Write-Host "  [2] App Credential Exposure        (CIS 5.1.2.2, 5.1.5.1, 5.1.5.2, 9.1.10, 9.1.11)"
        Write-Host "  [3] Stale Account Detection        (CIS 5.3.2, 5.3.3)"
        Write-Host "  [A] Run All Modules"
        Write-Host "  [B] Back"
        Write-Host "  [Q] Quit"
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
            
            'A' {
                $findings = @(
                    Invoke-GlobalAdminAssessment
                    Invoke-AppCredentialAssessment
                    # Invoke-AuthenticationAssessment
                    # Invoke-ConditionalAccessAssessment
                )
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
