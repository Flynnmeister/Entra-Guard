# set encoding so banner characters display properly
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$OutputEncoding = [System.Text.Encoding]::UTF8

function Show-EntraGuardBanner {
    [CmdletBinding()]
    param()

    $bannerCompact = @"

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
    ║   [1] Press 1 to continue                                         ║
    ║   [2] Press 2 to quit                                             ║
    ║                                                                   ║
    ╚═══════════════════════════════════════════════════════════════════╝

"@

    Clear-Host
    Write-Host $bannerCompact -ForegroundColor Cyan
}

function Show-MainMenu {
    param()

    while ($true) {
        Show-EntraGuardBanner

        $choice = Read-Host "Enter your choice"

        switch ($choice) {
            '1' {
                # Continue into main toolkit logic
                Write-Host "Continuing into EntraGuard Toolkit..." -ForegroundColor Green
                Start-Sleep -Seconds 1

                # Call your main function or script block here
                # e.g.:
                # Invoke-EntraGuardToolkit
                break
            }
            '2' {
                Write-Host "Exiting EntraGuard Toolkit. Goodbye." -ForegroundColor Yellow
                Start-Sleep -Seconds 1
                exit
            }
            default {
                Write-Host "Invalid selection. Please press 1 to continue or 2 to quit." -ForegroundColor Red
                Start-Sleep -Seconds 1
            }
        }
    }
}

# Script entry point
Show-MainMenu