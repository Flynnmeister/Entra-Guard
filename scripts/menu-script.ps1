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


# second screen
function Show-ModulesMenu {
    [CmdletBinding()]
    param()

    Clear-Host
    Write-Host ""
    Write-Host " EntraGuard Modules Menu" -ForegroundColor Cyan
    Write-Host " ======================================================"
    Write-Host " [1] Run Core Assessment"
    Write-Host " [2] Run Shadow Admin Detection"
    Write-Host " [3] Run Guest Access Review"
    Write-Host " [4] Run All Modules"
    Write-Host " [B] Back to logo screen"
    Write-Host " [Q] Quit"
    Write-Host " ======================================================"
    Write-Host ""

    $choice = Read-Host "Enter your choice"

    switch ($choice.ToUpper()) {
        '1' {
            Write-Host "Running Core Assessment..." -ForegroundColor Green
            # Invoke-CoreAssessment
        }
        '2' {
            Write-Host "Running Shadow Admin Detection..." -ForegroundColor Green
            # Invoke-ShadowAdminModule
        }
        '3' {
            Write-Host "Running Guest Access Review..." -ForegroundColor Green
            # Invoke-GuestAccessModule
        }
        '4' {
            Write-Host "Running all modules..." -ForegroundColor Green
            # Invoke-AllModules
        }
        'B' {
            # Go back to first (logo) screen
            Show-MainMenu
        }
        'Q' {
            Write-Host "Exiting EntraGuard Toolkit. Goodbye." -ForegroundColor Yellow
            Start-Sleep -Seconds 1
            exit
        }
        default {
            Write-Host "Invalid selection. Please try again." -ForegroundColor Red
            Start-Sleep -Seconds 1
            Show-ModulesMenu
        }
    }
}

#first screen logic
function Show-MainMenu {
    while ($true) {
        Show-EntraGuardBanner

        $choice = Read-Host "Enter your choice"

        switch ($choice) {
            '1' {
                # Go to second screen with module options
                Show-ModulesMenu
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

# Entry point
Show-MainMenu