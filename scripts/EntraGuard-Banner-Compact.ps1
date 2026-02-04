# EntraGuard Compact Banner
# Add this to the beginning of your main PowerShell script

function Show-EntraGuardBanner {
    [CmdletBinding()]
    param()

    $bannerCompact = @"

    ╔═══════════════════════════════════════════════════════════════════╗
    ║                                                                   ║
    ║     ███████╗███╗   ██╗████████╗██████╗  █████╗                   ║
    ║     ██╔════╝████╗  ██║╚══██╔══╝██╔══██╗██╔══██╗                  ║
    ║     █████╗  ██╔██╗ ██║   ██║   ██████╔╝███████║                  ║
    ║     ██╔══╝  ██║╚██╗██║   ██║   ██╔══██╗██╔══██║                  ║
    ║     ███████╗██║ ╚████║   ██║   ██║  ██║██║  ██║                  ║
    ║     ╚══════╝╚═╝  ╚═══╝   ╚═╝   ╚═╝  ╚═╝╚═╝  ╚═╝                  ║
    ║                                                                   ║
    ║     ██████╗ ██╗   ██╗ █████╗ ██████╗ ██████╗                     ║
    ║    ██╔════╝ ██║   ██║██╔══██╗██╔══██╗██╔══██╗                    ║
    ║    ██║  ███╗██║   ██║███████║██████╔╝██║  ██║                    ║
    ║    ██║   ██║██║   ██║██╔══██║██╔══██╗██║  ██║                    ║
    ║    ╚██████╔╝╚██████╔╝██║  ██║██║  ██║██████╔╝                    ║
    ║     ╚═════╝  ╚═════╝ ╚═╝  ╚═╝╚═╝  ╚═╝╚═════╝                     ║
    ║                                                                   ║
    ║   Automated Entra ID IAM Assessment Toolkit v1.0                 ║
    ║   CIS Microsoft 365 Benchmark Security Scanner                   ║
    ║                                                                   ║
    ╚═══════════════════════════════════════════════════════════════════╝

"@

    Write-Host $bannerCompact -ForegroundColor Cyan
}

# Call the banner at script start
Show-EntraGuardBanner
