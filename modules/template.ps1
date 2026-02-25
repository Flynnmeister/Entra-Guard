# modules/_template.ps1
# Replace MODULENAME with your module name.
# Never call Connect-MgGraph inside a module — that lives in Start-Assessment.ps1 only.

. "$PSScriptRoot\..\core\config.ps1"
. "$PSScriptRoot\..\core\reporting-helpers.ps1"

function Invoke-MODULENAMEAssessment {
    Write-Host "`n============================================" -ForegroundColor Yellow
    Write-Host "  MODULE: MODULENAME"                         -ForegroundColor Yellow
    Write-Host "  CIS Controls: X.X.X | X.X.X"              -ForegroundColor Yellow
    Write-Host "============================================`n" -ForegroundColor Yellow

    $allFindings = @(
        # Test-CISxxx-CheckName
    )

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
    Write-Host "[*] MODULENAME module complete.`n" -ForegroundColor Cyan

    return $allFindings
}
