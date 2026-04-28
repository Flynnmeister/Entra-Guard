# core/reporting-helpers.ps1
# Shared schema, connection validation, summary output, and export functions
# used by every module in the Entra Guard toolkit.



#region --- SCHEMA: New-FindingObject ---
function New-FindingObject {
    param (
        [Parameter(Mandatory)][string]$CISControl,
        [Parameter(Mandatory)][string]$CISLevel,
        [Parameter(Mandatory)][string]$Title,
        [Parameter(Mandatory)][ValidateSet("Pass","Fail","Warning","Error")][string]$Status,
        [Parameter(Mandatory)][ValidateSet("Critical","High","Medium","Low","Informational")][string]$Severity,
        [Parameter(Mandatory)][string]$Module,
        [Parameter(Mandatory)][string]$Detail,
        [string]$Evidence    = "",
        [string]$Remediation = ""
    )

    return [PSCustomObject]@{
        Timestamp   = (Get-Date -Format "yyyy-MM-dd HH:mm:ss")
        TenantId    = $global:ToolkitConfig.TenantId
        CISControl  = $CISControl
        CISLevel    = $CISLevel
        Module      = $Module
        Title       = $Title
        Status      = $Status
        Severity    = $Severity
        Detail      = $Detail
        Evidence    = $Evidence
        Remediation = $Remediation
    }
}
#endregion



#region --- CONNECTION VALIDATION: Test-ModuleConnections ---
function Test-ModuleConnections {
    param (
        [Parameter(Mandatory)][string]$ModuleName
    )

    $requiredConnections = $global:ToolkitConfig.ModuleConnections[$ModuleName]

    if (-not $requiredConnections) {
        Write-Warning "[!] No connection requirements defined for module '$ModuleName' in ToolkitConfig.ModuleConnections. Proceeding without validation."
        return $true
    }

    $allValid = $true

    foreach ($connection in $requiredConnections) {
        switch ($connection) {

            "MgGraph" {
                $ctx = Get-MgContext -ErrorAction SilentlyContinue
                if (-not $ctx) {
                    Write-Warning "[!] Microsoft Graph session not found for module '$ModuleName'."
                    Write-Warning "    Run: Connect-MgGraph -TenantId '$($global:ToolkitConfig.TenantId)' -Scopes `$global:ToolkitConfig.Scopes"
                    $allValid = $false
                } else {
                    Write-Host "[+] MgGraph session active. Account: $($ctx.Account)" -ForegroundColor DarkGray
                }
            }

            "Az" {
                $ctx = Get-AzContext -ErrorAction SilentlyContinue
                if (-not $ctx) {
                    Write-Warning "[!] Azure (Az module) session not found for module '$ModuleName'."
                    Write-Warning "    Run: Connect-AzAccount -Tenant '$($global:ToolkitConfig.TenantId)' -Environment '$($global:ToolkitConfig.AzConnection.Environment)'"
                    $allValid = $false
                } else {
                    Write-Host "[+] Az session active. Account: $($ctx.Account.Id) | Subscription: $($ctx.Subscription.Name)" -ForegroundColor DarkGray
                }
            }

            "ExchangeOnline" {
                # FIX: Guard against ExchangeOnlineManagement module not being installed
                # Get-ConnectionInformation does not exist until the module is imported
                if (-not (Get-Command Get-ConnectionInformation -ErrorAction SilentlyContinue)) {
                    Write-Warning "[!] ExchangeOnlineManagement module is not installed or not imported for module '$ModuleName'."
                    Write-Warning "    Install it:  Install-Module ExchangeOnlineManagement -Scope CurrentUser -Force"
                    Write-Warning "    Then run:    Connect-ExchangeOnline -Organization '$($global:ToolkitConfig.ExchangeOnline.Organization)'"
                    $allValid = $false
                    break
                }

                $conn = Get-ConnectionInformation -ErrorAction SilentlyContinue
                if (-not $conn) {
                    $org = if ($global:ToolkitConfig.ExchangeOnline.Organization) {
                        $global:ToolkitConfig.ExchangeOnline.Organization
                    } else {
                        "<your-org>.onmicrosoft.com"
                    }
                    Write-Warning "[!] Exchange Online session not found for module '$ModuleName'."
                    Write-Warning "    Run: Connect-ExchangeOnline -Organization '$org'"
                    $allValid = $false
                } else {
                    Write-Host "[+] Exchange Online session active. Organization: $($conn.Organization)" -ForegroundColor DarkGray
                }
            }

            default {
                Write-Warning "[!] Unknown connection type '$connection' defined for module '$ModuleName'. Skipping validation for this entry."
            }
        }
    }

    if (-not $allValid) {
        Write-Host "[!] One or more required sessions are missing for module '$ModuleName'. Establish all sessions above and re-run." -ForegroundColor Red
    }

    return $allValid
}
#endregion



#region --- SUMMARY OUTPUT: Write-ModuleSummary ---
function Write-ModuleSummary {
    param (
        [Parameter(Mandatory)][string]$ModuleLabel,
        [Parameter(Mandatory)][array]$Findings
    )

    $passCount    = ($Findings | Where-Object { $_.Status -eq "Pass"    }).Count
    $failCount    = ($Findings | Where-Object { $_.Status -eq "Fail"    }).Count
    $warningCount = ($Findings | Where-Object { $_.Status -eq "Warning" }).Count
    $errorCount   = ($Findings | Where-Object { $_.Status -eq "Error"   }).Count

    Write-Host "`n--- Assessment Summary: $ModuleLabel ---" -ForegroundColor Yellow

    foreach ($finding in $Findings) {
        $color = switch ($finding.Status) {
            "Pass"    { "Green"   }
            "Fail"    { "Red"     }
            "Warning" { "Yellow"  }
            "Error"   { "Magenta" }
            default   { "White"   }
        }
        Write-Host "  [$($finding.Status.ToUpper().PadRight(7))] CIS $($finding.CISControl) -- $($finding.Title)" -ForegroundColor $color
    }

    Write-Host "`n  Results: $passCount Pass | $failCount Fail | $warningCount Warning | $errorCount Error" -ForegroundColor Cyan
}
#endregion



#region --- EXPORT: Export-FindingsReport ---
function Export-FindingsReport {
    param (
        [Parameter(Mandatory)][array]$Findings,
        [Parameter(Mandatory)][string]$ModuleName,
        [ValidateSet("CSV","JSON","Both")][string]$Format = "Both"
    )

    $reportPath = $global:ToolkitConfig.ReportPath
    $timestamp  = Get-Date -Format "yyyy-MM-dd_HHmm"

    if (-not (Test-Path $reportPath)) {
        New-Item -ItemType Directory -Path $reportPath -Force | Out-Null
        Write-Host "[*] Created report directory: $reportPath" -ForegroundColor DarkGray
    }

    if ($Format -eq "CSV" -or $Format -eq "Both") {
        $csvPath = Join-Path $reportPath "${ModuleName}_${timestamp}.csv"

        $Findings |
            Select-Object Timestamp, TenantId, CISControl, CISLevel, Module,
                          Title, Status, Severity, Detail, Remediation, Evidence |
            Export-Csv -Path $csvPath -NoTypeInformation -Encoding UTF8

        Write-Host "[+] CSV report written: $csvPath" -ForegroundColor Green
    }

    if ($Format -eq "JSON" -or $Format -eq "Both") {
        $jsonPath = Join-Path $reportPath "${ModuleName}_${timestamp}.json"

        $Findings | ConvertTo-Json -Depth 10 |
            Out-File -FilePath $jsonPath -Encoding UTF8

        Write-Host "[+] JSON report written: $jsonPath" -ForegroundColor Green
    }
}
#endregion



#region --- EXPORT: Export-ConsolidatedReport ---
function Export-ConsolidatedReport {
    param (
        [Parameter(Mandatory)][array]$Findings,
        [string]$ReportName = "EntraGuard_FullAssessment",
        [ValidateSet("CSV","JSON","Both")][string]$Format = "Both"
    )

    if ($Findings.Count -eq 0) {
        Write-Warning "[!] No findings to export. Consolidated report skipped."
        return
    }

    $reportPath = $global:ToolkitConfig.ReportPath
    $timestamp  = Get-Date -Format "yyyy-MM-dd_HHmm"

    if (-not (Test-Path $reportPath)) {
        New-Item -ItemType Directory -Path $reportPath -Force | Out-Null
    }

    $totalPass    = ($Findings | Where-Object { $_.Status -eq "Pass"    }).Count
    $totalFail    = ($Findings | Where-Object { $_.Status -eq "Fail"    }).Count
    $totalWarning = ($Findings | Where-Object { $_.Status -eq "Warning" }).Count
    $totalError   = ($Findings | Where-Object { $_.Status -eq "Error"   }).Count

    if ($Format -eq "CSV" -or $Format -eq "Both") {
        $csvPath = Join-Path $reportPath "${ReportName}_${timestamp}.csv"

        $Findings |
            Select-Object Timestamp, TenantId, CISControl, CISLevel, Module,
                          Title, Status, Severity, Detail, Remediation, Evidence |
            Export-Csv -Path $csvPath -NoTypeInformation -Encoding UTF8

        Write-Host "[+] Consolidated CSV report written: $csvPath" -ForegroundColor Green
    }

    if ($Format -eq "JSON" -or $Format -eq "Both") {
        $jsonPath = Join-Path $reportPath "${ReportName}_${timestamp}.json"

        $report = [PSCustomObject]@{
            GeneratedAt   = (Get-Date -Format "yyyy-MM-dd HH:mm:ss")
            TenantId      = $global:ToolkitConfig.TenantId
            TotalFindings = $Findings.Count
            Summary       = [PSCustomObject]@{
                Pass    = $totalPass
                Fail    = $totalFail
                Warning = $totalWarning
                Error   = $totalError
            }
            Findings      = $Findings
        }

        $report | ConvertTo-Json -Depth 10 |
            Out-File -FilePath $jsonPath -Encoding UTF8

        Write-Host "[+] Consolidated JSON report written: $jsonPath" -ForegroundColor Green
    }

    Write-Host "`n[*] Consolidated report complete." -ForegroundColor Cyan
    Write-Host "    Total: $($Findings.Count) | Pass: $totalPass | Fail: $totalFail | Warning: $totalWarning | Error: $totalError" -ForegroundColor Cyan
}
#endregion