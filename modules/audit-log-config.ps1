# modules/audit-log-config.ps1
# CIS Microsoft 365 Foundations Benchmark: 3.1.1


. "$PSScriptRoot\..\core\config.ps1"
. "$PSScriptRoot\..\core\reporting-helpers.ps1"


#region --- HELPER: Get Unified Audit Log Ingestion Status ---
function Get-AuditLogIngestionStatus {
    <#
    .SYNOPSIS
        Retrieves the UnifiedAuditLogIngestionEnabled flag from Get-AdminAuditLogConfig.
    .OUTPUTS
        PSCustomObject with IngestionEnabled (bool) and RawConfig (object).
    #>

    Write-Host "[*] Querying audit log configuration via Get-AdminAuditLogConfig..." -ForegroundColor Cyan

    try {
        $config = Get-AdminAuditLogConfig -ErrorAction Stop
    }
    catch {
        Write-Host "[!] Failed to retrieve AdminAuditLogConfig: $_" -ForegroundColor Red
        return $null
    }

    $enabled = $config.UnifiedAuditLogIngestionEnabled

    if ($enabled -eq $true) {
        Write-Host "[+] UnifiedAuditLogIngestionEnabled: TRUE" -ForegroundColor Green
    } else {
        Write-Host "[!] UnifiedAuditLogIngestionEnabled: FALSE -- audit logging is DISABLED" -ForegroundColor Red
    }

    return [PSCustomObject]@{
        IngestionEnabled = $enabled
        RawConfig        = $config
    }
}
#endregion


#region --- HELPER: Validate Audit Log Search Returns Results ---
function Test-AuditLogSearchReturnsResults {
    <#
    .SYNOPSIS
        Performs a lightweight Search-UnifiedAuditLog query over the last 30 days.
    .DESCRIPTION
        Confirms that audit log ingestion is not silently failing -- i.e., the flag is True
        but no events are actually being recorded. Returns the most recent event timestamp
        if results are found, or $null if the search returns nothing.
    .OUTPUTS
        PSCustomObject with ResultCount (int) and LastEventTimestamp (datetime or $null).
    #>

    Write-Host "[*] Performing test audit log search over the past 30 days..." -ForegroundColor Cyan

    $endDate   = Get-Date
    $startDate = $endDate.AddDays(-30)

    try {
        $results = Search-UnifiedAuditLog `
            -StartDate   $startDate `
            -EndDate     $endDate `
            -ResultSize  1 `
            -ErrorAction Stop
    }
    catch {
        Write-Host "[!] Search-UnifiedAuditLog failed: $_" -ForegroundColor Red
        return [PSCustomObject]@{
            ResultCount        = -1
            LastEventTimestamp = $null
            SearchError        = $_.ToString()
        }
    }

    if ($results -and $results.Count -gt 0) {
        $lastEvent = ($results | Sort-Object CreationDate -Descending | Select-Object -First 1).CreationDate
        Write-Host "[+] Audit log search returned $($results.Count) result(s). Last event: $lastEvent" -ForegroundColor Green
        return [PSCustomObject]@{
            ResultCount        = $results.Count
            LastEventTimestamp = $lastEvent
            SearchError        = $null
        }
    }
    else {
        Write-Host "[!] Audit log search returned 0 results over the past 30 days." -ForegroundColor Yellow
        return [PSCustomObject]@{
            ResultCount        = 0
            LastEventTimestamp = $null
            SearchError        = $null
        }
    }
}
#endregion


#region --- CIS 3.1.1: Unified Audit Log Ingestion Enabled ---
function Test-CIS311-AuditLogEnabled {
    <#
    .SYNOPSIS
        CIS 3.1.1 (L1) - Ensure Microsoft 365 audit log search is enabled.
    .DESCRIPTION
        Checks two conditions:
          1. UnifiedAuditLogIngestionEnabled is True via Get-AdminAuditLogConfig.
          2. A test Search-UnifiedAuditLog query over 30 days returns at least one result,
             confirming that ingestion is not silently failing.
        Fails if ingestion is disabled OR if the 30-day search returns 0 events.
        A search error (e.g., insufficient permissions) is flagged as a Warning
        rather than a hard Fail so the cmdlet failure does not mask the config state.
    #>
    param (
        [Parameter(Mandatory)][object]$IngestionStatus,
        [Parameter(Mandatory)][object]$SearchStatus
    )

    Write-Host "[*] CIS 3.1.1 - Evaluating unified audit log state..." -ForegroundColor Cyan

    $ingestionEnabled  = $IngestionStatus.IngestionEnabled
    $searchResultCount = $SearchStatus.ResultCount
    $lastEventTs       = if ($SearchStatus.LastEventTimestamp) {
                             $SearchStatus.LastEventTimestamp.ToString("yyyy-MM-dd HH:mm:ss")
                         } else { "N/A" }
    $searchError       = $SearchStatus.SearchError

    $evidence = [PSCustomObject]@{
        UnifiedAuditLogIngestionEnabled = $ingestionEnabled
        SearchResultCount               = $searchResultCount
        LastEventTimestamp              = $lastEventTs
        SearchError                     = $searchError
        QueryWindowDays                 = 30
        EvaluatedAt                     = (Get-Date -Format "yyyy-MM-dd HH:mm:ss")
    } | ConvertTo-Json -Compress


    # --- FAIL: Ingestion is disabled ---
    if ($ingestionEnabled -ne $true) {
        return New-FindingObject `
            -CISControl  "3.1.1" `
            -CISLevel    "L1" `
            -Title       "Microsoft 365 Audit Log Search Is Enabled" `
            -Status      "Fail" `
            -Severity    "High" `
            -Module      "AuditLogConfig" `
            -Detail      "UnifiedAuditLogIngestionEnabled is FALSE. The Microsoft 365 unified audit log is not ingesting user or admin activity. Incident response, forensic investigation, and compliance evidence collection are all impacted." `
            -Evidence    $evidence `
            -Remediation "Enable audit log ingestion immediately. Option 1 (PowerShell): Set-AdminAuditLogConfig -UnifiedAuditLogIngestionEnabled `$true. Option 2 (Portal): Microsoft Purview > Audit > Start recording user and admin activity. Allow up to 60 minutes for ingestion to activate. CIS 3.1.1."
    }


    # --- WARNING: Ingestion enabled but search threw an error (permissions gap) ---
    if ($searchError) {
        return New-FindingObject `
            -CISControl  "3.1.1" `
            -CISLevel    "L1" `
            -Title       "Microsoft 365 Audit Log Search Is Enabled" `
            -Status      "Warning" `
            -Severity    "High" `
            -Module      "AuditLogConfig" `
            -Detail      "UnifiedAuditLogIngestionEnabled is TRUE. However, the validation search via Search-UnifiedAuditLog failed with an error: $searchError. This may indicate insufficient permissions (requires View-Only Audit Logs or Audit Logs role in Exchange Online). Ingestion state cannot be fully confirmed." `
            -Evidence    $evidence `
            -Remediation "Assign the account running this toolkit the View-Only Audit Logs role in Exchange Online. Then re-run module 4 to confirm log results are returned. In Exchange Admin Center: Roles > Admin roles > View-Only Audit Logs."
    }


    # --- FAIL: Ingestion enabled but 0 results returned (silent ingestion failure) ---
    if ($searchResultCount -eq 0) {
        return New-FindingObject `
            -CISControl  "3.1.1" `
            -CISLevel    "L1" `
            -Title       "Microsoft 365 Audit Log Search Is Enabled" `
            -Status      "Fail" `
            -Severity    "High" `
            -Module      "AuditLogConfig" `
            -Detail      "UnifiedAuditLogIngestionEnabled is TRUE, but a 30-day audit log search returned 0 events. This indicates a silent ingestion failure -- the flag is set but no activity is being recorded. This is a critical gap for incident response and compliance." `
            -Evidence    $evidence `
            -Remediation "Investigate ingestion pipeline health in Microsoft Purview. Disable and re-enable audit logging: Set-AdminAuditLogConfig -UnifiedAuditLogIngestionEnabled `$false, wait 5 minutes, then Set-AdminAuditLogConfig -UnifiedAuditLogIngestionEnabled `$true. Open a Microsoft support ticket if the issue persists. CIS 3.1.1."
    }


    # --- PASS: Ingestion enabled and search returned results ---
    return New-FindingObject `
        -CISControl  "3.1.1" `
        -CISLevel    "L1" `
        -Title       "Microsoft 365 Audit Log Search Is Enabled" `
        -Status      "Pass" `
        -Severity    "High" `
        -Module      "AuditLogConfig" `
        -Detail      "UnifiedAuditLogIngestionEnabled is TRUE and the 30-day audit log search returned $searchResultCount event(s). Last recorded event: $lastEventTs. Unified audit log is active and ingesting activity. CIS 3.1.1 satisfied." `
        -Evidence    $evidence `
        -Remediation "No action required. Review audit log retention settings to ensure events are retained for the required compliance period (default 90 days; E3/E5 tenants may extend to 1 year or more)."
}
#endregion


#region --- MAIN: Invoke-AuditLogConfigAssessment ---
function Invoke-AuditLogConfigAssessment {
    <#
    .SYNOPSIS
        Main entry point for the Audit Log Configuration assessment module.
    .DESCRIPTION
        Validates CIS Microsoft 365 Foundations Benchmark control 3.1.1 by checking
        that the Unified Audit Log is enabled and actively ingesting events.
        Requires an active Exchange Online session.
        Microsoft Graph and Az are not used by this module.
    .OUTPUTS
        Array of PSCustomObjects compatible with the toolkit reporting framework.
    .EXAMPLE
        $findings = Invoke-AuditLogConfigAssessment
    .NOTES
        Required connection : ExchangeOnline
        Required permission : View-Only Audit Logs or Audit Logs (Exchange Online)
                              Global Admin or Compliance Admin can also run this
        CIS control         : 3.1.1
    #>

    Write-Host "`n============================================"  -ForegroundColor Yellow
    Write-Host "  MODULE: Audit Log Configuration"               -ForegroundColor Yellow
    Write-Host "  CIS Controls: 3.1.1"                           -ForegroundColor Yellow
    Write-Host "============================================`n"  -ForegroundColor Yellow

    if (-not (Test-ModuleConnections -ModuleName "audit-log-config")) { return @() }

    $ingestionStatus = Get-AuditLogIngestionStatus

    if ($null -eq $ingestionStatus) {
        Write-Host "[!] Could not retrieve audit log config. Ensure the account has Exchange Admin or Compliance Admin permissions." -ForegroundColor Red
        return @()
    }

    # Only run search validation if ingestion is enabled -- no point searching when disabled
    if ($ingestionStatus.IngestionEnabled -eq $true) {
        $searchStatus = Test-AuditLogSearchReturnsResults
    }
    else {
        $searchStatus = [PSCustomObject]@{
            ResultCount        = 0
            LastEventTimestamp = $null
            SearchError        = "Search skipped -- ingestion is disabled"
        }
    }

    $allFindings = @(
        Test-CIS311-AuditLogEnabled `
            -IngestionStatus $ingestionStatus `
            -SearchStatus    $searchStatus
    )

    if ($allFindings.Count -gt 0) {
        Write-ModuleSummary -ModuleLabel "Audit Log Configuration" -Findings $allFindings
    }

    Write-Host "[*] Audit Log Config module complete.`n" -ForegroundColor Cyan

    return $allFindings
}
#endregion