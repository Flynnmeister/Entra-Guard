# /scripts/core/reporting-helpers.ps1
#helps standardize the output across all modules 


function New-FindingObject {
    param (
        [string]$CISControl,
        [string]$Title,
        [ValidateSet("Pass","Fail","Warning","Info")]
        [string]$Status,
        [ValidateSet("High","Medium","Low","Info")]
        [string]$Severity = "Info",
        [string]$Module,
        [string]$Detail,
        [string]$Remediation,
        [string]$Evidence = "",
        [ValidateSet("L1","L2","")]
        [string]$CISLevel = "L1"
    )
    return [PSCustomObject]@{
        Module      = $Module
        CISControl  = $CISControl
        CISLevel    = $CISLevel
        Title       = $Title
        Severity    = $Severity
        Status      = $Status
        Detail      = $Detail
        Evidence    = $Evidence
        Remediation = $Remediation
        Timestamp   = (Get-Date -Format "yyyy-MM-dd HH:mm:ss")
    }
}