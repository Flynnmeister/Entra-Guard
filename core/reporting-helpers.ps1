# Defines the finding schema used by every module.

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