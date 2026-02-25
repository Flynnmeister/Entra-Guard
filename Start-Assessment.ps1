# Run this for main toolkit

$root = $PSScriptRoot

#Load config
. "$root\core\config.ps1"

#Create reports folder if it doesn't exist
if (-not (Test-Path $global:ToolkitConfig.ReportPath)) {
    New-Item -ItemType Directory -Path $global:ToolkitConfig.ReportPath | Out-Null
}

#Connect once — no module ever calls this
Connect-MgGraph `
    -TenantId    $global:ToolkitConfig.TenantId `
    -Scopes      $global:ToolkitConfig.Scopes `
    -Environment $global:ToolkitConfig.Environment `
    -UseDeviceAuthentication

#Load modules
. "$root\modules\globalAdmin.ps1"
# . "$root\modules\moduleName.ps1"      # uncomment as modules are built

#Run assessments and collect all findings
$allFindings = @(
    Invoke-GlobalAdminAssessment
    # Invoke-ModuleName
)

#Export
$timestamp  = Get-Date -Format "yyyyMMdd_HHmm"
$reportFile = "$($global:ToolkitConfig.ReportPath)\Assessment_$timestamp.csv"
$allFindings | Export-Csv -Path $reportFile -NoTypeInformation

Write-Host "`n[+] Report saved: $reportFile" -ForegroundColor Green
$allFindings | Format-Table CISControl, Module, Status, Title -AutoSize