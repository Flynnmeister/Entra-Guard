# main script to run the toolkit

$root = $PSScriptRoot

#Load config
. "$root\core\config.ps1"
. "$root\core\reporting-helpers.ps1"

#Create reports folder if it doesn't exist
if (-not (Test-Path $global:ToolkitConfig.ReportPath)) {
    New-Item -ItemType Directory -Path $global:ToolkitConfig.ReportPath | Out-Null
}

#Connect - opens browser popup for authentication
Connect-MgGraph `
    -TenantId    $global:ToolkitConfig.TenantId `
    -Scopes      $global:ToolkitConfig.Scopes `
    -Environment $global:ToolkitConfig.Environment
    -NoWelcome

#Load modules
#. "$root\modules\globalAdmin.ps1"
. "$root\modules\appCredentials.ps1"  
# . "$root\modules\conditionalAccess.ps1"

#Run assessments
$allFindings = @(
    Invoke-GlobalAdminAssessment
    Invoke-AppCredentialAssessment
    # Invoke-ConditionalAccessAssessment
)

#Export combined results
$timestamp  = Get-Date -Format "yyyyMMdd_HHmm"
$reportFile = "$($global:ToolkitConfig.ReportPath)\Assessment_$timestamp.csv"
$allFindings | Export-Csv -Path $reportFile -NoTypeInformation

Write-Host "`n[+] Report saved: $reportFile" -ForegroundColor Green
$allFindings | Format-Table CISControl, Module, Status, Title -AutoSize