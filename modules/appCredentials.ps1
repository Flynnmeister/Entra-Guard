# modules/appCredentials.ps1
# CIS M365 Benchmark: 5.1.2.2, 5.1.5.1, 5.1.5.2, 9.1.10, 9.1.11

. "$PSScriptRoot\..\core\config.ps1"
. "$PSScriptRoot\..\core\reporting-helpers.ps1"

#region --- HELPER: Get All App Registrations ---
function Get-AppRegistrations {
    Write-Host "[*] Fetching app registrations..." -ForegroundColor Cyan

    $apps = @()
    $uri  = "https://graph.microsoft.com/v1.0/applications?`$select=id,displayName,appId,passwordCredentials,keyCredentials,requiredResourceAccess,signInAudience"

    do {
        $response = Invoke-MgGraphRequest -Method GET -Uri $uri
        $apps    += $response.value
        $uri      = $response.'@odata.nextLink'
    } while ($uri)

    Write-Host "[+] Found $($apps.Count) app registration(s)." -ForegroundColor Green
    return $apps
}
#endregion

#region --- HELPER: Get Authorization Policy ---
function Get-AuthorizationPolicy {
    # authorizationPolicy returns a single object directly, not a value array
    return Invoke-MgGraphRequest -Method GET -Uri "https://graph.microsoft.com/v1.0/policies/authorizationPolicy"
}
#endregion

#region --- CIS 5.1.2.2: Third Party Integrated Apps ---
function Test-CIS5122-ThirdPartyApps {
    <#
    .SYNOPSIS
        CIS 5.1.2.2 (L2) - Ensure third party integrated applications are not allowed.
    .DESCRIPTION
        Checks the authorization policy to confirm users cannot register
        third-party applications in the tenant.
    #>

    Write-Host "[*] CIS 5.1.2.2 - Checking if users can register third-party apps..." -ForegroundColor Cyan

    try {
        $authPolicy = Get-AuthorizationPolicy
    } catch {
        return New-FindingObject `
            -CISControl  "5.1.2.2" `
            -CISLevel    "L2" `
            -Title       "Third Party Integrated Applications Restricted" `
            -Status      "Error" `
            -Severity    "Medium" `
            -Module      "AppCredentials" `
            -Detail      "Failed to retrieve authorization policy: $_" `
            -Evidence    "" `
            -Remediation "Ensure Policy.Read.All scope is granted and retry."
    }

    $usersCanRegisterApps = $authPolicy.defaultUserRolePermissions.allowedToCreateApps

    $evidence = [PSCustomObject]@{
        AllowedToCreateApps = $usersCanRegisterApps
    } | ConvertTo-Json -Compress -Depth 5

    if ($usersCanRegisterApps -eq $false) {
        return New-FindingObject `
            -CISControl  "5.1.2.2" `
            -CISLevel    "L2" `
            -Title       "Third Party Integrated Applications Restricted" `
            -Status      "Pass" `
            -Severity    "Medium" `
            -Module      "AppCredentials" `
            -Detail      "Users are not permitted to register third-party applications in this tenant." `
            -Evidence    $evidence `
            -Remediation "No action required."
    } else {
        return New-FindingObject `
            -CISControl  "5.1.2.2" `
            -CISLevel    "L2" `
            -Title       "Third Party Integrated Applications Restricted" `
            -Status      "Fail" `
            -Severity    "Medium" `
            -Module      "AppCredentials" `
            -Detail      "Users are allowed to register third-party applications. This increases the risk of OAuth phishing and data exfiltration." `
            -Evidence    $evidence `
            -Remediation "In Entra ID -> User Settings, set 'Users can register applications' to No. See CIS 5.1.2.2."
    }
}
#endregion

#region --- CIS 5.1.5.1: User Consent to Apps ---
function Test-CIS5151-UserConsentToApps {
    <#
    .SYNOPSIS
        CIS 5.1.5.1 (L1) - Ensure user consent to apps accessing company data is not allowed.
    .DESCRIPTION
        Checks the permission grant policy to confirm users cannot consent
        to applications accessing company data on their behalf.
    #>

    Write-Host "[*] CIS 5.1.5.1 - Checking user consent to apps policy..." -ForegroundColor Cyan

    try {
        $authPolicy = Get-AuthorizationPolicy
    } catch {
        return New-FindingObject `
            -CISControl  "5.1.5.1" `
            -CISLevel    "L1" `
            -Title       "User Consent to Apps Restricted" `
            -Status      "Error" `
            -Severity    "High" `
            -Module      "AppCredentials" `
            -Detail      "Failed to retrieve authorization policy: $_" `
            -Evidence    "" `
            -Remediation "Ensure Policy.Read.All scope is granted and retry."
    }

    # Wrap in @() to ensure array even if null or single value
    $consentPolicies    = @($authPolicy.defaultUserRolePermissions.permissionGrantPoliciesAssigned)
    $userConsentEnabled = $consentPolicies | Where-Object { $_ -like "ManagePermissionGrantsForSelf*" }

    $evidence = [PSCustomObject]@{
        PermissionGrantPoliciesAssigned = $consentPolicies
    } | ConvertTo-Json -Compress -Depth 5

    if (-not $userConsentEnabled) {
        return New-FindingObject `
            -CISControl  "5.1.5.1" `
            -CISLevel    "L1" `
            -Title       "User Consent to Apps Restricted" `
            -Status      "Pass" `
            -Severity    "High" `
            -Module      "AppCredentials" `
            -Detail      "Users are not permitted to consent to apps accessing company data on their behalf." `
            -Evidence    $evidence `
            -Remediation "No action required."
    } else {
        return New-FindingObject `
            -CISControl  "5.1.5.1" `
            -CISLevel    "L1" `
            -Title       "User Consent to Apps Restricted" `
            -Status      "Fail" `
            -Severity    "High" `
            -Module      "AppCredentials" `
            -Detail      "Users can consent to apps accessing company data on their behalf. Policy assigned: $($consentPolicies -join ', '). This enables OAuth phishing attacks." `
            -Evidence    $evidence `
            -Remediation "In Entra ID -> Enterprise Applications -> Consent and Permissions, set user consent to 'Do not allow user consent'. See CIS 5.1.5.1."
    }
}
#endregion

#region --- CIS 5.1.5.2: Admin Consent Workflow ---
function Test-CIS5152-AdminConsentWorkflow {
    <#
    .SYNOPSIS
        CIS 5.1.5.2 (L1) - Ensure the admin consent workflow is enabled.
    .DESCRIPTION
        Checks whether the admin consent request policy is enabled, allowing
        users to request admin approval for apps rather than self-consenting.
    #>

    Write-Host "[*] CIS 5.1.5.2 - Checking admin consent workflow..." -ForegroundColor Cyan

    try {
        $consentPolicy = Invoke-MgGraphRequest -Method GET -Uri "https://graph.microsoft.com/v1.0/policies/adminConsentRequestPolicy"
    } catch {
        return New-FindingObject `
            -CISControl  "5.1.5.2" `
            -CISLevel    "L1" `
            -Title       "Admin Consent Workflow Enabled" `
            -Status      "Error" `
            -Severity    "High" `
            -Module      "AppCredentials" `
            -Detail      "Failed to retrieve admin consent request policy: $_" `
            -Evidence    "" `
            -Remediation "Ensure Policy.Read.All scope is granted and retry."
    }

    $isEnabled = $consentPolicy.isEnabled

    $evidence = [PSCustomObject]@{
        IsEnabled = $isEnabled
        Version   = $consentPolicy.version
    } | ConvertTo-Json -Compress -Depth 5

    if ($isEnabled -eq $true) {
        return New-FindingObject `
            -CISControl  "5.1.5.2" `
            -CISLevel    "L1" `
            -Title       "Admin Consent Workflow Enabled" `
            -Status      "Pass" `
            -Severity    "High" `
            -Module      "AppCredentials" `
            -Detail      "Admin consent workflow is enabled. Users can request admin approval for app permissions." `
            -Evidence    $evidence `
            -Remediation "No action required."
    } else {
        return New-FindingObject `
            -CISControl  "5.1.5.2" `
            -CISLevel    "L1" `
            -Title       "Admin Consent Workflow Enabled" `
            -Status      "Fail" `
            -Severity    "High" `
            -Module      "AppCredentials" `
            -Detail      "Admin consent workflow is disabled. Users have no formal path to request app access, increasing the likelihood of self-consent workarounds." `
            -Evidence    $evidence `
            -Remediation "In Entra ID -> Enterprise Applications -> Consent and Permissions -> Admin Consent Requests, enable the admin consent workflow. See CIS 5.1.5.2."
    }
}
#endregion

#region --- CIS 9.1.10: App Credential Exposure ---
function Test-CIS9110-CredentialExposure {
    <#
    .SYNOPSIS
        CIS 9.1.10 (L1) - Ensure access to APIs by Service Principals is restricted.
    .DESCRIPTION
        Enumerates all app registrations and checks for risky credential
        configurations: secrets with no expiration, expired credentials,
        and secrets with more than 180 days remaining.
    .PARAMETER Apps
        Array of app registration objects returned by Get-AppRegistrations.
    #>
    param (
        [Parameter(Mandatory)][array]$Apps
    )

    Write-Host "[*] CIS 9.1.10 - Checking app credential exposure..." -ForegroundColor Cyan

    $riskyApps = @()
    $cleanApps = @()
    $today     = Get-Date

    foreach ($app in $Apps) {
        $appRisks = @()

        foreach ($secret in $app.passwordCredentials) {
            $secretName = if ($secret.displayName) { $secret.displayName } else { "(unnamed)" }
            $endDate    = if ($secret.endDateTime) { [datetime]$secret.endDateTime } else { $null }

            if ($null -eq $endDate) {
                $appRisks += "No expiration on secret '$secretName'"
            } elseif ($endDate -lt $today) {
                $appRisks += "Expired secret '$secretName' (expired $($endDate.ToString('yyyy-MM-dd')))"
            } elseif (($endDate - $today).Days -gt 180) {
                $appRisks += "Long-lived secret '$secretName' (expires $($endDate.ToString('yyyy-MM-dd')), $([math]::Round(($endDate - $today).Days / 30)) months remaining)"
            }
        }

        if ($appRisks.Count -gt 0) {
            $riskyApps += [PSCustomObject]@{
                AppName = $app.displayName
                AppId   = $app.appId
                Risks   = $appRisks
            }
        } elseif ($app.passwordCredentials.Count -eq 0 -and $app.keyCredentials.Count -gt 0) {
            $cleanApps += "$($app.displayName) (certificate-based)"
        } elseif ($app.passwordCredentials.Count -eq 0) {
            $cleanApps += "$($app.displayName) (no credentials)"
        } else {
            $cleanApps += $app.displayName
        }
    }

    $evidence = [PSCustomObject]@{
        TotalApps = $Apps.Count
        RiskyApps = $riskyApps
        CleanApps = $cleanApps
    } | ConvertTo-Json -Compress -Depth 5

    if ($riskyApps.Count -eq 0) {
        return New-FindingObject `
            -CISControl  "9.1.10" `
            -CISLevel    "L1" `
            -Title       "App Credential Exposure" `
            -Status      "Pass" `
            -Severity    "High" `
            -Module      "AppCredentials" `
            -Detail      "All $($Apps.Count) app registration(s) have acceptable credential configurations. No long-lived, expired, or non-expiring secrets detected." `
            -Evidence    $evidence `
            -Remediation "No action required. Review credentials periodically and rotate secrets before expiration."
    } else {
        $riskySummary = ($riskyApps | ForEach-Object { "$($_.AppName): $($_.Risks -join '; ')" }) -join ' | '
        return New-FindingObject `
            -CISControl  "9.1.10" `
            -CISLevel    "L1" `
            -Title       "App Credential Exposure" `
            -Status      "Fail" `
            -Severity    "High" `
            -Module      "AppCredentials" `
            -Detail      "$($riskyApps.Count) app(s) have risky credential configurations: $riskySummary" `
            -Evidence    $evidence `
            -Remediation "Rotate or remove long-lived and expired secrets. Set expiration to 90 days or less. Use certificates instead of secrets where possible. See CIS 9.1.10."
    }
}
#endregion

#region --- CIS 9.1.11: Service Principal Profile Creation ---
function Test-CIS9111-ServicePrincipalPermissions {
    <#
    .SYNOPSIS
        CIS 9.1.11 (L1) - Ensure Service Principals cannot create and use profiles.
    .DESCRIPTION
        Checks the authorization policy to confirm service principals are
        restricted from creating security groups and profiles in the tenant.
    #>

    Write-Host "[*] CIS 9.1.11 - Checking service principal profile creation policy..." -ForegroundColor Cyan

    try {
        $authPolicy = Get-AuthorizationPolicy
    } catch {
        return New-FindingObject `
            -CISControl  "9.1.11" `
            -CISLevel    "L1" `
            -Title       "Service Principal Profile Creation Restricted" `
            -Status      "Error" `
            -Severity    "Medium" `
            -Module      "AppCredentials" `
            -Detail      "Failed to retrieve authorization policy: $_" `
            -Evidence    "" `
            -Remediation "Ensure Policy.Read.All scope is granted and retry."
    }

    $defaultUserPerms          = $authPolicy.defaultUserRolePermissions
    $allowedToCreateSecGroups  = $defaultUserPerms.allowedToCreateSecurityGroups

    $evidence = [PSCustomObject]@{
        AllowedToCreateSecurityGroups = $allowedToCreateSecGroups
        DefaultUserRolePermissions    = $defaultUserPerms
    } | ConvertTo-Json -Compress -Depth 5

    if ($allowedToCreateSecGroups -eq $false) {
        return New-FindingObject `
            -CISControl  "9.1.11" `
            -CISLevel    "L1" `
            -Title       "Service Principal Profile Creation Restricted" `
            -Status      "Pass" `
            -Severity    "Medium" `
            -Module      "AppCredentials" `
            -Detail      "Service principals are restricted from creating security groups and profiles in this tenant." `
            -Evidence    $evidence `
            -Remediation "No action required."
    } else {
        return New-FindingObject `
            -CISControl  "9.1.11" `
            -CISLevel    "L1" `
            -Title       "Service Principal Profile Creation Restricted" `
            -Status      "Fail" `
            -Severity    "Medium" `
            -Module      "AppCredentials" `
            -Detail      "Service principals are permitted to create security groups and profiles. allowedToCreateSecurityGroups: $allowedToCreateSecGroups." `
            -Evidence    $evidence `
            -Remediation "In Entra ID -> User Settings, set 'Users can create security groups in Azure portals, API or PowerShell' to No. See CIS 9.1.11."
    }
}
#endregion

#region --- MAIN: Invoke-AppCredentialAssessment ---
function Invoke-AppCredentialAssessment {
    <#
    .SYNOPSIS
        Main entry point for the App Credential Exposure assessment module.
    .DESCRIPTION
        Orchestrates all CIS checks for app registrations and service principal
        credential exposure. Returns a unified findings array.
    .OUTPUTS
        Array of PSCustomObjects (finding objects) for all 5 CIS controls.
    .EXAMPLE
        $findings = Invoke-AppCredentialAssessment
        $findings | Export-Csv -Path ".\reports\AppCredentials_Findings.csv" -NoTypeInformation
    #>

    Write-Host "`n============================================" -ForegroundColor Yellow
    Write-Host "  MODULE: App Credential Exposure"           -ForegroundColor Yellow
    Write-Host "  CIS Controls: 5.1.2.2, 5.1.5.1, 5.1.5.2, 9.1.10, 9.1.11" -ForegroundColor Yellow
    Write-Host "============================================`n" -ForegroundColor Yellow

    $apps = Get-AppRegistrations

    $allFindings = @(
        Test-CIS5122-ThirdPartyApps
        Test-CIS5151-UserConsentToApps
        Test-CIS5152-AdminConsentWorkflow
        Test-CIS9110-CredentialExposure         -Apps $apps
        Test-CIS9111-ServicePrincipalPermissions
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
    Write-Host "[*] App Credentials module complete.`n" -ForegroundColor Cyan

    return $allFindings
}
#endregion
