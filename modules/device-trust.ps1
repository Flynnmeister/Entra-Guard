# modules/deviceTrust.ps1
# CIS M365 Benchmark: 4.1 | 4.2 | 5.2.2.9 | 5.2.2.10

. "$PSScriptRoot\..\core\config.ps1"
. "$PSScriptRoot\..\core\reporting-helpers.ps1"

# NOTE: Get-EntraDevices and Get-IntuneManagedDevices are scaffolded for
# future checks (e.g., stale device detection). Not used by current CIS controls.

#region --- HELPER: Get All Entra Devices ---
function Get-EntraDevices {
    Write-Host "[*] Fetching Entra ID devices..." -ForegroundColor Cyan

    $uri        = "https://graph.microsoft.com/v1.0/devices"
    $allDevices = @()
    do {
        $response    = Invoke-MgGraphRequest -Method GET -Uri $uri
        $allDevices += $response.value
        $uri         = $response.'@odata.nextLink'
    } while ($uri)

    if ($allDevices.Count -eq 0) {
        Write-Warning "[!] No Entra devices found."
        return @()
    }

    Write-Host "[+] Found $($allDevices.Count) Entra device(s)." -ForegroundColor Green
    return $allDevices
}
#endregion

#region --- HELPER: Get All Intune Managed Devices ---
function Get-IntuneManagedDevices {
    Write-Host "[*] Fetching Intune managed devices..." -ForegroundColor Cyan

    $uri               = "https://graph.microsoft.com/v1.0/deviceManagement/managedDevices"
    $allManagedDevices = @()
    do {
        $response           = Invoke-MgGraphRequest -Method GET -Uri $uri
        $allManagedDevices += $response.value
        $uri                = $response.'@odata.nextLink'
    } while ($uri)

    if ($allManagedDevices.Count -eq 0) {
        Write-Warning "[!] No Intune managed devices found."
        return @()
    }

    Write-Host "[+] Found $($allManagedDevices.Count) Intune managed device(s)." -ForegroundColor Green
    return $allManagedDevices
}
#endregion

#region --- HELPER: Get Device Compliance Policies ---
function Get-DeviceCompliancePolicies {
    Write-Host "[*] Fetching device compliance policies..." -ForegroundColor Cyan

    $uri      = "https://graph.microsoft.com/v1.0/deviceManagement/deviceCompliancePolicies"
    $policies = @()
    do {
        $response  = Invoke-MgGraphRequest -Method GET -Uri $uri
        $policies += $response.value
        $uri       = $response.'@odata.nextLink'
    } while ($uri)

    if ($policies.Count -eq 0) {
        Write-Warning "[!] No compliance policies found."
        return @()
    }

    Write-Host "[+] Found $($policies.Count) compliance policy(s)." -ForegroundColor Green
    return $policies
}
#endregion

#region --- CIS 4.1: Ensure devices without compliance policy are marked 'not compliant' ---
function Test-CIS41-DefaultComplianceNotCompliant {
    <#
    .SYNOPSIS
        CIS 4.1 (L1) - Ensure devices without a compliance policy are marked not compliant.
    .DESCRIPTION
        Checks the Intune tenant-level setting secureByDefault. When enabled, any
        device not targeted by a compliance policy is automatically treated as
        non-compliant, preventing it from accessing corporate resources via
        Conditional Access. This is the safest default posture.
    #>

    Write-Host "[*] CIS 4.1 - Checking default compliance policy setting..." -ForegroundColor Cyan

    try {
        $settings = Invoke-MgGraphRequest -Method GET -Uri `
            "https://graph.microsoft.com/v1.0/deviceManagement/settings"
    } catch {
        return New-FindingObject `
            -CISControl  "4.1" `
            -CISLevel    "L1" `
            -Title       "Devices Without Compliance Policy Marked Not Compliant" `
            -Status      "Error" `
            -Severity    "Medium" `
            -Module      "DeviceEndpointTrust" `
            -Detail      "Graph API call failed. Verify DeviceManagementConfiguration.Read.All permission is granted. Error: $_" `
            -Evidence    "" `
            -Remediation "Ensure the service principal has DeviceManagementConfiguration.Read.All delegated or application permission."
    }

    $evidence = [PSCustomObject]@{
        SecureByDefault = $settings.secureByDefault
    } | ConvertTo-Json -Compress -Depth 5

    if ($settings.secureByDefault -eq $true) {
        return New-FindingObject `
            -CISControl  "4.1" `
            -CISLevel    "L1" `
            -Title       "Devices Without Compliance Policy Marked Not Compliant" `
            -Status      "Pass" `
            -Severity    "Medium" `
            -Module      "DeviceEndpointTrust" `
            -Detail      "secureByDefault is enabled. Devices without an assigned compliance policy are automatically marked as not compliant." `
            -Evidence    $evidence `
            -Remediation "No action required."
    } else {
        return New-FindingObject `
            -CISControl  "4.1" `
            -CISLevel    "L1" `
            -Title       "Devices Without Compliance Policy Marked Not Compliant" `
            -Status      "Fail" `
            -Severity    "Medium" `
            -Module      "DeviceEndpointTrust" `
            -Detail      "secureByDefault is disabled. Devices without a compliance policy are marked compliant by default, allowing unmanaged devices to bypass Conditional Access controls." `
            -Evidence    $evidence `
            -Remediation "In Intune -> Devices -> Compliance -> Compliance settings, set 'Mark devices with no compliance policy assigned as' to 'Not compliant'. See CIS 4.1."
    }
}
#endregion

#region --- CIS 4.2: Ensure device enrollment for personally owned devices is blocked ---
function Test-CIS42-BlockPersonalDeviceEnrollment {
    <#
    .SYNOPSIS
        CIS 4.2 (L2) - Ensure personally owned device enrollment is blocked by default.
    .DESCRIPTION
        Queries Intune enrollment restriction configurations and verifies that
        personalDeviceEnrollmentBlocked is set to true across all major platforms.
        Blocking personal devices prevents unmanaged BYOD from joining the tenant
        and accessing corporate resources without compliance enforcement.
    #>

    Write-Host "[*] CIS 4.2 - Checking enrollment restrictions for personally owned devices..." -ForegroundColor Cyan

    try {
        $uri        = "https://graph.microsoft.com/v1.0/deviceManagement/deviceEnrollmentConfigurations"
        $allConfigs = @()
        do {
            $response    = Invoke-MgGraphRequest -Method GET -Uri $uri
            $allConfigs += $response.value
            $uri         = $response.'@odata.nextLink'
        } while ($uri)
    } catch {
        return New-FindingObject `
            -CISControl  "4.2" `
            -CISLevel    "L2" `
            -Title       "Personal Device Enrollment Blocked by Default" `
            -Status      "Error" `
            -Severity    "Medium" `
            -Module      "DeviceEndpointTrust" `
            -Detail      "Graph API call failed. Verify DeviceManagementConfiguration.Read.All permission is granted. Error: $_" `
            -Evidence    "" `
            -Remediation "Ensure the service principal has DeviceManagementConfiguration.Read.All delegated or application permission."
    }

    $platformRestriction = $allConfigs | Where-Object {
        $_.'@odata.type' -eq "#microsoft.graph.deviceEnrollmentPlatformRestrictionsConfiguration"
    } | Select-Object -First 1

    if (-not $platformRestriction) {
        return New-FindingObject `
            -CISControl  "4.2" `
            -CISLevel    "L2" `
            -Title       "Personal Device Enrollment Blocked by Default" `
            -Status      "Fail" `
            -Severity    "Medium" `
            -Module      "DeviceEndpointTrust" `
            -Detail      "No platform enrollment restriction policy found. Personal device enrollment may be unrestricted across all platforms." `
            -Evidence    "" `
            -Remediation "In Intune -> Devices -> Enrollment -> Enrollment restrictions, configure a platform restriction policy and set 'Personally owned' to Blocked for all platforms. See CIS 4.2."
    }

    $platforms  = @("androidRestriction", "androidForWorkRestriction", "iosRestriction", "windowsRestriction", "macOSRestriction")
    $allBlocked = $true
    $notBlocked = @()

    foreach ($platform in $platforms) {
        if ($platformRestriction.$platform.personalDeviceEnrollmentBlocked -ne $true) {
            $allBlocked = $false
            $notBlocked += $platform
        }
    }

    $evidence = [PSCustomObject]@{
        PolicyDisplayName   = $platformRestriction.displayName
        AllPlatformsBlocked = $allBlocked
        NotBlocked          = if ($notBlocked.Count -gt 0) { $notBlocked } else { "None" }
    } | ConvertTo-Json -Compress -Depth 5

    if ($allBlocked) {
        return New-FindingObject `
            -CISControl  "4.2" `
            -CISLevel    "L2" `
            -Title       "Personal Device Enrollment Blocked by Default" `
            -Status      "Pass" `
            -Severity    "Medium" `
            -Module      "DeviceEndpointTrust" `
            -Detail      "Personally owned device enrollment is blocked across all platforms: $($platforms -join ', ')." `
            -Evidence    $evidence `
            -Remediation "No action required."
    } else {
        return New-FindingObject `
            -CISControl  "4.2" `
            -CISLevel    "L2" `
            -Title       "Personal Device Enrollment Blocked by Default" `
            -Status      "Fail" `
            -Severity    "Medium" `
            -Module      "DeviceEndpointTrust" `
            -Detail      "Personal device enrollment is NOT blocked for: $($notBlocked -join ', '). Unmanaged personal devices may enroll and access corporate resources." `
            -Evidence    $evidence `
            -Remediation "In Intune -> Devices -> Enrollment -> Enrollment restrictions, set 'Personally owned' to Blocked for all flagged platforms. See CIS 4.2."
    }
}
#endregion

#region --- CIS 5.2.2.9: Ensure a managed device is required for authentication ---
function Test-CIS5229-ManagedDeviceRequiredForAuth {
    <#
    .SYNOPSIS
        CIS 5.2.2.9 (L2) - Ensure a managed device is required for authentication.
    .DESCRIPTION
        Checks for an enabled Conditional Access policy that targets all users and
        all applications, and grants access only when the device is compliant or
        hybrid Azure AD joined. Unmanaged devices should not be permitted to
        authenticate to corporate resources.
    .PARAMETER CAPolicies
        Array of Conditional Access policy objects pre-fetched by Invoke-DeviceTrustAssessment.
    #>
    param (
        [Parameter(Mandatory)][array]$CAPolicies
    )

    Write-Host "[*] CIS 5.2.2.9 - Checking Conditional Access policies for managed device requirement (authentication)..." -ForegroundColor Cyan

    $compliantPolicy = $CAPolicies | Where-Object {
        $_.state -eq "enabled" -and
        $_.conditions.users.includeUsers -contains "All" -and
        $_.conditions.applications.includeApplications -contains "All" -and
        (
            $_.grantControls.builtInControls -contains "compliantDevice" -or
            $_.grantControls.builtInControls -contains "domainJoinedDevice"
        )
    }

    $evidence = [PSCustomObject]@{
        MatchingPolicyCount = ($compliantPolicy | Measure-Object).Count
        MatchingPolicies    = @($compliantPolicy | Select-Object -ExpandProperty displayName)
    } | ConvertTo-Json -Compress -Depth 5

    if ($compliantPolicy) {
        return New-FindingObject `
            -CISControl  "5.2.2.9" `
            -CISLevel    "L2" `
            -Title       "Managed Device Required for Authentication" `
            -Status      "Pass" `
            -Severity    "Medium" `
            -Module      "DeviceEndpointTrust" `
            -Detail      "Found $(($compliantPolicy | Measure-Object).Count) enabled Conditional Access policy(s) requiring a compliant or hybrid joined device for all users and all applications." `
            -Evidence    $evidence `
            -Remediation "No action required. Periodically review CA policy scope to ensure no exclusions bypass the device compliance requirement."
    } else {
        return New-FindingObject `
            -CISControl  "5.2.2.9" `
            -CISLevel    "L2" `
            -Title       "Managed Device Required for Authentication" `
            -Status      "Fail" `
            -Severity    "Medium" `
            -Module      "DeviceEndpointTrust" `
            -Detail      "No enabled Conditional Access policy found requiring a compliant or hybrid joined device scoped to all users and all applications. Unmanaged devices may authenticate freely." `
            -Evidence    $evidence `
            -Remediation "In Entra ID -> Conditional Access, create a policy targeting All Users and All Cloud Apps. Under Grant, require 'Compliant device' or 'Hybrid Azure AD joined device'. See CIS 5.2.2.9."
    }
}
#endregion

#region --- CIS 5.2.2.10: Ensure a managed device is required for MFA registration ---
function Test-CIS52210-ManagedDeviceRequiredForMFA {
    <#
    .SYNOPSIS
        CIS 5.2.2.10 (L2) - Ensure a managed device is required for MFA registration.
    .DESCRIPTION
        Checks for an enabled Conditional Access policy scoped to the
        'urn:user:registersecurityinfo' user action, targeting all users, and
        requiring a compliant or hybrid joined device as a grant control.
        Without this, an attacker who obtains credentials can register their own
        MFA device from any unmanaged endpoint.
    .PARAMETER CAPolicies
        Array of Conditional Access policy objects pre-fetched by Invoke-DeviceTrustAssessment.
    #>
    param (
        [Parameter(Mandatory)][array]$CAPolicies
    )

    Write-Host "[*] CIS 5.2.2.10 - Checking Conditional Access policies for managed device requirement (MFA registration)..." -ForegroundColor Cyan

    $mfaRegistrationPolicy = $CAPolicies | Where-Object {
        $_.state -eq "enabled" -and
        $_.conditions.users.includeUsers -contains "All" -and
        $_.conditions.applications.includeUserActions -contains "urn:user:registersecurityinfo" -and
        (
            $_.grantControls.builtInControls -contains "compliantDevice" -or
            $_.grantControls.builtInControls -contains "domainJoinedDevice"
        )
    }

    $evidence = [PSCustomObject]@{
        MatchingPolicyCount = ($mfaRegistrationPolicy | Measure-Object).Count
        MatchingPolicies    = @($mfaRegistrationPolicy | Select-Object -ExpandProperty displayName)
    } | ConvertTo-Json -Compress -Depth 5

    if ($mfaRegistrationPolicy) {
        return New-FindingObject `
            -CISControl  "5.2.2.10" `
            -CISLevel    "L2" `
            -Title       "Managed Device Required for MFA Registration" `
            -Status      "Pass" `
            -Severity    "Medium" `
            -Module      "DeviceEndpointTrust" `
            -Detail      "Found $(($mfaRegistrationPolicy | Measure-Object).Count) enabled Conditional Access policy(s) requiring a managed device for MFA registration (urn:user:registersecurityinfo)." `
            -Evidence    $evidence `
            -Remediation "No action required. Periodically review CA policy exclusions to ensure break-glass accounts are the only exemptions."
    } else {
        return New-FindingObject `
            -CISControl  "5.2.2.10" `
            -CISLevel    "L2" `
            -Title       "Managed Device Required for MFA Registration" `
            -Status      "Fail" `
            -Severity    "Medium" `
            -Module      "DeviceEndpointTrust" `
            -Detail      "No enabled Conditional Access policy found requiring a compliant device for MFA registration (urn:user:registersecurityinfo). An attacker with stolen credentials could register their own MFA method from any device." `
            -Evidence    $evidence `
            -Remediation "In Entra ID -> Conditional Access, create a policy targeting All Users with User Action 'Register security information'. Under Grant, require 'Compliant device' or 'Hybrid Azure AD joined device'. See CIS 5.2.2.10."
    }
}
#endregion

#region --- MAIN: Invoke-DeviceTrustAssessment ---
function Invoke-DeviceTrustAssessment {
    <#
    .SYNOPSIS
        Main entry point for the Devices & Endpoint Trust assessment module.
    .DESCRIPTION
        Orchestrates all CIS checks for device compliance, enrollment restrictions,
        and Conditional Access device trust policies.
        Returns a unified findings array compatible with the toolkit reporting framework.
    .OUTPUTS
        Array of PSCustomObjects (finding objects) for all 4 CIS controls.
    .EXAMPLE
        $findings = Invoke-DeviceTrustAssessment
        $findings | Export-Csv -Path ".\reports\DeviceTrust_Findings.csv" -NoTypeInformation
    #>

    Write-Host "`n============================================" -ForegroundColor Yellow
    Write-Host "  MODULE: Devices & Endpoint Trust"           -ForegroundColor Yellow
    Write-Host "  CIS Controls: 4.1 | 4.2 | 5.2.2.9 | 5.2.2.10" -ForegroundColor Yellow
    Write-Host "============================================`n" -ForegroundColor Yellow

    try {
        Write-Host "[*] Fetching Conditional Access policies..." -ForegroundColor Cyan
        $caPolicies = (Invoke-MgGraphRequest -Method GET -Uri `
            "https://graph.microsoft.com/v1.0/identity/conditionalAccess/policies").value
        Write-Host "[+] Found $($caPolicies.Count) Conditional Access policy(s)." -ForegroundColor Green
    } catch {
        Write-Warning "[!] Failed to fetch Conditional Access policies. CIS 5.2.2.9 and 5.2.2.10 will return Error status. Error: $_"
        $caPolicies = @()
    }

    $allFindings = @(
        Test-CIS41-DefaultComplianceNotCompliant
        Test-CIS42-BlockPersonalDeviceEnrollment
        Test-CIS5229-ManagedDeviceRequiredForAuth  -CAPolicies $caPolicies
        Test-CIS52210-ManagedDeviceRequiredForMFA  -CAPolicies $caPolicies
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
    Write-Host "[*] Devices & Endpoint Trust module complete.`n" -ForegroundColor Cyan

    return $allFindings
}
#endregion
