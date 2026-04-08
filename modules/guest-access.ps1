# modules/guest-access.ps1
# MODULE: Guest & External User Access Risk
# CIS: 5.1.6.1, 5.1.6.2, 5.1.6.3, 5.3.2, 7.2.3/7.2.7, 7.2.9, 9.1.1-9.1.3
# NOTE: Do NOT call Connect-MgGraph here; connection is handled by menu.ps1.

. "$PSScriptRoot\..\core\config.ps1"
. "$PSScriptRoot\..\core\reporting-helpers.ps1"

function Invoke-GuestAccessAssessment {
    Write-Host "`n============================================" -ForegroundColor Yellow
    Write-Host "  MODULE: Guest & External User Access Risk"    -ForegroundColor Yellow
    Write-Host "  CIS Controls: 5.1.6.2 | 5.3.2 | 7.2.7 | 9.1.1-9.1.3" -ForegroundColor Yellow
    Write-Host "============================================`n"  -ForegroundColor Yellow

    $allFindings = @()

    # Configuration (sensitive group name can be parameterized later if needed)
    $SensitiveGroupName = "Sensitive-Technology-Department"

    # ---------- Check 1: Enumerate guest users ----------
    Write-Host "[*] Enumerating guest users..." -ForegroundColor Cyan
    try {
        $guests = Get-MgUser -Filter "userType eq 'Guest'" -All -Property "id,displayName,userPrincipalName,userType,accountEnabled"
    }
    catch {
        $errorMessage = $_.Exception.Message

        $allFindings += New-FindingObject `
            -CISControl  "9.1.1-9.1.3" `
            -CISLevel    "L1" `
            -Title       "Guest user inventory" `
            -Status      "Warning" `
            -Severity    "Medium" `
            -Module      "GuestAccess" `
            -Detail      "Unable to enumerate guest users. Graph query failed: $errorMessage" `
            -Evidence    "Get-MgUser -Filter 'userType eq ''Guest''' call failed." `
            -Remediation "Ensure the connected account has Directory.Read.All and that audit/logging APIs are available."

        # If we cannot even list guests, subsequent guest-specific checks will be unreliable.
        # Continue anyway, but note reduced confidence.
        $guests = @()
    }

    $guestCount = ($guests | Measure-Object).Count

    if ($guestCount -gt 0) {
        $guestSample = ($guests | Select-Object -First 10 | ForEach-Object { $_.UserPrincipalName }) -join ", "
        $allFindings += New-FindingObject `
            -CISControl  "9.1.1-9.1.3" `
            -CISLevel    "L1" `
            -Title       "Guest user inventory" `
            -Status      "Pass" `
            -Severity    "Informational" `
            -Module      "GuestAccess" `
            -Detail      "Guest users detected in the tenant: $guestCount account(s)." `
            -Evidence    "Sample guest UPNs (up to 10): $guestSample" `
            -Remediation "Review guest accounts regularly and ensure they are covered by access reviews per CIS 5.3.2."
    }
    else {
        $allFindings += New-FindingObject `
            -CISControl  "9.1.1-9.1.3" `
            -CISLevel    "L1" `
            -Title       "Guest user inventory" `
            -Status      "Warning" `
            -Severity    "Low" `
            -Module      "GuestAccess" `
            -Detail      "No guest users were found. In a production tenant this may indicate incomplete test data or disabled B2B collaboration." `
            -Evidence    "Get-MgUser returned zero guest accounts." `
            -Remediation "If the tenant should not accept guests, confirm external collaboration settings are appropriately locked down. If guests are expected, validate test data."
    }

    # ---------- Check 2: Sensitive group existence ----------
    Write-Host "[*] Locating sensitive group: $SensitiveGroupName ..." -ForegroundColor Cyan
    $sensitiveGroup = $null
    try {
        $sensitiveGroup = Get-MgGroup -Search ('"displayName:' + $SensitiveGroupName + '"') -ConsistencyLevel eventual -All |
            Select-Object -First 1
    }
    catch {
        $errorMessage = $_.Exception.Message
        $allFindings += New-FindingObject `
            -CISControl  "5.1.6.2" `
            -CISLevel    "L1" `
            -Title       "Sensitive group exists" `
            -Status      "Warning" `
            -Severity    "Medium" `
            -Module      "GuestAccess" `
            -Detail      "Unable to query groups to locate sensitive group '$SensitiveGroupName'. Error: $errorMessage" `
            -Evidence    "Get-MgGroup (search by displayName) failed." `
            -Remediation "Ensure Directory.Read.All is granted and confirm the sensitive group naming convention."
    }

    if (-not $sensitiveGroup) {
        $allFindings += New-FindingObject `
            -CISControl  "5.1.6.2" `
            -CISLevel    "L1" `
            -Title       "Sensitive group exists" `
            -Status      "Fail" `
            -Severity    "Medium" `
            -Module      "GuestAccess" `
            -Detail      "Sensitive group '$SensitiveGroupName' was not found. This may indicate missing test configuration or lack of clearly defined sensitive access groups." `
            -Evidence    "Group search by displayName '$SensitiveGroupName' returned no results." `
            -Remediation "Create or identify a group representing sensitive access (e.g., key business unit or privileged data) and include it in guest access governance reviews."
    }
    else {
        $allFindings += New-FindingObject `
            -CISControl  "5.1.6.2" `
            -CISLevel    "L1" `
            -Title       "Sensitive group exists" `
            -Status      "Pass" `
            -Severity    "Informational" `
            -Module      "GuestAccess" `
            -Detail      "Found sensitive group '$($sensitiveGroup.DisplayName)' ($($sensitiveGroup.Id))." `
            -Evidence    "Group Id = $($sensitiveGroup.Id), DisplayName = $($sensitiveGroup.DisplayName)" `
            -Remediation "No action required. Ensure this group is included in guest access reviews and has appropriate external sharing restrictions."
    }

    # ---------- Check 3: Guests in sensitive group ----------
    if ($sensitiveGroup) {
        Write-Host "[*] Checking members of sensitive group for guest accounts..." -ForegroundColor Cyan
        $guestMembers = @()
        try {
            $members = Get-MgGroupMember -GroupId $sensitiveGroup.Id -All
        }
        catch {
            $errorMessage = $_.Exception.Message
            $allFindings += New-FindingObject `
                -CISControl  "5.1.6.2" `
                -CISLevel    "L1" `
                -Title       "Guest membership in sensitive group" `
                -Status      "Warning" `
                -Severity    "Medium" `
                -Module      "GuestAccess" `
                -Detail      "Unable to enumerate members of '$($sensitiveGroup.DisplayName)' for guest membership analysis. Error: $errorMessage" `
                -Evidence    "Get-MgGroupMember for GroupId $($sensitiveGroup.Id) failed." `
                -Remediation "Ensure Directory.Read.All is granted and that the group exists and is queryable."
            $members = @()
        }

        if ($guests.Count -gt 0 -and $members.Count -gt 0) {
            # Build a lookup of guest IDs
            $guestIds = @{}
            foreach ($gu in $guests) { $guestIds[$gu.Id] = $true }

            foreach ($m in $members) {
                if ($guestIds.ContainsKey($m.Id)) {
                    try {
                        $u = Get-MgUser -UserId $m.Id -Property "displayName,userPrincipalName,userType"
                        $guestMembers += [PSCustomObject]@{
                            DisplayName       = $u.DisplayName
                            UserPrincipalName = $u.UserPrincipalName
                            UserType          = $u.UserType
                            Group             = $sensitiveGroup.DisplayName
                        }
                    }
                    catch {
                        # If we cannot resolve the user, skip but continue
                    }
                }
            }
        }

        $guestMemberCount = ($guestMembers | Measure-Object).Count

        if ($guestMemberCount -gt 0) {
            $guestList = ($guestMembers | Select-Object -First 10 | ForEach-Object { $_.UserPrincipalName }) -join ", "
            $allFindings += New-FindingObject `
                -CISControl  "5.1.6.2, 9.1.1-9.1.3" `
                -CISLevel    "L1" `
                -Title       "Guest membership in sensitive group" `
                -Status      "Warning" `
                -Severity    "High" `
                -Module      "GuestAccess" `
                -Detail      "Guest account(s) are members of sensitive group '$($sensitiveGroup.DisplayName)'. This increases external lateral movement and data exposure risk." `
                -Evidence    "Guest members in '$($sensitiveGroup.DisplayName)': $guestMemberCount. Sample UPNs (up to 10): $guestList" `
                -Remediation "Review and remove guest membership from sensitive groups where not strictly required. Enforce stricter external sharing and access review policies for such groups."
        }
        else {
            $allFindings += New-FindingObject `
                -CISControl  "5.1.6.2" `
                -CISLevel    "L1" `
                -Title       "Guest membership in sensitive group" `
                -Status      "Pass" `
                -Severity    "Informational" `
                -Module      "GuestAccess" `
                -Detail      "No guest accounts were found as members of sensitive group '$($sensitiveGroup.DisplayName)'." `
                -Evidence    "Cross-check of group members against guest users returned zero matches." `
                -Remediation "No action required. Maintain this control by enforcing a policy that forbids guest membership in sensitive groups."
        }
    }

    # ---------- Check 4: Guest invitation restrictions (best-effort) ----------
    Write-Host "[*] Checking guest invitation and inviter restrictions (best-effort)..." -ForegroundColor Cyan

    try {
        $authz = Get-MgPolicyAuthorizationPolicy
        $allowInvitesFrom = $authz.AllowInvitesFrom

        $allFindings += New-FindingObject `
            -CISControl  "5.1.6.3" `
            -CISLevel    "L1" `
            -Title       "Guest inviter restrictions" `
            -Status      "Informational" `
            -Severity    "Low" `
            -Module      "GuestAccess" `
            -Detail      "Authorization policy AllowInvitesFrom setting captured for review." `
            -Evidence    "AllowInvitesFrom = $allowInvitesFrom" `
            -Remediation "Ensure 'AllowInvitesFrom' aligns with organizational policy (e.g., administrators and selected users only) to satisfy CIS 5.1.6.3."
    }
    catch {
        $errorMessage = $_.Exception.Message
        $allFindings += New-FindingObject `
            -CISControl  "5.1.6.3" `
            -CISLevel    "L1" `
            -Title       "Guest inviter restrictions" `
            -Status      "Warning" `
            -Severity    "Medium" `
            -Module      "GuestAccess" `
            -Detail      "Unable to read guest invitation restriction settings via Graph. Manual verification required. Error: $errorMessage" `
            -Evidence    "Get-MgPolicyAuthorizationPolicy call failed." `
            -Remediation "MANUAL CHECK: In Entra ID > External identities > External collaboration settings, verify that guest invitation restrictions follow CIS 5.1.6.3."
    }

    # ---------- Summary Output ----------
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
        Write-Host "  [$($finding.Status.ToUpper().PadRight(7))] CIS $($finding.CISControl) - $($finding.Title)" -ForegroundColor $color
    }

    Write-Host "`n  Results: $passCount Pass | $failCount Fail | $warningCount Warning" -ForegroundColor Cyan
    Write-Host "[*] GuestAccess module complete.`n" -ForegroundColor Cyan

    return $allFindings
}
