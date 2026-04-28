# core/config.ps1
# Entra Guard — Toolkit Configuration
# Loaded once per session via guard clause. Dot-source this file from all modules.

if ($global:ToolkitConfig) { return }


$global:ToolkitConfig = @{

    TenantId    = "0f7c66dd-58b8-443f-98b6-f6086afd779a"
    Environment = "Global"
    ReportPath  = "$PSScriptRoot\..\reports"

    # ---------------------------------------------------------------------------
    # Microsoft Graph API — Scopes
    # Used by: all modules that call Invoke-MgGraphRequest
    # Connect with: Connect-MgGraph -TenantId $global:ToolkitConfig.TenantId
    #                               -Scopes   $global:ToolkitConfig.Scopes
    # ---------------------------------------------------------------------------
    Scopes = @(
        "RoleManagement.Read.All"               # Read directory role assignments and definitions
        "Directory.Read.All"                    # Read users, groups, service principals
        "UserAuthenticationMethod.Read.All"     # Read per-user MFA authentication methods
        "RoleManagementPolicy.Read.Directory"   # Read PIM role management policies (CIS 5.3.4)
        "Application.Read.All"                  # Read app registrations and service principals
        "AuditLog.Read.All"                     # Read sign-in and audit logs
        "Policy.Read.All"                       # Read Conditional Access policies
        "Reports.Read.All"                      # Read credentialUserRegistrationDetails (mfa-registration-gap.ps1)
    )

    # ---------------------------------------------------------------------------
    # Azure Resource Manager — Az Module Connection
    # Required by: subscription-owner-count.ps1, custom-admin-roles.ps1,
    #              disabled-user-permissions.ps1
    # Connect with: Connect-AzAccount -Tenant $global:ToolkitConfig.TenantId
    #                                 -Environment $global:ToolkitConfig.AzConnection.Environment
    # ---------------------------------------------------------------------------
    AzConnection = @{
        Required    = $true
        Environment = "AzureCloud"      # AzureCloud | AzureUSGovernment | AzureChinaCloud
    }

    # ---------------------------------------------------------------------------
    # Exchange Online — PowerShell Module Connection
    # Required by: audit-log-config.ps1
    # Connect with: Connect-ExchangeOnline -Organization $global:ToolkitConfig.ExchangeOnline.Organization
    # The assessment account must hold: Compliance Management OR View-Only Audit Logs
    # ---------------------------------------------------------------------------
    ExchangeOnline = @{
        Required     = $true
        Organization = ""               # e.g. "contoso.onmicrosoft.com" — leave blank to use TenantId
    }

    # ---------------------------------------------------------------------------
    # Module Connection Requirements
    # Maps every module file name (without .ps1) to the connection(s) it needs.
    # Used by Invoke-ModuleWithGuard in menu.ps1 to validate sessions before
    # invoking a module and skip cleanly if a required connection is missing.
    #
    # All 15 modules are listed here. Original 10 all require only MgGraph.
    # ---------------------------------------------------------------------------
    ModuleConnections = @{
        # Entra ID / M365 — Microsoft Graph only
        "global-admin"                = @("MgGraph")
        "app-credentials"             = @("MgGraph")
        "stale-accounts"              = @("MgGraph")
        "over-permissioned-groups"    = @("MgGraph")
        "tenant-security-posture"     = @("MgGraph")
        "guest-access"                = @("MgGraph")
        "access-reviews"              = @("MgGraph")
        "password-auth-posture"       = @("MgGraph")
        "pim"                         = @("MgGraph")
        "device-trust"                = @("MgGraph")

        # Azure subscription — Az module (+ Graph for disabled-user-permissions)
        "custom-admin-roles"          = @("Az")

        # Exchange Online
        "audit-log-config"            = @("ExchangeOnline")
    }
}


Write-Host "[*] ToolkitConfig loaded. Tenant: $($global:ToolkitConfig.TenantId)" -ForegroundColor DarkGray