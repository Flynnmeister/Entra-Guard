# EntraGuard

Automated Identity and Access Management (IAM) assessment toolkit for Microsoft Entra ID environments.

## Description

EntraGuard is a PowerShell-based CLI toolkit that evaluates Microsoft Entra ID tenant configurations against selected controls from the **CIS Microsoft 365 Foundations Benchmark v6.0.0** and the **CIS Microsoft Azure Foundations Benchmark v5.0.0**. It identifies misconfigurations, excessive privileges, and identity-related security risks across 15 assessment modules — covering areas such as MFA enforcement, privileged role assignments, PIM gaps, stale accounts, app credential exposure, and more.

Each module produces Pass/Fail/Warning findings with severity ratings, mapped CIS controls, supporting evidence, and step-by-step remediation guidance. Results are exported to a timestamped CSV report.

> **This toolkit is read-only.** It makes no modifications to any tenant configuration. All findings should be reviewed by a qualified security analyst before any remediation action is taken in a production environment.

## Getting Started

### Dependencies

- PowerShell 5.1 or later (PowerShell 7.2+ recommended) — [Download here](https://github.com/PowerShell/PowerShell/releases)
- If using PowerShell 5.1: .NET Framework 4.7.2 or later is also required
- A Microsoft Entra ID account with **Global Reader** role (or the individual Graph permissions listed below)
- For Azure modules (11, 14, 15): **Reader** role on the target Azure subscription(s)
- The following PowerShell modules must be installed:

| Module | Required For |
|--------|-------------|
| `Microsoft.Graph` | All modules |
| `Az` | Modules 11, 14, 15 |
| `ExchangeOnlineManagement` | Module 12 |

- The following Microsoft Graph API permissions must be granted to the assessment account:
  - `User.Read.All`
  - `Directory.Read.All`
  - `RoleManagement.Read.Directory`
  - `Policy.Read.All`
  - `AuditLog.Read.All`
  - `UserAuthenticationMethod.Read.All`
  - `IdentityRiskyUser.Read.All`
  - `DeviceManagementConfiguration.Read.All`
  - `PrivilegedAccess.Read.AzureAD`
  - `Group.Read.All`
  - `Application.Read.All`

### Installing

1. Clone or download this repository to your local machine

2. Open PowerShell 7.2+ and install the required modules:

```powershell
Install-Module Microsoft.Graph -Scope CurrentUser -Force
Install-Module Az -Scope CurrentUser -Force
Install-Module ExchangeOnlineManagement -Scope CurrentUser -Force
```

3. Open `core/config.ps1` and update it with your tenant details:

```powershell
$global:ToolkitConfig = @{
    TenantId    = "your-tenant-id-here"           # Found in Entra ID > Overview
    Environment = "Global"                         # Use "USGov" or "USGovDoD" if applicable
    ReportPath  = "$PSScriptRoot\..\reports"
    Scopes      = @(
        "User.Read.All",
        "Directory.Read.All",
        "RoleManagement.Read.Directory",
        "Policy.Read.All",
        "AuditLog.Read.All",
        "UserAuthenticationMethod.Read.All",
        "IdentityRiskyUser.Read.All",
        "DeviceManagementConfiguration.Read.All",
        "PrivilegedAccess.Read.AzureAD",
        "Group.Read.All",
        "Application.Read.All"
    )
    AzConnection = @{
        Environment = "AzureCloud"                 # Use "AzureUSGovernment" if applicable
    }
    ExchangeOnline = @{
        Organization = "yourtenant.onmicrosoft.com"
    }
}
```

### Executing Program

1. Navigate to the `entraguard` folder and launch the toolkit:

```powershell
cd C:\path\to\entraguard
.\menu.ps1
```

2. At the main banner, select **[1] Connect and Continue** — a browser window will open for Microsoft Graph authentication. Sign in with your assessment account and accept the permissions prompt.

3. *(Optional)* If you plan to run modules 11, 14, or 15, connect to Azure in the same PowerShell window before selecting those modules:

```powershell
Connect-AzAccount -Tenant "your-tenant-id" -Environment "AzureCloud"
```

4. *(Optional)* If you plan to run module 12, connect to Exchange Online before selecting that module:

```powershell
Connect-ExchangeOnline -Organization "yourtenant.onmicrosoft.com"
```

5. From the **Module Selection** menu, enter a module number to run a single assessment:

6. Or enter **A** to run all 15 modules at once:

7. After each run, a timestamped CSV report is saved to the `reports/` folder:

The CSV contains the following columns: `CISControl`, `CISLevel`, `Module`, `Status`, `Severity`, `Title`, `Detail`, `Evidence`, and `Remediation`.

## Help

**The toolkit shows a warning instead of crashing** — if a module cannot complete due to a missing permission or empty dataset, it emits a `Warning` finding rather than an error. Check the `Detail` and `Evidence` columns in the CSV to identify which permission is needed.

**Modules 11, 14, and 15 produce no output** — the Az session is not active. Run `Connect-AzAccount` before selecting those modules.

**Module 12 produces no output** — the Exchange Online session is not active. Run `Connect-ExchangeOnline` before selecting that module.

**MFA registration data appears outdated** — the Graph authentication registration report used by module 13 can reflect data up to 24 hours old. This is a Microsoft API limitation.

**Graph connection fails on launch** — verify the Tenant ID in `core/config.ps1` is correct and that the assessment account has been granted the required Graph API permissions.

## Authors

| Name | Role |
|------|------|
| Paul Pascucci | Team Manager |
| Liam Markert | Chief Information Security Officer |
| Ryan Flynn | Project Manager |
| Sean Brown | Chief Technology Officer |
| Meet Patel | Secretary |

## Version History

- **1.0**
  - Initial release — 15 assessment modules covering CIS Microsoft 365 Foundations Benchmark v6.0.0 and CIS Microsoft Azure Foundations Benchmark v5.0.0

## License

This project is intended for authorized security assessment use only. No license for redistribution is granted without permission from the project team.

## Acknowledgments

- [CIS Microsoft 365 Foundations Benchmark v6.0.0](https://www.cisecurity.org/benchmark/microsoft_365)
- [CIS Microsoft Azure Foundations Benchmark v5.0.0](https://www.cisecurity.org/benchmark/azure)
- [Microsoft Graph PowerShell SDK](https://learn.microsoft.com/en-us/powershell/microsoftgraph/overview)
- [Az PowerShell Module](https://learn.microsoft.com/en-us/powershell/azure/overview)