# The only place TenantId is stored, paths, and scopes live.
# One person updates this before a run

if ($global:ToolkitConfig) { return }

$global:ToolkitConfig = @{
    TenantId    = "0f7c66dd-58b8-443f-98b6-f6086afd779a"
    Environment = "Global"
    ReportPath  = "$PSScriptRoot\..\reports"
    Scopes      = @(
        "RoleManagement.Read.All"
        "Directory.Read.All"
        "UserAuthenticationMethod.Read.All"
        "RoleManagementPolicy.Read.Directory"
    )
}