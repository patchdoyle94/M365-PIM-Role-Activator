# Invoke-PIMActivator

Interactive PowerShell GUI to activate or deactivate Privileged Identity
Management (PIM) assignments in one place:

- Microsoft Entra roles
- PIM for Groups
- Azure resource roles (tenant root plus every visible subscription)

## Features
- One window listing everything you are eligible for (or have active)
- Single justification applied to all selected items
- Configurable activation duration (1-8 hours)
- Azure failures don't block Entra and Group activation

## Requirements
- Windows PowerShell 5.1 or PowerShell 7 on Windows (uses Windows Forms)
- Modules: Microsoft.Graph.Authentication,
  Microsoft.Graph.Identity.Governance (required);
  Az.Accounts (optional, for Azure resource roles)
- Existing PIM eligible assignments for your account

## Permissions
Delegated Graph scopes requested at sign-in (you may need admin consent):
- User.Read
- RoleEligibilitySchedule.Read.Directory
- RoleAssignmentSchedule.ReadWrite.Directory
- PrivilegedEligibilitySchedule.Read.AzureADGroup
- PrivilegedAssignmentSchedule.ReadWrite.AzureADGroup

The script only acts on your own assignments.

## Usage
    .\Invoke-PIMActivator.ps1

1. Sign in to Microsoft Graph (and Azure, if prompted for MFA).
2. Choose Activate or Deactivate.
3. Tick the items, set a duration, enter a justification.
4. Review the summary.

## Configuration
- `$azFanOut` - `$true` queries every subscription; `$false` is faster
  (tenant root only).

## Limitations
- Does not handle approval workflows, ticket numbers or policy-specific
  requirements.
- Maximum duration in the UI is 8 hours; your PIM policy may be shorter.
- Installs missing modules to the CurrentUser scope.

## Privacy
Nothing is sent anywhere except Microsoft Graph and Azure Resource Manager.
No data is stored. Tokens are handled by the Microsoft modules.

## Disclaimer
Provided as is, with no warranty. Test in a non-production tenant first.

## Licence
MIT - see [LICENSE](LICENSE).
