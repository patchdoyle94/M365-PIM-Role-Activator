#Requires -Modules Microsoft.Graph.Authentication, Microsoft.Graph.Identity.Governance

<#
.SYNOPSIS
    Interactive PIM activator/deactivator for Entra roles, PIM for Groups and Azure resource roles.
.DESCRIPTION
    Authenticates to Microsoft Graph (Entra roles + Groups) and Azure Resource Manager
    (Azure resource roles), asks whether to Activate or Deactivate, lists everything
    available across all three PIM areas in one GUI, asks for a justification, then
    submits the requests.

    Prerequisites:
      - Microsoft.Graph.Authentication + Microsoft.Graph.Identity.Governance (required)
      - Az.Accounts (optional - auto-installed; needed for Azure resources only)

    If Azure sign-in fails or Az.Accounts is unavailable, the script carries on with
    Entra roles and Groups and prints a warning.
#>

$ErrorActionPreference = 'Stop'

#region -- Bootstrap ----------------------------------------------------------
foreach ($mod in @('Microsoft.Graph.Authentication', 'Microsoft.Graph.Identity.Governance')) {
    if (-not (Get-Module -ListAvailable -Name $mod)) {
        Write-Host "Installing module: $mod" -ForegroundColor Yellow
        Install-Module -Name $mod -Scope CurrentUser -Force -AllowClobber
    }
    Import-Module $mod -ErrorAction Stop
}

Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing

$groupBase = 'https://graph.microsoft.com/v1.0/identityGovernance/privilegedAccess/group'
$armApi    = 'api-version=2020-10-01'

# Azure resource roles: also query each visible subscription (not just the tenant root)
# so subscription / resource group / Arc resource-level eligibilities are not missed.
# Set to $false for the faster root-only query.
$azFanOut  = $true
#endregion

#region -- Helper functions ---------------------------------------------------
function Invoke-GraphPaged {
    param([string]$Uri)
    $out = [System.Collections.Generic.List[object]]::new()
    while ($Uri) {
        $r = Invoke-MgGraphRequest -Method GET -Uri $Uri -ErrorAction Stop
        if ($r.value) { foreach ($v in $r.value) { $out.Add($v) } }
        $Uri = $r['@odata.nextLink']
    }
    return $out
}

function Invoke-AzArm {
    param(
        [string]$Method,
        [string]$Path,
        [string]$Payload
    )
    if ($Payload) {
        $resp = Invoke-AzRestMethod -Method $Method -Path $Path -Payload $Payload
    }
    else {
        $resp = Invoke-AzRestMethod -Method $Method -Path $Path
    }
    if ($resp.StatusCode -ge 400) {
        $detail = $resp.Content
        try { $detail = ($resp.Content | ConvertFrom-Json).error.message } catch { }
        throw "ARM $Method failed ($($resp.StatusCode)): $detail"
    }
    if ($resp.Content) { return ($resp.Content | ConvertFrom-Json) }
}

function Get-AzArmList {
    param([string]$Path)
    $out  = [System.Collections.Generic.List[object]]::new()
    $page = Invoke-AzArm -Method GET -Path $Path
    while ($page) {
        if ($page.value) { foreach ($v in $page.value) { $out.Add($v) } }
        if ($page.nextLink) {
            $next = $page.nextLink -replace '^https://management\.azure\.com', ''
            $page = Invoke-AzArm -Method GET -Path $next
        }
        else { $page = $null }
    }
    return $out
}

function Get-EntraItems {
    param([string]$UserId, [bool]$Activating)

    $active = @(Get-MgRoleManagementDirectoryRoleAssignmentSchedule `
        -ExpandProperty RoleDefinition -All `
        -Filter "principalId eq '$UserId'" -ErrorAction Stop)

    if ($Activating) {
        $eligible = @(Get-MgRoleManagementDirectoryRoleEligibilitySchedule `
            -ExpandProperty RoleDefinition -All `
            -Filter "principalId eq '$UserId'" -ErrorAction Stop)

        $source = @()
        foreach ($e in $eligible) {
            $already = $active | Where-Object {
                $_.RoleDefinitionId -eq $e.RoleDefinitionId -and $_.DirectoryScopeId -eq $e.DirectoryScopeId
            }
            if (-not $already) { $source += $e }
        }
    }
    else {
        # Only PIM-activated roles can be self-deactivated
        $source = @($active | Where-Object { $_.AssignmentType -eq 'Activated' })
    }

    foreach ($r in $source) {
        $scopeLabel = if ($r.DirectoryScopeId -eq '/') { 'Directory' } else { $r.DirectoryScopeId }
        [PSCustomObject]@{
            Type  = 'Entra'
            Name  = $r.RoleDefinition.DisplayName
            Label = "$($r.RoleDefinition.DisplayName)  [$scopeLabel]"
            Raw   = $r
        }
    }
}

function Get-GroupItems {
    param([string]$UserId, [bool]$Activating)

    $filter = "`$filter=principalId eq '$UserId'"

    # Try with $expand=group so we get display names; fall back to plain IDs
    try {
        $active = @(Invoke-GraphPaged "$groupBase/assignmentSchedules?$filter&`$expand=group")
        if ($Activating) {
            $eligible = @(Invoke-GraphPaged "$groupBase/eligibilitySchedules?$filter&`$expand=group")
        }
    }
    catch {
        $active = @(Invoke-GraphPaged "$groupBase/assignmentSchedules?$filter")
        if ($Activating) {
            $eligible = @(Invoke-GraphPaged "$groupBase/eligibilitySchedules?$filter")
        }
    }

    if ($Activating) {
        $source = @()
        foreach ($e in $eligible) {
            $already = $active | Where-Object {
                $_.groupId -eq $e.groupId -and $_.accessId -eq $e.accessId
            }
            if (-not $already) { $source += $e }
        }
    }
    else {
        $source = @($active | Where-Object { $_.assignmentType -eq 'activated' })
    }

    foreach ($s in $source) {
        $groupName = $s.groupId
        if ($s.group -and $s.group.displayName) { $groupName = $s.group.displayName }
        [PSCustomObject]@{
            Type  = 'Group'
            Name  = "$groupName ($($s.accessId))"
            Label = "$groupName  [$($s.accessId)]"
            Raw   = $s
        }
    }
}

# A single tenant-root asTarget() query does not reliably return every
# subscription-, resource-group- or resource-level (e.g. Azure Arc machine) eligibility,
# so query the root AND every visible subscription, then merge and de-duplicate.
function Get-AzScheduleInstances {
    param(
        [ValidateSet('roleEligibilityScheduleInstances', 'roleAssignmentScheduleInstances')]
        [string]$Kind,
        [string[]]$Scopes
    )
    $seen = @{}
    $all  = [System.Collections.Generic.List[object]]::new()

    foreach ($scope in $Scopes) {
        $path = "$scope/providers/Microsoft.Authorization/${Kind}?$armApi" + '&$filter=asTarget()'
        try {
            foreach ($item in (Get-AzArmList $path)) {
                $key = "$($item.id)".ToLowerInvariant()
                if (-not $seen.ContainsKey($key)) {
                    $seen[$key] = $true
                    $all.Add($item)
                }
            }
        }
        catch {
            $where = if ($scope) { $scope } else { 'tenant root' }
            Write-Warning "Azure ${Kind}: skipped $where - $($_.Exception.Message)"
        }
    }
    return $all
}

function Get-AzureItems {
    param([string]$UserId, [bool]$Activating)

    # Scopes to query: tenant root ('') plus every subscription this account can see
    $scopes = @('')
    if ($azFanOut) {
        try {
            $subs = Get-AzArmList '/subscriptions?api-version=2022-12-01'
            foreach ($sub in $subs) { $scopes += "/subscriptions/$($sub.subscriptionId)" }
            Write-Host "  Querying Azure PIM across $($subs.Count) subscription(s)..." -ForegroundColor DarkGray
        }
        catch {
            Write-Warning "Could not list subscriptions; using tenant-root query only: $($_.Exception.Message)"
        }
    }

    $active = @(Get-AzScheduleInstances -Kind roleAssignmentScheduleInstances -Scopes $scopes)

    if ($Activating) {
        $eligible = @(Get-AzScheduleInstances -Kind roleEligibilityScheduleInstances -Scopes $scopes)

        $source = @()
        foreach ($e in $eligible) {
            $already = $active | Where-Object {
                $_.properties.roleDefinitionId -eq $e.properties.roleDefinitionId -and
                $_.properties.scope -eq $e.properties.scope
            }
            if (-not $already) { $source += $e }
        }
    }
    else {
        $source = @($active | Where-Object { $_.properties.assignmentType -eq 'Activated' })
    }

    foreach ($s in $source) {
        $p = $s.properties
        $roleName = $p.expandedProperties.roleDefinition.displayName
        if (-not $roleName) { $roleName = ($p.roleDefinitionId -split '/')[-1] }
        $scopeName = $p.expandedProperties.scope.displayName
        if (-not $scopeName) { $scopeName = $p.scope }
        $scopeType = $p.expandedProperties.scope.type
        if ($scopeType) { $scopeName = "$scopeName - $scopeType" }

        [PSCustomObject]@{
            Type  = 'Azure'
            Name  = $roleName
            Label = "$roleName  [$scopeName]"
            Raw   = $s
        }
    }
}

function Show-PIMSelectionForm {
    param($Roles, $UserUPN, $IsActivating)

    $form = New-Object System.Windows.Forms.Form

    $formModeText   = if ($IsActivating) { "Activator" } else { "Deactivator" }
    $headerModeText = if ($IsActivating) { "activate" }  else { "deactivate" }

    $form.Text            = "Azure PIM $formModeText"
    $form.Size            = New-Object System.Drawing.Size(660, 680)
    $form.StartPosition   = "CenterScreen"
    $form.FormBorderStyle = "FixedDialog"
    $form.MaximizeBox     = $false
    $form.BackColor       = [System.Drawing.Color]::FromArgb(245, 245, 250)
    $form.Font            = New-Object System.Drawing.Font("Segoe UI", 9)

    # -- Header --
    $lblHeader = New-Object System.Windows.Forms.Label
    $lblHeader.Text      = "Select items to $headerModeText for:`n$UserUPN"
    $lblHeader.Location  = New-Object System.Drawing.Point(15, 12)
    $lblHeader.Size      = New-Object System.Drawing.Size(620, 40)
    $lblHeader.Font      = New-Object System.Drawing.Font("Segoe UI", 10, [System.Drawing.FontStyle]::Bold)
    $lblHeader.ForeColor = [System.Drawing.Color]::FromArgb(0, 78, 152)
    $form.Controls.Add($lblHeader)

    # -- Roles Box --
    $grpRoles = New-Object System.Windows.Forms.GroupBox
    $grpRoles.Text     = if ($IsActivating) { "Available Eligible Assignments" } else { "Currently Active Assignments" }
    $grpRoles.Location = New-Object System.Drawing.Point(15, 58)
    $grpRoles.Size     = New-Object System.Drawing.Size(620, 340)
    $form.Controls.Add($grpRoles)

    $panel = New-Object System.Windows.Forms.Panel
    $panel.Location   = New-Object System.Drawing.Point(8, 18)
    $panel.Size       = New-Object System.Drawing.Size(602, 312)
    $panel.AutoScroll = $true
    $grpRoles.Controls.Add($panel)

    $sectionTitles = @{
        'Entra' = 'Microsoft Entra roles'
        'Group' = 'Groups'
        'Azure' = 'Azure resources'
    }

    $checkBoxes = @()
    $yPos = 5
    foreach ($type in @('Entra', 'Group', 'Azure')) {
        $subset = @($Roles | Where-Object { $_.Type -eq $type } | Sort-Object Label)
        if ($subset.Count -eq 0) { continue }

        $hdr = New-Object System.Windows.Forms.Label
        $hdr.Text      = $sectionTitles[$type]
        $hdr.Location  = New-Object System.Drawing.Point(5, $yPos)
        $hdr.Size      = New-Object System.Drawing.Size(560, 20)
        $hdr.Font      = New-Object System.Drawing.Font("Segoe UI", 9, [System.Drawing.FontStyle]::Bold)
        $hdr.ForeColor = [System.Drawing.Color]::FromArgb(0, 78, 152)
        $panel.Controls.Add($hdr)
        $yPos += 24

        foreach ($item in $subset) {
            $cb = New-Object System.Windows.Forms.CheckBox
            $cb.Text     = $item.Label
            $cb.Location = New-Object System.Drawing.Point(18, $yPos)
            $cb.Size     = New-Object System.Drawing.Size(560, 22)
            $cb.Tag      = $item
            $panel.Controls.Add($cb)
            $checkBoxes += $cb
            $yPos += 26
        }
        $yPos += 8
    }

    $btnAll = New-Object System.Windows.Forms.Button
    $btnAll.Text     = "Select All"
    $btnAll.Location = New-Object System.Drawing.Point(15, 408)
    $btnAll.Add_Click({ foreach ($cb in $checkBoxes) { $cb.Checked = $true } })
    $form.Controls.Add($btnAll)

    $btnNone = New-Object System.Windows.Forms.Button
    $btnNone.Text     = "Select None"
    $btnNone.Location = New-Object System.Drawing.Point(100, 408)
    $btnNone.Add_Click({ foreach ($cb in $checkBoxes) { $cb.Checked = $false } })
    $form.Controls.Add($btnNone)

    # -- Duration (Activation Only) --
    $numDuration = $null
    if ($IsActivating) {
        $lblDuration = New-Object System.Windows.Forms.Label
        $lblDuration.Text     = "Activation Duration (hours):"
        $lblDuration.Location = New-Object System.Drawing.Point(15, 450)
        $lblDuration.Size     = New-Object System.Drawing.Size(180, 22)
        $form.Controls.Add($lblDuration)

        $numDuration = New-Object System.Windows.Forms.NumericUpDown
        $numDuration.Location = New-Object System.Drawing.Point(200, 448)
        $numDuration.Size     = New-Object System.Drawing.Size(70, 22)
        $numDuration.Minimum  = 1
        $numDuration.Maximum  = 8
        $numDuration.Value    = 4
        $form.Controls.Add($numDuration)
    }

    # -- Justification --
    $lblJustification = New-Object System.Windows.Forms.Label
    $lblJustification.Text     = "Justification / Reason (applied to all selected items):"
    $lblJustification.Location = New-Object System.Drawing.Point(15, 485)
    $lblJustification.Size     = New-Object System.Drawing.Size(620, 20)
    $form.Controls.Add($lblJustification)

    $txtJustification = New-Object System.Windows.Forms.TextBox
    $txtJustification.Location   = New-Object System.Drawing.Point(15, 508)
    $txtJustification.Size       = New-Object System.Drawing.Size(620, 60)
    $txtJustification.Multiline  = $true
    $txtJustification.ScrollBars = "Vertical"
    $form.Controls.Add($txtJustification)

    # -- Action Buttons --
    $btnAction = New-Object System.Windows.Forms.Button
    $btnAction.Text      = if ($IsActivating) { "Activate Selected" } else { "Deactivate Selected" }
    $btnAction.Location  = New-Object System.Drawing.Point(15, 582)
    $btnAction.Size      = New-Object System.Drawing.Size(230, 34)
    $btnAction.BackColor = if ($IsActivating) { [System.Drawing.Color]::FromArgb(0, 120, 212) } else { [System.Drawing.Color]::Firebrick }
    $btnAction.ForeColor = [System.Drawing.Color]::White
    $btnAction.FlatStyle = "Flat"
    $btnAction.Font      = New-Object System.Drawing.Font("Segoe UI", 9, [System.Drawing.FontStyle]::Bold)
    $btnAction.DialogResult = [System.Windows.Forms.DialogResult]::OK
    $form.Controls.Add($btnAction)

    $btnCancel = New-Object System.Windows.Forms.Button
    $btnCancel.Text         = "Cancel"
    $btnCancel.Location     = New-Object System.Drawing.Point(260, 582)
    $btnCancel.Size         = New-Object System.Drawing.Size(100, 34)
    $btnCancel.DialogResult = [System.Windows.Forms.DialogResult]::Cancel
    $form.Controls.Add($btnCancel)

    $form.AcceptButton = $btnAction
    $form.CancelButton = $btnCancel

    $btnAction.Add_Click({
        $selectedCount = @($checkBoxes | Where-Object { $_.Checked }).Count
        if ($selectedCount -eq 0) {
            [System.Windows.Forms.MessageBox]::Show(
                "Please select at least one item.",
                "Selection Required",
                [System.Windows.Forms.MessageBoxButtons]::OK,
                [System.Windows.Forms.MessageBoxIcon]::Warning
            ) | Out-Null
            $form.DialogResult = [System.Windows.Forms.DialogResult]::None
        }
        elseif ([string]::IsNullOrWhiteSpace($txtJustification.Text)) {
            [System.Windows.Forms.MessageBox]::Show(
                "Please enter a justification/reason.",
                "Justification Required",
                [System.Windows.Forms.MessageBoxButtons]::OK,
                [System.Windows.Forms.MessageBoxIcon]::Warning
            ) | Out-Null
            $form.DialogResult = [System.Windows.Forms.DialogResult]::None
        }
    })

    $result = $form.ShowDialog()

    return [PSCustomObject]@{
        DialogResult  = $result
        SelectedRoles = @($checkBoxes | Where-Object { $_.Checked } | ForEach-Object { $_.Tag })
        DurationHours = if ($IsActivating) { [int]$numDuration.Value } else { 0 }
        Justification = $txtJustification.Text.Trim()
    }
}
#endregion

try {

    #region -- Authentication -------------------------------------------------
    Write-Host "`nConnecting to Microsoft Graph..." -ForegroundColor Cyan
    $scopes = @(
        'User.Read',
        # Entra roles
        'RoleEligibilitySchedule.Read.Directory',
        'RoleAssignmentSchedule.ReadWrite.Directory',
        # PIM for Groups
        'PrivilegedEligibilitySchedule.Read.AzureADGroup',
        'PrivilegedAssignmentSchedule.ReadWrite.AzureADGroup'
    )
    Connect-MgGraph -Scopes $scopes -NoWelcome -ErrorAction Stop

    $mgContext   = Get-MgContext
    $currentUser = Invoke-MgGraphRequest -Method GET -Uri 'https://graph.microsoft.com/v1.0/me' -ErrorAction Stop
    $userId      = $currentUser.id
    $userUPN     = $currentUser.userPrincipalName

    if ([string]::IsNullOrWhiteSpace($userId)) {
        throw "Could not resolve the current user's object ID."
    }
    Write-Host "Authenticated as: $userUPN" -ForegroundColor Green

    # Azure Resource Manager (for Azure resource roles)
    $azReady = $false
    try {
        if (-not (Get-Module -ListAvailable -Name Az.Accounts)) {
            Write-Host "Installing module: Az.Accounts" -ForegroundColor Yellow
            Install-Module -Name Az.Accounts -Scope CurrentUser -Force -AllowClobber
        }
        Import-Module Az.Accounts -ErrorAction Stop

        # Reuse an existing Az session only if it matches AND can still get a token.
        # A cached context can exist but be expired / need MFA, so test it.
        $needLogin = $true
        $azCtx = Get-AzContext -ErrorAction SilentlyContinue
        if ($azCtx -and $azCtx.Tenant.Id -eq $mgContext.TenantId -and $azCtx.Account.Id -eq $userUPN) {
            try {
                $null = Get-AzAccessToken -ResourceUrl 'https://management.azure.com' -ErrorAction Stop -WarningAction SilentlyContinue
                $needLogin = $false
            }
            catch {
                Write-Host "Existing Azure session has expired; signing in again..." -ForegroundColor Yellow
            }
        }

        if ($needLogin) {
            Write-Host "Connecting to Azure (you may be prompted for MFA)..." -ForegroundColor Cyan
            Connect-AzAccount -TenantId $mgContext.TenantId -AccountId $userUPN -ErrorAction Stop | Out-Null
        }
        $azReady = $true
    }
    catch {
        Write-Warning "Azure resource roles will be skipped: $($_.Exception.Message)"
    }
    #endregion

    #region -- Choose Action (Activate / Deactivate) --------------------------
    $actionForm = New-Object System.Windows.Forms.Form
    $actionForm.Text            = "PIM Action"
    $actionForm.Size            = New-Object System.Drawing.Size(300, 150)
    $actionForm.StartPosition   = "CenterScreen"
    $actionForm.FormBorderStyle = "FixedDialog"
    $actionForm.MaximizeBox     = $false

    $lblAction = New-Object System.Windows.Forms.Label
    $lblAction.Text     = "Do you want to Activate or Deactivate?"
    $lblAction.Location = New-Object System.Drawing.Point(15, 15)
    $lblAction.Size     = New-Object System.Drawing.Size(260, 20)
    $actionForm.Controls.Add($lblAction)

    $btnDoAct = New-Object System.Windows.Forms.Button
    $btnDoAct.Text         = "Activate"
    $btnDoAct.Location     = New-Object System.Drawing.Point(30, 50)
    $btnDoAct.Size         = New-Object System.Drawing.Size(100, 35)
    $btnDoAct.DialogResult = [System.Windows.Forms.DialogResult]::Yes
    $actionForm.Controls.Add($btnDoAct)

    $btnDoDeact = New-Object System.Windows.Forms.Button
    $btnDoDeact.Text         = "Deactivate"
    $btnDoDeact.Location     = New-Object System.Drawing.Point(150, 50)
    $btnDoDeact.Size         = New-Object System.Drawing.Size(100, 35)
    $btnDoDeact.DialogResult = [System.Windows.Forms.DialogResult]::No
    $actionForm.Controls.Add($btnDoDeact)

    $actionResult = $actionForm.ShowDialog()

    if ($actionResult -eq [System.Windows.Forms.DialogResult]::Cancel) {
        Write-Host "Operation cancelled." -ForegroundColor Yellow
        return
    }

    $isActivation = ($actionResult -eq [System.Windows.Forms.DialogResult]::Yes)
    $modeText     = if ($isActivation) { "Activate" }   else { "Deactivate" }
    $modeVerbing  = if ($isActivation) { "Activating" } else { "Deactivating" }
    Write-Host "`nSelected Mode: $modeText" -ForegroundColor Cyan
    #endregion

    #region -- Fetch everything ----------------------------------------------
    Write-Host "Fetching Entra roles..." -ForegroundColor Cyan
    $displayRoles = @()

    try { $displayRoles += @(Get-EntraItems -UserId $userId -Activating $isActivation) }
    catch { Write-Warning "Could not read Entra roles: $($_.Exception.Message)" }

    Write-Host "Fetching group assignments..." -ForegroundColor Cyan
    try { $displayRoles += @(Get-GroupItems -UserId $userId -Activating $isActivation) }
    catch { Write-Warning "Could not read PIM groups: $($_.Exception.Message)" }

    if ($azReady) {
        Write-Host "Fetching Azure resource roles..." -ForegroundColor Cyan
        try { $displayRoles += @(Get-AzureItems -UserId $userId -Activating $isActivation) }
        catch { Write-Warning "Could not read Azure resource roles: $($_.Exception.Message)" }
    }

    if ($displayRoles.Count -eq 0) {
        if ($isActivation) {
            $msg = "No eligible assignments available to activate (they may already be active)."
        }
        else {
            $msg = "You have no currently active PIM-activated assignments to deactivate."
        }
        [System.Windows.Forms.MessageBox]::Show(
            $msg, "Nothing Found",
            [System.Windows.Forms.MessageBoxButtons]::OK,
            [System.Windows.Forms.MessageBoxIcon]::Information
        ) | Out-Null
        return
    }

    $entraCount = @($displayRoles | Where-Object { $_.Type -eq 'Entra' }).Count
    $groupCount = @($displayRoles | Where-Object { $_.Type -eq 'Group' }).Count
    $azureCount = @($displayRoles | Where-Object { $_.Type -eq 'Azure' }).Count
    Write-Host "Found $entraCount Entra role(s), $groupCount group(s), $azureCount Azure role(s) to $modeText." -ForegroundColor Green
    #endregion

    #region -- Selection GUI --------------------------------------------------
    $selection = Show-PIMSelectionForm -Roles $displayRoles -UserUPN $userUPN -IsActivating $isActivation

    if ($selection.DialogResult -ne [System.Windows.Forms.DialogResult]::OK) {
        Write-Host "`nOperation cancelled by user." -ForegroundColor Yellow
        return
    }
    #endregion

    #region -- Execute Action -------------------------------------------------
    $justification = $selection.Justification
    $targetRoles   = $selection.SelectedRoles
    $hours         = $selection.DurationHours

    Write-Host "`nExecuting $modeText for $($targetRoles.Count) item(s)..." -ForegroundColor Cyan

    $results = [System.Collections.Generic.List[PSCustomObject]]::new()

    foreach ($item in $targetRoles) {
        Write-Host "  -> ${modeVerbing} [$($item.Type)]: $($item.Name)" -NoNewline
        $raw = $item.Raw

        try {
            switch ($item.Type) {

                'Entra' {
                    $params = @{
                        Action           = if ($isActivation) { "selfActivate" } else { "selfDeactivate" }
                        PrincipalId      = $raw.PrincipalId
                        RoleDefinitionId = $raw.RoleDefinitionId
                        DirectoryScopeId = $raw.DirectoryScopeId
                        Justification    = $justification
                    }
                    if ($isActivation) {
                        $params.ScheduleInfo = @{
                            StartDateTime = (Get-Date).ToUniversalTime().ToString("o")
                            Expiration    = @{ Type = "afterDuration"; Duration = "PT${hours}H" }
                        }
                    }
                    $null = New-MgRoleManagementDirectoryRoleAssignmentScheduleRequest -BodyParameter $params -ErrorAction Stop
                }

                'Group' {
                    $body = @{
                        accessId      = $raw.accessId
                        principalId   = $userId
                        groupId       = $raw.groupId

                        
                        action        = if ($isActivation) { "selfActivate" } else { "selfDeactivate" }
                        justification = $justification
                    }
                    if ($isActivation) {
                        $body.scheduleInfo = @{
                            startDateTime = (Get-Date).ToUniversalTime().ToString("o")
                            expiration    = @{ type = "afterDuration"; duration = "PT${hours}H" }
                        }
                    }
                    $null = Invoke-MgGraphRequest -Method POST `
                        -Uri "$groupBase/assignmentScheduleRequests" `
                        -Body ($body | ConvertTo-Json -Depth 10) `
                        -ContentType 'application/json' -ErrorAction Stop
                }

                'Azure' {
                    $p = $raw.properties
                    $props = @{
                        principalId      = $userId
                        roleDefinitionId = $p.roleDefinitionId
                        justification    = $justification
                    }
                    if ($isActivation) {
                        $props.requestType = 'SelfActivate'
                        $props.linkedRoleEligibilityScheduleId = $p.roleEligibilityScheduleId
                        $props.scheduleInfo = @{
                            startDateTime = (Get-Date).ToUniversalTime().ToString("o")
                            expiration    = @{ type = 'AfterDuration'; duration = "PT${hours}H" }
                        }
                    }
                    else {
                        $props.requestType = 'SelfDeactivate'
                        $props.linkedRoleEligibilityScheduleId = $p.linkedRoleEligibilityScheduleId
                    }

                    $reqName = [guid]::NewGuid().ToString()
                    $path    = "$($p.scope)/providers/Microsoft.Authorization/roleAssignmentScheduleRequests/${reqName}?$armApi"
                    $null    = Invoke-AzArm -Method PUT -Path $path -Payload (@{ properties = $props } | ConvertTo-Json -Depth 10)
                }
            }

            Write-Host " OK" -ForegroundColor Green
            $results.Add([PSCustomObject]@{ Type = $item.Type; Role = $item.Name; Status = "Success"; Error = "" })
        }
        catch {
            Write-Host " FAILED" -ForegroundColor Red
            $results.Add([PSCustomObject]@{ Type = $item.Type; Role = $item.Name; Status = "Failed"; Error = $_.Exception.Message })
        }
    }
    #endregion

    #region -- Summary --------------------------------------------------------
    Write-Host "`n-- $modeText Summary --------------------------------------" -ForegroundColor Cyan
    $results | Format-Table -AutoSize Type, Role, Status, Error

    $successCount = @($results | Where-Object { $_.Status -eq "Success" }).Count
    $failCount    = @($results | Where-Object { $_.Status -eq "Failed" }).Count

    $summaryLines = $results | ForEach-Object {
        $icon = if ($_.Status -eq "Success") { "[OK]" } else { "[X]" }
        "$icon [$($_.Type)] $($_.Role) - $($_.Status)"
    }

    $durString = if ($isActivation) { "`nDuration: $hours hour(s)" } else { "" }

    [System.Windows.Forms.MessageBox]::Show(
        (($summaryLines -join "`n") + "$durString`nJustification: $justification"),
        "PIM $modeText Complete  ($successCount success, $failCount failed)",
        [System.Windows.Forms.MessageBoxButtons]::OK,
        [System.Windows.Forms.MessageBoxIcon]::Information
    ) | Out-Null
    #endregion

}
catch {
    Write-Host "`nScript failed: $($_.Exception.Message)" -ForegroundColor Red
}
finally {
    # The SDK sometimes warns "Failed to clear the persisted MSAL token cache ... authority
    # must be in a well-formed URI format" here. It is harmless (the session is still
    # disconnected), so the warning stream is silenced.
    try { Disconnect-MgGraph -ErrorAction SilentlyContinue 3>$null | Out-Null } catch { }
    Write-Host "`nDisconnected from Microsoft Graph. (Azure session left as-is; run Disconnect-AzAccount to sign out.)" -ForegroundColor Gray
}
