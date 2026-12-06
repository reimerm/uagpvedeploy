<#
.SYNOPSIS
    One INI, one command, deploys a UAG instance - mirrors how the
    official uagdeploy.ps1 works for vSphere.

.DESCRIPTION
    Currently supports [Platform] type=proxmox only. An Unraid back end
    is designed but not implemented yet - deploy-uag-libvirt-test.sh, run
    by hand on the Unraid host, is still the way to go there.

    Does NOT modify uagdeploy.psm1 or Get-UagUserData.ps1 - both are used
    exactly as they already exist elsewhere in this project.
    Get-UagUserData.ps1 is invoked as a child pwsh process (not
    dot-sourced) specifically so this script never has to touch its
    internals. All new Proxmox-specific logic lives in the separate
    uagdeploypve.psm1 add-on module next to this script.

.PARAMETER IniFile
    Unified INI: [General] (unchanged UAG payload fields, same as always),
    [Platform] (type=proxmox plus host/node/vmid/templateVmid/storage/...),
    and optionally [Smbios]. [Platform] needs 'templateVmid' pointing at a
    template already built by New-UagPveTemplate.ps1 - this script clones
    it, it does not import the golden QCOW2 itself (that only happens
    once, in that other script).

.PARAMETER ApiToken
    Proxmox API token for [Platform].user (defaults to root@pam) in
    "USER@REALM!TOKENID=SECRET" form, exactly as shown once by the
    Proxmox UI when the token is created (Datacenter -> Permissions ->
    API Tokens - make sure "Privilege Separation" is unchecked, or grant
    the token its own ACLs, or every call gets 403). REQUIRED for
    [Platform] type=proxmox. Can also be set via $env:PVE_API_TOKEN
    instead of passing it here.

    A plain token is enough for routine deployments: this script deploys
    by CLONING a prepared template (see -IniFile above), and clone is a
    normal, ACL-respecting operation - unlike the raw-path import-from
    that building the template itself needs, which is why
    New-UagPveTemplate.ps1 (a separate, one-time script) still asks for a
    real root@pam login instead. Not read from the INI, same "kept out of
    the INI" pattern as RootPwd/AdminPwd.

.EXAMPLE
    pwsh ./uagdeploypve.ps1 -IniFile ./uag-proxmox-01.ini `
        -RootPwd 'M3in!RootPwd' -AdminPwd 'M3in!AdminPwd' `
        -ApiToken 'root@pam!uagdeploy=xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx'

.NOTES
    Second implementation, part of a template+clone design - see
    uagdeploypve.psm1's .NOTES for why.
#>
param(
    [Parameter(Mandatory)] [string]$IniFile,
    [Parameter(Mandatory)] [string]$RootPwd,
    [Parameter(Mandatory)] [string]$AdminPwd,
    [string]$InstanceId,               # defaults to [General].name from the INI if not given
    [string]$Hostname,                 # defaults to [General].name from the INI if not given
    [string]$ApiToken,                 # required for [Platform] type=proxmox (or set $env:PVE_API_TOKEN) - see .PARAMETER ApiToken above
    [switch]$Force,                    # only matters if [Platform].vmid is pinned explicitly and already in use - see uagdeploypve.psm1's New-UagVmOnProxmox
    [string]$WorkDir = (Join-Path ([System.IO.Path]::GetTempPath()) "uag-deploy-$(Get-Date -Format yyyyMMddHHmmss)")
)

$ErrorActionPreference = 'Stop'
$ScriptDir = Split-Path -Parent (Resolve-Path $PSCommandPath)

if (-not (Test-Path $IniFile)) { throw "INI file not found: $IniFile" }

# --- 1. Parse the unified INI ------------------------------------------------
#        Reuses uagdeploy.psm1's own ImportIni unchanged - it's a generic
#        switch-regex parser that picks up any [Section], not one hardcoded
#        to [General], so it already handles the new [Platform]/[Smbios]
#        sections with zero changes needed to that module.
$psm1Path = Join-Path $ScriptDir 'uagdeploy.psm1'
if (-not (Test-Path $psm1Path)) { throw "uagdeploy.psm1 not found next to this script ($ScriptDir)." }
Import-Module $psm1Path -Force
$ini = ImportIni $IniFile

if (-not $ini.Platform) { throw "INI is missing a [Platform] section - see README.md for the schema." }
$platformType = $ini.Platform.type
if (-not $platformType) { throw "[Platform] section is missing 'type' (e.g. type=proxmox)." }
if (-not $ini.General -or -not $ini.General.name) { throw "[General] section is missing 'name'." }

if (-not $InstanceId) { $InstanceId = $ini.General.name }
if (-not $Hostname) { $Hostname = $ini.General.name }

# [Platform].name feeds VM naming / snippet naming in uagdeploypve.psm1;
# default it from [General].name so it doesn't have to be repeated in the INI.
if (-not $ini.Platform.name) { $ini.Platform.name = $ini.General.name }

Write-Host "Deploying '$($ini.General.name)' (platform: $platformType) from $IniFile"

# --- 2. Build the cloud-init payload exactly as today ------------------------
#        Get-UagUserData.ps1 is a standalone script, not a module function -
#        run as a child process (not dot-sourced) so its own logic and file
#        outputs stay completely untouched, identical to running it by hand.
New-Item -ItemType Directory -Path $WorkDir -Force | Out-Null
Write-Host "Working directory: $WorkDir"

$genScript = Join-Path $ScriptDir 'Get-UagUserData.ps1'
if (-not (Test-Path $genScript)) { throw "Get-UagUserData.ps1 not found next to this script ($ScriptDir)." }

$genArgs = @(
    '-IniFile', (Resolve-Path $IniFile).Path,
    '-RootPwd', $RootPwd,
    '-AdminPwd', $AdminPwd,
    '-InstanceId', $InstanceId,
    '-Hostname', $Hostname
)
# Only omit static IP fields (fall back to DHCP) if [General] doesn't
# already specify one - same convention -NoStaticIpFields always had.
if (-not $ini.General.ipMode0) { $genArgs += '-NoStaticIpFields' }

Push-Location $WorkDir
try {
    & pwsh -NoProfile -File $genScript @genArgs
    if ($LASTEXITCODE -ne 0) { throw "Get-UagUserData.ps1 failed (exit $LASTEXITCODE)." }
}
finally {
    Pop-Location
}

$userDataPath = Join-Path $WorkDir 'uag-userdata.wrapped.yaml'
$metaDataPath = Join-Path $WorkDir 'uag-metadata.yaml'
if (-not (Test-Path $userDataPath)) { throw "Expected output not found: $userDataPath" }
if (-not (Test-Path $metaDataPath)) { throw "Expected output not found: $metaDataPath" }

# --- 3. Dispatch to the platform-specific back end ---------------------------
switch ($platformType) {
    'proxmox' {
        $kvmModule = Join-Path $ScriptDir 'uagdeploypve.psm1'
        if (-not (Test-Path $kvmModule)) { throw "uagdeploypve.psm1 not found next to this script ($ScriptDir)." }
        Import-Module $kvmModule -Force

        $token = if ($ApiToken) { $ApiToken } elseif ($env:PVE_API_TOKEN) { $env:PVE_API_TOKEN } else { $null }
        if (-not $token) {
            throw "Proxmox deployment needs -ApiToken (or `$env:PVE_API_TOKEN) - " + `
                "see this script's own .PARAMETER ApiToken help for why a plain token is enough now: " + `
                "Get-Help $PSCommandPath -Full)."
        }
        if (-not $ini.Platform.host) { throw "[Platform] section is missing 'host' (the Proxmox node's address)." }

        $context = New-ProxmoxApiContext -ProxmoxHost $ini.Platform.host -ApiToken $token
        $vmid = New-UagVmOnProxmox -Context $context -Platform $ini.Platform -Smbios $ini.Smbios `
            -UserDataPath $userDataPath -MetaDataPath $metaDataPath -Force:$Force
        Write-Host "`nDeployed as VMID $vmid on $($ini.Platform.host)."
    }
    'unraid' {
        throw "[Platform] type=unraid is designed but not implemented yet - " + `
            "deploy-uag-libvirt-test.sh, run by hand on the Unraid host, is still the way to go there."
    }
    default {
        throw "Unknown [Platform] type '$platformType' - expected 'proxmox' or 'unraid'."
    }
}
