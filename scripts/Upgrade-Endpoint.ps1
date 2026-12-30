#Requires -RunAsAdministrator
#Requires -Version 7.0
param([switch]$Restore,[ValidateSet('1.3','1.2')]$From='1.3')
$ErrorActionPreference='Stop'
. "$PSScriptRoot/EndpointConfig.ps1"
$root=Split-Path -Parent $PSScriptRoot
$agent="${env:ProgramFiles(x86)}\ossec-agent"
$file="$agent\ossec.conf"
$backup="$agent\ossec.conf.before-v140-from-$From"
$sysmon=(Get-CimInstance Win32_Service -Filter "Name='Sysmon64'").PathName
$exe=[regex]::Match($sysmon,'(?i)^"?([^"]+?Sysmon64\.exe)"?(?:\s|$)').Groups[1].Value
if (!$exe -or !(Test-Path $exe)) { throw 'Expected the existing Sysmon64 lab service' }
$signature=Get-AuthenticodeSignature $exe
if ($signature.Status -ne 'Valid' -or $signature.SignerCertificate.Subject -notlike '*O=Microsoft Corporation,*') {
    throw 'Unexpected Sysmon publisher'
}
$old="$root/config/legacy/sysmon.xml"
$new="$root/config/sysmon.xml"
$current=([xml](Get-Content $file -Raw)).OuterXml
$legacy=([xml](Get-Content "$root/config/legacy/agent.xml" -Raw)).OuterXml
if ($From -eq '1.3') {
    $old="$root/config/legacy/sysmon-v130.xml"
    $previous=Get-Content "$root/config/legacy/endpoint-v130.xml" -Raw
    $channel=(Get-Content "$root/config/legacy/channel-v130.xml" -Raw).Trim()
    $legacy=([xml]$previous.Replace('<!-- SYSMON_CHANNEL -->',$channel)).OuterXml
}
$next=Get-LabAgentConfig
$enhanced=([xml]$next).OuterXml
if ($Restore) {
    if ($current -ne $enhanced -or ([xml](Get-Content $backup -Raw)).OuterXml -ne $legacy) {
        throw 'Restore requires the unmodified upgraded profile and original lab backup'
    }
    $old,$new=$new,$old
} else {
    if ($current -ne $legacy) { throw "Expected the unchanged v$From MiniSOC-Win configuration. No changes made." }
    Initialize-LabWatch
    if (Test-Path $backup) {
        if (([xml](Get-Content $backup -Raw)).OuterXml -ne $legacy) { throw 'Unexpected prior backup' }
    } else { Copy-Item $file $backup }
}
$snapshot="$agent\ossec.conf.mini-soc-$(Get-Date -Format yyyyMMddHHmmssfff)"
Copy-Item $file $snapshot
try {
    & $exe -c $new
    if ($LASTEXITCODE) { throw 'Sysmon rejected the profile' }
    Stop-Service WazuhSvc
    if ($Restore) { Copy-Item $backup $file -Force } else { Set-Content $file $next -Encoding ascii }
    Start-Service WazuhSvc
    Start-Sleep 8
    if ((Get-Service WazuhSvc).Status -ne 'Running') { throw 'Agent did not stay running' }
    Get-Service WazuhSvc,Sysmon64
} catch {
    $failure=$_
    Copy-Item $snapshot $file -Force
    & $exe -c $old
    Restart-Service WazuhSvc
    throw $failure
}
