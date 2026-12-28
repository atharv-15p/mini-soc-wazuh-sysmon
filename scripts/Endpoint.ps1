#Requires -RunAsAdministrator
param([switch]$AcceptSysmonLicense)
$ErrorActionPreference='Stop'
$repoRoot = Split-Path -Parent $PSScriptRoot
Set-Location $repoRoot
if (!$AcceptSysmonLicense) { throw 'Review the Sysinternals license first. See README.md.' }
New-Item -ItemType Directory -Force .lab | Out-Null
Start-Transcript -Path .lab\endpoint.log -Append
try {
    $exe = "$repoRoot\.lab\Sysmon\Sysmon64.exe"
    $msi = "$repoRoot\.lab\agent.msi"
    $agent = "${env:ProgramFiles(x86)}\ossec-agent"
    if ((Get-Service -Name WazuhSvc,Sysmon,Sysmon64 -ErrorAction SilentlyContinue) -or (Test-Path $agent)) {
        throw 'Existing monitoring installation found. No changes made. See README.md.'
    }
    if (!(Test-Path $exe)) {
        Invoke-WebRequest https://download.sysinternals.com/files/Sysmon.zip -OutFile .lab\Sysmon.zip -UseBasicParsing
        Expand-Archive .lab\Sysmon.zip .lab\Sysmon -Force
    }
    if (!(Test-Path $msi)) {
        Invoke-WebRequest https://packages.wazuh.com/4.x/windows/wazuh-agent-4.14.5-1.msi -OutFile $msi -UseBasicParsing
    }
    function Confirm-LabPublisher($path,$publisher) {
        $sig = Get-AuthenticodeSignature $path
        if ($sig.Status -ne 'Valid' -or $sig.SignerCertificate.Subject -notlike $publisher) { throw "Unexpected signature on $path" }
    }
    Confirm-LabPublisher $exe '*O=Microsoft Corporation,*'
    Confirm-LabPublisher $msi '*O="Wazuh, Inc",*'
    & $exe -accepteula -i "$repoRoot\config\sysmon.xml"
    if ($LASTEXITCODE) { throw 'Sysmon setup failed' }
    $install = Start-Process msiexec.exe -ArgumentList "/i ""$msi"" /qn /norestart WAZUH_MANAGER=""127.0.0.1"" WAZUH_AGENT_NAME=""MiniSOC-Win""" -Wait -PassThru -WindowStyle Hidden
    if ($install.ExitCode -ne 0) { throw "MSI returned $($install.ExitCode)" }
    Stop-Service WazuhSvc
    Copy-Item "$agent\ossec.conf" "$agent\ossec.conf.before-mini-soc"
    $channel = Get-Content config\channel.xml -Raw
    $content = @"
<ossec_config>
  <client>
    <server><address>127.0.0.1</address><port>1514</port><protocol>tcp</protocol></server>
    <enrollment><enabled>yes</enabled><manager_address>127.0.0.1</manager_address><agent_name>MiniSOC-Win</agent_name></enrollment>
  </client>
  <syscheck><disabled>yes</disabled></syscheck>
  <rootcheck><disabled>yes</disabled></rootcheck>
  <sca><enabled>no</enabled></sca>
  <wodle name="syscollector"><disabled>yes</disabled></wodle>
  $channel
</ossec_config>
"@
    [void]([xml]$content)
    Set-Content "$agent\ossec.conf" $content -Encoding ascii
    Start-Service WazuhSvc
    Get-Service WazuhSvc,Sysmon64
} finally { Stop-Transcript }
