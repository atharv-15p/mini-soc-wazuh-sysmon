#Requires -RunAsAdministrator
[CmdletBinding()]
param([switch]$Restore)
$ErrorActionPreference = 'Stop'
$dir = Join-Path ${env:ProgramFiles(x86)} 'ossec-agent'
$file = Join-Path $dir 'ossec.conf'
$backup = Join-Path $dir 'ossec.conf.before-minisoc-sca'
$off = '<sca><enabled>no</enabled></sca>'
$on = '<sca><enabled>yes</enabled><scan_on_start>yes</scan_on_start><interval>12h</interval></sca>'
foreach ($path in @($dir,$file,$backup)) {
    if ((Test-Path -LiteralPath $path) -and ((Get-Item -LiteralPath $path -Force).Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw 'Unexpected link in configuration path'
    }
}
$bytes = [IO.File]::ReadAllBytes($file)
$utf8 = New-Object Text.UTF8Encoding($false,$true)
$current = $utf8.GetString($bytes)
$xml = [xml]$current.TrimStart([char]0xfeff)
if ($xml.ossec_config.client.enrollment.agent_name -ne 'MiniSOC-Win' -or
    @($xml.SelectNodes('/ossec_config/sca')).Count -ne 1) { throw 'Expected the MiniSOC-Win profile' }
if ($Restore) {
    $original = [IO.File]::ReadAllBytes($backup)
    $prior = $utf8.GetString($original)
    if (!$prior.Contains($off) -or $prior.Replace($off,$on) -cne $current) { throw 'Configuration differs from the backed-up profile' }
    $next = $original
} else {
    if ($current.Contains($on)) { Write-Output 'Assessment already enabled'; return }
    if (!$current.Contains($off)) { throw 'Expected the original disabled assessment block' }
    if (!(Get-ChildItem -LiteralPath "$dir\ruleset\sca" -Filter '*.yml' -File)) { throw 'No bundled assessment policy' }
    if (Test-Path -LiteralPath $backup) {
        if ($utf8.GetString([IO.File]::ReadAllBytes($backup)) -cne $current) { throw 'Prior backup differs from current profile' }
    } else { Copy-Item -LiteralPath $file -Destination $backup }
    $next = $utf8.GetBytes($current.Replace($off,$on))
}
if ((Get-Service WazuhSvc).Status -ne 'Running') { throw 'Start the Wazuh agent first' }
Stop-Service WazuhSvc
try {
    [IO.File]::WriteAllBytes($file,$next)
    Start-Service WazuhSvc
    Start-Sleep -Seconds 8
    if ((Get-Service WazuhSvc).Status -ne 'Running') { throw 'Agent stopped after restart' }
} catch {
    $failure = $_
    [IO.File]::WriteAllBytes($file,$bytes)
    Restart-Service WazuhSvc
    throw $failure
}
Get-Service WazuhSvc
