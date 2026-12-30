#Requires -Version 7.0
param([switch]$Forward)
$ErrorActionPreference='Stop'
$root=Split-Path -Parent $PSScriptRoot
$compose=@('compose','-p','minisoc-network','-f',"$root/config/network/compose.yml")
if ($Forward) {
    if (!$IsWindows) {throw 'Forwarding requires the Windows agent'}
    $eve='C:\ProgramData\MiniSOC\Network\eve.json'
    if (!(Test-Path -LiteralPath $eve -PathType Leaf)) { throw 'Install the network profile first' }
    . "$PSScriptRoot/EndpointConfig.ps1"
    Initialize-LabWatch
}
docker @compose build sensor
if ($LASTEXITCODE) {throw 'Sensor build failed'}
$lines=docker @compose run --rm -T sensor
if ($LASTEXITCODE) {throw 'Sensor or control test failed. No alerts forwarded.'}
$alerts=foreach ($line in $lines) {
    if (!$line.StartsWith('{')) {continue}
    $a=$line | ConvertFrom-Json
    if ($a.event_type -ne 'alert' -or $a.src_ip -ne '127.0.0.1' -or $a.dest_ip -ne '127.0.0.1' -or
        $a.alert.signature_id -notin 9901401,9901402) {throw 'Unexpected EVE record'}
    $line
}
$seen=$alerts | ForEach-Object { ($_ | ConvertFrom-Json).alert.signature_id } | Sort-Object -Unique
if (($seen -join ',') -ne '9901401,9901402') {throw 'Expected both sensor signatures'}
if ($Forward) {
    Add-Content -LiteralPath $eve -Value $alerts -Encoding utf8NoBOM
    Write-Host 'Appended the alert lines locally. Verify 110110 and 110111 in Discover.'
}
Write-Host 'Suricata saw both positive markers and no control alerts.'
