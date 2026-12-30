#Requires -Version 7.0
param([switch]$Demo)
$ErrorActionPreference='Stop'
$root=Split-Path -Parent $PSScriptRoot
$labels=[ordered]@{'110108'='Sysmon / TCP 8443';'110109'='Sysmon / DNS';'110110'='Suricata / HTTP';'110111'='Suricata / DNS'}
$counts=@{}
foreach($key in $labels.Keys) { $counts[$key]=0 }
if ($Demo) {
    foreach ($key in '110108','110109','110108','110110','110111') { $counts[$key]++ }
    $caption='SYNTHETIC EXAMPLE / NO LIVE DATA'
    $file='network-demo.html'
} else {
    $lines=docker exec minisoc-wazuh.manager-1 tail -n 5000 /var/ossec/logs/alerts/alerts.json
    if ($LASTEXITCODE) { throw 'Cannot read the local Wazuh manager log' }
    foreach ($line in $lines) {
        if (!$line.Contains('mini_network')) {continue}
        $alert=$line | ConvertFrom-Json
        $key=[string]$alert.rule.id
        if ($alert.agent.name -eq 'MiniSOC-Win' -and $labels.Contains($key)) { $counts[$key]++ }
    }
    $caption="MINISOC-WIN / CURRENT LOG / LAST $(@($lines).Count) RECORDS"
    $file='network.html'
}
$max=[Math]::Max(1,[int]($counts.Values | Measure-Object -Maximum).Maximum)
$rows=foreach ($key in $labels.Keys) {
    $width=[int](100*$counts[$key]/$max)
    "<section><small>$key</small><span>$($labels[$key])</span><div><i style='width:$width%'></i></div><strong>$($counts[$key])</strong></section>"
}
$dir=Join-Path $root evidence
New-Item -ItemType Directory -Force $dir | Out-Null
$path=Join-Path $dir $file
@"
<!doctype html><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Mini SOC / Network alerts</title>
<style>
body{background:#081728;color:#f1f6ff;font:18px 'Segoe UI',sans-serif;margin:6% auto;max-width:940px;padding:0 5%}
small,b{color:#60ebcd;font:600 16px Consolas,monospace;letter-spacing:1px}
main{background:#10273e;border-radius:14px;padding:10px 25px}p{color:#bccde0}
section{display:grid;grid-template-columns:84px 180px 1fr 48px;gap:12px;align-items:center;padding:26px 0}
section+section{border-top:1px solid #30516a}div,i{display:block;background:#173852;height:14px;border-radius:10px}
i{background:#60ebcd}strong{text-align:right}section:nth-child(n+3) i{background:#74bfff}
@media(max-width:620px){section{grid-template-columns:1fr 2fr}div{grid-column:1/2}}
</style>
<b>MINI SOC &nbsp; / &nbsp; $caption</b><h1>Network alerts</h1>
<main>$rows</main>
<p>Generated $([DateTime]::UtcNow.ToString('u')). Bars compare alert counts in this snapshot. Zero can also mean missing telemetry.</p>
"@ | Set-Content $path -Encoding utf8
Write-Host "Report saved to $path"
