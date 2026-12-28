$ErrorActionPreference='Stop'
$repoRoot = Split-Path -Parent $PSScriptRoot
$folder=Join-Path $repoRoot evidence
$local=Import-Csv (Get-ChildItem $folder -Filter *.csv | Sort-Object LastWriteTime -Descending | Select-Object -First 1).FullName
$alerts=Get-Content (Get-ChildItem $folder -Filter *.jsonl | Sort-Object LastWriteTime -Descending | Select-Object -First 1).FullName | ForEach-Object { $_ | ConvertFrom-Json }
$rules=@{Shell='110101'; Script='110102'; Text='110103'; Control='none'}
function ConvertTo-LabHtml($value) { [Net.WebUtility]::HtmlEncode([string]$value) }
foreach ($key in 'Shell','Script','Text','Control') {
    $row=@($local | Where-Object { $_.CommandLine -match "MiniSOC-$key\b" })
    if ($row.Count -ne 1) { throw "Expected one local $key record" }
    $hits=@($alerts | Where-Object { $_.data.win.eventdata.processGuid -eq $row[0].ProcessGuid -and $_.agent.name -eq 'MiniSOC-Win' })
    if ($key -eq 'Control') {
        if ($hits.Count) { throw 'Unexpected control hit' }
        Write-Host 'Control absent from exported custom alerts'
        continue
    }
    if ($hits.Count -ne 1 -or $hits[0].rule.id -ne $rules[$key]) { throw "Check $key matches ($($hits.Count))" }
    $hit=$hits[0]
    $event=$hit.data.win.eventdata
    $details=[ordered]@{
        'Agent'=$hit.agent.name; 'Event time (UTC)'=$event.utcTime; 'Image'=$event.image
        'Command line'=$event.commandLine; 'Parent image'=$event.parentImage
        'Process GUID'=$event.processGuid; 'Local record'=$row[0].Record
        'Wazuh alert ID'=$hit.id
    }
    $html=foreach ($entry in $details.GetEnumerator()) {
        "<tr><th>$($entry.Key)</th><td>$(ConvertTo-LabHtml $entry.Value)</td></tr>"
    }
    $id=$hit.rule.id
    @"
<!doctype html><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>Alert $id</title>
<style>
body{margin:0;background:#081728;color:#f1f6ff;font:20px 'Segoe UI',sans-serif;color-scheme:dark}
header{background:#10273e;border-bottom:1px solid #327178;padding:24px 4%;font-weight:600;letter-spacing:2px}
header:before{content:'';display:inline-block;width:14px;height:14px;margin-right:18px;background:#60ebcd;border-radius:50%;box-shadow:0 0 0 5px #215653}
main{margin:35px 4%} b{color:#60ebcd;font:700 19px Consolas,monospace;letter-spacing:1px} h1{font-size:32px;margin:12px 0 24px}
table{background:#10273e;border-spacing:0;width:100%;border-radius:12px;overflow:hidden}
td,th{border-bottom:1px solid #28485f;padding:14px 20px;text-align:left}th{width:210px;color:#bccde0}
td{font:18px Consolas,monospace;overflow-wrap:anywhere}tr:nth-child(4) td{color:#60ebcd}
tr:hover{background:#173852}footer{margin-top:22px;font-size:16px;color:#bccde0}
@media(max-width:720px){td,th{display:block;width:auto;padding:10px 14px}th{border:none;padding-bottom:0}h1{font-size:25px}}
</style>
<header>MINI SOC &nbsp; / &nbsp; WAZUH ALERT REVIEW</header>
<main><b>RULE $id &nbsp; &middot; &nbsp; LEVEL $($hit.rule.level) &nbsp; &middot; &nbsp; SYSMON EVENT 1</b>
<h1>$(ConvertTo-LabHtml $hit.rule.description)</h1>
<table>$html</table><footer>Local evidence viewer &nbsp; / &nbsp; Manager alerts.json matched to the Windows event log by process GUID</footer></main>
"@ | Set-Content (Join-Path $folder "$id.html") -Encoding utf8
    Write-Host "Verified $id at $($event.utcTime) record $($row[0].Record) alert $($hit.id)"
}
