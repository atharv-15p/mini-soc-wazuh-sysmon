#Requires -RunAsAdministrator
$ErrorActionPreference = 'Stop'
$repoRoot = Split-Path -Parent $PSScriptRoot
$start = Get-Date
cmd.exe /d /c echo MiniSOC-Shell
powershell.exe -NoProfile -NonInteractive -Command "Write-Output MiniSOC-Script"
'MiniSOC-Text' | findstr.exe /L MiniSOC-Text
cmd.exe /d /c echo MiniSOC-Control
Start-Sleep -Seconds 10
$rows = Get-WinEvent -FilterHashtable @{
    LogName='Microsoft-Windows-Sysmon/Operational'; Id=1; StartTime=$start
} | ForEach-Object {
    $fields = @{}
    foreach ($item in ([xml]$_.ToXml()).Event.EventData.Data) {
        $fields[$item.Name] = $item.InnerText
    }
    if ($fields.CommandLine -match 'MiniSOC-(Shell|Script|Text|Control)\b') {
        [pscustomobject]@{ UTC=$_.TimeCreated.ToUniversalTime().ToString('o')
            Record=$_.RecordId; Image=$fields.Image; CommandLine=$fields.CommandLine
            Parent=$fields.ParentImage; ProcessGuid=$fields.ProcessGuid }
    }
}
$folder = Join-Path $repoRoot 'evidence'
New-Item -ItemType Directory -Force -Path $folder | Out-Null
$rows | Export-Csv (Join-Path $folder "sysmon-$($start.ToString('yyyyMMdd-HHmmss')).csv") -NoTypeInformation
$rows | Format-List
foreach ($marker in 'Shell','Script','Text','Control') {
    if (-not ($rows.CommandLine -match "MiniSOC-$marker\b")) { throw "Missing local event for $marker" }
}
Write-Host 'Local events collected. Check manager alerts separately.'
