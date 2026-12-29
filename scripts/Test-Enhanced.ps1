#Requires -RunAsAdministrator
$ErrorActionPreference='Stop'
. "$PSScriptRoot/EndpointConfig.ps1"
Initialize-LabWatch
$id=[guid]::NewGuid().ToString('N')
$file="C:\ProgramData\MiniSOC\Watch\probe-$id.txt"
$start=Get-Date
eventcreate.exe /L APPLICATION /T WARNING /SO MiniSOC /ID 913 /D "Authorized lab validation $id"
if ($LASTEXITCODE) { throw 'Application event failed' }
New-Item -ItemType File -Path $file -Value 'baseline' | Out-Null
try {
    Start-Sleep 8
    Add-Content -LiteralPath $file -Value 'updated'
    Start-Sleep 8
} finally { Remove-Item -LiteralPath $file }
Start-Sleep 4
$app=Get-WinEvent -FilterHashtable @{LogName='Application';Id=913;ProviderName='MiniSOC';StartTime=$start}
$created=Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Sysmon/Operational';Id=11;StartTime=$start}
if (!($app.ToXml() -match $id) -or !($created.ToXml() -match $id)) { throw 'Missing local event' }
Write-Host "Verified Application 913 and Sysmon 11 locally. Look for probe-$id.txt in File Integrity Monitoring."
Write-Host 'Check rule 110107 separately in Discover.'
