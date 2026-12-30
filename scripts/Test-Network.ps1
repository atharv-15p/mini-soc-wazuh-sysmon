#Requires -RunAsAdministrator
#Requires -Version 7.0
$ErrorActionPreference='Stop'
$start=Get-Date
$name="check-$([guid]::NewGuid().ToString('N')).minisoc.test"
$tcp=[Net.Sockets.TcpClient]::new()
try {
    $tcp.Connect('127.0.0.1',8443)
    Start-Sleep 2
} finally { $tcp.Dispose() }
try { [void][Net.Dns]::GetHostAddresses("$name.") }
catch [Net.Sockets.SocketException] { Write-Host 'The reserved test name did not resolve. This is expected.' }
Start-Sleep 12
$rows=Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Sysmon/Operational'; Id=3,22; StartTime=$start} | ForEach-Object {
    $fields=@{}
    foreach ($item in ([xml]$_.ToXml()).Event.EventData.Data) {$fields[$item.Name]=$item.InnerText}
    if ($fields.ProcessId -eq $PID -and (($_.Id -eq 3 -and $fields.DestinationIp -eq '127.0.0.1' -and $fields.DestinationPort -eq '8443' -and $fields.Initiated -eq 'true') -or
        ($_.Id -eq 22 -and $fields.QueryName.TrimEnd('.') -eq $name))) {
        [pscustomobject]@{Event=$_.Id;Record=$_.RecordId;Time=$_.TimeCreated}
    }
}
$rows | Format-Table
if (3 -notin $rows.Event -or 22 -notin $rows.Event) {throw 'Expected both Sysmon events. Check the profile and DNS client.'}
Write-Host 'Local Sysmon checks passed. Verify rules 110108 and 110109 in Discover.'
