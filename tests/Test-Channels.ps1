$ErrorActionPreference='Stop'
. "$PSScriptRoot/../scripts/EndpointConfig.ps1"
$sources=([xml](Get-LabAgentConfig)).ossec_config.localfile
$cases=@(
    @('Security',4625,0,'Security', $true),
    @('Security',4624,0,'Security', $false),
    @('Security',4720,0,'Security', $true),
    @('Security',4732,0,'Security', $true),
    @('Application',913,3,'MiniSOC', $true),
    @('Application',913,3,'Other', $false),
    @('Application',1000,2,'Application Error', $true),
    @('Application',1000,4,'Other', $false),
    @('Microsoft-Windows-Windows Defender/Operational',1116,3,'Defender', $true),
    @('Microsoft-Windows-Windows Defender/Operational',1117,4,'Defender', $true),
    @('Microsoft-Windows-Windows Defender/Operational',1000,4,'Defender', $false),
    @('Microsoft-Windows-Sysmon/Operational',1,4,'Sysmon', $true),
    @('Microsoft-Windows-Sysmon/Operational',11,4,'Sysmon', $true),
    @('Microsoft-Windows-Sysmon/Operational',3,4,'Sysmon', $true),
    @('Microsoft-Windows-Sysmon/Operational',22,4,'Sysmon', $true),
    @('Microsoft-Windows-Sysmon/Operational',5,4,'Sysmon', $false)
)
foreach ($case in $cases) {
    $channel,$id,$level,$source,$expected=$case
    $filter=@($sources | Where-Object location -eq $channel)
    if ($filter.Count -ne 1) { throw "Missing or duplicate channel $channel" }
    $sample=[xml]"<Event><System><Provider Name='$source'/><EventID>$id</EventID><Level>$level</Level></System></Event>"
    if ([bool]$sample.SelectSingleNode($filter[0].query) -ne $expected) { throw "Unexpected match for $channel ID $id" }
}
Write-Host "$($cases.Count) synthetic channel selection checks passed."
