$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
foreach ($file in Get-ChildItem "$root/scripts/*.ps1","$root/tests/*.ps1") {
    $errors = $null
    [void][System.Management.Automation.Language.Parser]::ParseFile($file.FullName, [ref]$null, [ref]$errors)
    if ($errors.Count) { throw "$($file.Name) failed parsing. $errors" }
}
foreach ($name in 'channel','sysmon','mini_soc','endpoint','legacy/agent','legacy/sysmon') {
    [void]([xml](Get-Content "$root/config/$name.xml" -Raw))
}
$rules = ([xml](Get-Content "$root/config/mini_soc.xml" -Raw)).group.rule
if (($rules.id | Sort-Object) -join ',' -ne (110101..110111 -join ',')) { throw 'Unexpected rule IDs' }
foreach ($rule in $rules) {
    $parents = $rule.if_sid -split ','
    if ([int]$rule.id -le 110103 -and '61603' -notin $parents) { throw "Missing process creation parent on $($rule.id)" }
    if ($rule.id -eq '110101' -and '92052' -notin $parents) { throw 'Shell parent regression' }
}
& "$PSScriptRoot/Check-Rules.ps1"
. "$root/scripts/EndpointConfig.ps1"
$profile=([xml](Get-LabAgentConfig)).ossec_config
foreach ($category in 'network','ports','processes','users','groups','services','browser_extensions') {
    if ($profile.wodle.$category -ne 'no') { throw "Unexpected inventory setting for $category" }
}
if ($profile.syscheck.directories.realtime -ne 'yes' -or $profile.syscheck.directories.report_changes -ne 'no' -or
    $profile.wodle.disabled -ne 'no' -or $profile.wodle.packages -ne 'yes') { throw 'Invalid FIM or inventory settings' }
foreach ($source in $profile.localfile) {
    if ($source.log_format -eq 'json' -and $source.location -eq 'C:\ProgramData\MiniSOC\Network\eve.json') {continue}
    $null=[System.Xml.XPath.XPathExpression]::Compile($source.query)
    if ($source.log_format -ne 'eventchannel') { throw 'Expected eventchannel' }
}
$cases=@(
    @('60109','4720','','','110104'), @('60109','4722','','',''),
    @('60144','4732','S-1-5-32-544','','110105'), @('60144','4732','S-1-5-32-545','',''),
    @('62123','1116','','','110106'), @('62123','1117','','',''),
    @('60601','913','','MiniSOC','110107'), @('60601','913','','Other',''),
    @('60602','913','','MiniSOC','')
)
foreach ($case in $cases) {
    $fields=@{'win.system.eventID'=$case[1];'win.eventdata.targetSid'=$case[2];'win.system.providerName'=$case[3]}
    $ids=foreach ($rule in $rules) {
        if ($case[0] -notin ($rule.if_sid -split ',')) { continue }
        $ok=$true
        foreach ($field in $rule.field) {
            if ($fields[$field.name] -cnotmatch $field.InnerText) { $ok=$false }
        }
        if ($ok) { $rule.id }
    }
    if (($ids -join ',') -ne $case[4]) { throw "Endpoint rule mismatch for $case" }
}
Write-Host '9 endpoint pattern checks and assembled configuration checks passed.'
& "$PSScriptRoot/Test-Channels.ps1"
& "$PSScriptRoot/Test-NetworkRules.ps1"
