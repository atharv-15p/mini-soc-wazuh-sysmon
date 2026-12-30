$ErrorActionPreference='Stop'
$root=Split-Path -Parent $PSScriptRoot
$rules=([xml](Get-Content "$root/config/mini_soc.xml" -Raw)).group.rule
$policy=[xml](Get-Content "$root/config/sysmon.xml" -Raw)
$tcp=$policy.SelectSingleNode('//RuleGroup[@groupRelation="and"]/NetworkConnect[@onmatch="include"]')
if (!$tcp -or $tcp.DestinationIp.InnerText -ne '127.0.0.1' -or $tcp.DestinationPort.InnerText -ne '8443' -or
    $tcp.DestinationIp.condition -ne 'is' -or $tcp.DestinationPort.condition -ne 'is') {
    throw 'Expected a scoped loopback TCP filter'
}
$dns=$policy.SelectNodes('//DnsQuery[@onmatch="include"]/QueryName[@condition="end with"]')
if (($dns.InnerText | Sort-Object) -join ',' -ne '.minisoc.test,.minisoc.test.') { throw 'Check lab DNS suffix filters' }
$cases=@(
    @('61605','127.0.0.1','8443','true','','','110108'),
    @('61605','127.0.0.1','8443','false','','',''),
    @('61605','127.0.0.1','8444','true','','',''),
    @('61605','192.0.2.1','8443','true','','',''),
    @('61650','','','','probe.minisoc.test','','110109'),
    @('61650','','','','CHECK.MINISOC.TEST.','','110109'),
    @('61650','','','','x.minisoc.test.example','',''),
    @('61650','','','','xnotminisoc.test','',''),
    @('86601','','','','','9901401','110110'),
    @('86601','','','','','9901402','110111'),
    @('86601','','','','','99014010',''),
    @('86600','','','','','9901401','')
)
foreach ($case in $cases) {
    $fields=@{'win.eventdata.destinationIp'=$case[1];'win.eventdata.destinationPort'=$case[2]
              'win.eventdata.initiated'=$case[3];'win.eventdata.queryName'=$case[4];'alert.signature_id'=$case[5]}
    $ids=foreach ($rule in $rules) {
        if ($case[0] -notin ($rule.if_sid -split ',')) {continue}
        $match=$true
        foreach ($field in $rule.field) {
            if ($fields[$field.name] -cnotmatch $field.InnerText) { $match=$false }
        }
        if ($match) { $rule.id }
    }
    if (($ids -join ',') -ne $case[6]) {throw "Unexpected network result for $case"}
}
Write-Host "$($cases.Count) network pattern checks passed."
