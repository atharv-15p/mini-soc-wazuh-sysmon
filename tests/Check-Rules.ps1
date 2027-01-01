$ErrorActionPreference='Stop'
$repoRoot = Split-Path -Parent $PSScriptRoot
$rules=([xml](Get-Content "$repoRoot/config/mini_soc.xml" -Raw)).group.rule
$cases=@(
    @('cmd.exe','/d /c echo MiniSOC-Shell','110101'),
    @('powershell.exe','-Command "Write-Output MiniSOC-Script"','110102'),
    @('powershell.exe','-Command \\"Write-Output MiniSOC-Script\\"','110102'),
    @('pwsh.exe','powershell -Command "Write-Output MiniSOC-Script"; Write-Output done',''),
    @('pwsh.exe','Write-Output MiniSOC-ScriptExtra',''),
    @('findstr.exe','/L MiniSOC-Text','110103'),
    @('cmd.exe','/d /c echo MiniSOC-Control',''),
    @('cmd.exe','/c echo MiniSOC-ShellExtra',''),
    @('other.exe','/L MiniSOC-Text',''),
    @('pwsh.exe','Write-Output example','')
)
foreach ($case in $cases) {
    $fields=@{'win.eventdata.image'="C:\Windows\System32\$($case[0])";'win.eventdata.commandLine'=$case[1]}
    $ids=foreach ($rule in $rules) {
        if ('61603' -notin ($rule.if_sid -split ',')) { continue }
        $matchesAll=$true
        foreach ($field in $rule.field) {
            if ($fields[$field.name] -cnotmatch $field.InnerText) { $matchesAll=$false }
        }
        if ($matchesAll) { $rule.id }
    }
    if (($ids -join ',') -ne $case[2]) { throw "Wrong rule for $case" }
}
Write-Host "$($cases.Count) static pattern checks passed using .NET regex. Live manager validation is separate."
