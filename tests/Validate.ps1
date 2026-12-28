$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
foreach ($file in Get-ChildItem "$root/scripts/*.ps1","$root/tests/*.ps1") {
    $errors = $null
    [void][System.Management.Automation.Language.Parser]::ParseFile($file.FullName, [ref]$null, [ref]$errors)
    if ($errors.Count) { throw "$($file.Name) failed parsing. $errors" }
}
foreach ($name in 'channel','sysmon','mini_soc') {
    [void]([xml](Get-Content "$root/config/$name.xml" -Raw))
}
$rules = ([xml](Get-Content "$root/config/mini_soc.xml" -Raw)).group.rule
if (($rules.id | Sort-Object) -join ',' -ne '110101,110102,110103') { throw 'Unexpected rule IDs' }
foreach ($rule in $rules) {
    $parents = $rule.if_sid -split ','
    if ('61603' -notin $parents) { throw "Missing process creation parent on $($rule.id)" }
    if ($rule.id -eq '110101' -and '92052' -notin $parents) { throw 'Shell parent regression' }
}
& "$PSScriptRoot/Check-Rules.ps1"
