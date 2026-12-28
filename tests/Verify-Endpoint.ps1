#Requires -RunAsAdministrator
$ErrorActionPreference='Stop'
$repoRoot = Split-Path -Parent $PSScriptRoot
Start-Transcript -Path "$repoRoot\.lab\verify.log"
try {
    $log="${env:ProgramFiles(x86)}\ossec-agent\ossec.log"
    if (!(Get-Content $log -Tail 50 | Select-String 'Connected to the server')) {
        Restart-Service WazuhSvc
        Start-Sleep 18
    }
    Get-Content $log -Tail 14
    & "$repoRoot\scripts\Test-Events.ps1"
} finally { Stop-Transcript }
