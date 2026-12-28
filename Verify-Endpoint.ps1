#Requires -RunAsAdministrator
$ErrorActionPreference='Stop'
Start-Transcript -Path "$PSScriptRoot\.lab\verify.log"
try {
    $log="${env:ProgramFiles(x86)}\ossec-agent\ossec.log"
    if (!(Get-Content $log -Tail 50 | Select-String 'Connected to the server')) {
        Restart-Service WazuhSvc
        Start-Sleep 18
    }
    Get-Content $log -Tail 14
    & "$PSScriptRoot\Test-Events.ps1"
} finally { Stop-Transcript }
