[CmdletBinding()]
param([ValidateSet('Enable','Disable','Status')][string]$Action='Status')
$ErrorActionPreference = 'Stop'
$scriptPath = Join-Path $PSScriptRoot 'response.py'
$startup = [Environment]::GetFolderPath('Startup')
if (!$startup) { throw 'Windows Startup folder unavailable.' }
$link = Join-Path $startup 'Mini SOC Monitor.lnk'
$arguments = '"' + $scriptPath + '" sync --watch --auto --notify high'
$shell = New-Object -ComObject WScript.Shell
$shortcut = $shell.CreateShortcut($link)
if ((Test-Path -LiteralPath $link) -and $shortcut.Arguments -ne $arguments) {
    throw 'An unrelated startup shortcut already uses this name.'
}
switch ($Action) {
    'Enable' {
        $python = (Get-Command pythonw.exe -CommandType Application | Select-Object -First 1).Source
        $shortcut.TargetPath = $python
        $shortcut.Arguments = $arguments
        $shortcut.WorkingDirectory = Split-Path -Parent $PSScriptRoot
        $shortcut.Description = 'Mini SOC local Wazuh triage and Windows notifications'
        $shortcut.Save()
        Start-Process -FilePath $python -ArgumentList $arguments -WindowStyle Hidden
        Start-Sleep -Seconds 4
    }
    'Disable' {
        if (Test-Path -LiteralPath $link) { Remove-Item -LiteralPath $link }
        & python $scriptPath stop
    }
}
Write-Output "Sign-in shortcut present: $(Test-Path -LiteralPath $link)"
& python $scriptPath status
