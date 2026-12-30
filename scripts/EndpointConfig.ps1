function Get-LabAgentConfig {
    $config = Join-Path (Split-Path -Parent $PSScriptRoot) config
    $template = Get-Content "$config/endpoint.xml" -Raw
    $content = $template.Replace('<!-- SYSMON_CHANNEL -->',(Get-Content "$config/channel.xml" -Raw).Trim())
    $inputs=([xml]$content).ossec_config.localfile
    if (@($inputs | Where-Object log_format -eq 'eventchannel').Count -ne 4 -or
        @($inputs | Where-Object log_format -eq 'json').Count -ne 1) { throw 'Expected four Windows channels and one EVE file' }
    return $content
}

function Initialize-LabWatch {
    foreach ($dir in 'C:\ProgramData\MiniSOC','C:\ProgramData\MiniSOC\Watch','C:\ProgramData\MiniSOC\Network') {
        if (!(Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Path $dir | Out-Null }
        $item = Get-Item -LiteralPath $dir -Force
        if (!$item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
            throw "Expected an ordinary folder at $dir"
        }
    }
    $eve='C:\ProgramData\MiniSOC\Network\eve.json'
    if (!(Test-Path -LiteralPath $eve)) { New-Item -ItemType File -Path $eve | Out-Null }
    $file=Get-Item -LiteralPath $eve -Force
    if ($file.PSIsContainer -or ($file.Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw 'Expected an ordinary EVE file' }
}
