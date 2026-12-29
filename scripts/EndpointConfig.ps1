function Get-LabAgentConfig {
    $config = Join-Path (Split-Path -Parent $PSScriptRoot) config
    $template = Get-Content "$config/endpoint.xml" -Raw
    $content = $template.Replace('<!-- SYSMON_CHANNEL -->',(Get-Content "$config/channel.xml" -Raw).Trim())
    if (([xml]$content).ossec_config.localfile.Count -ne 4) { throw 'Expected four event channels' }
    return $content
}

function Initialize-LabWatch {
    foreach ($dir in 'C:\ProgramData\MiniSOC','C:\ProgramData\MiniSOC\Watch') {
        if (!(Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Path $dir | Out-Null }
        $item = Get-Item -LiteralPath $dir -Force
        if (!$item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
            throw "Expected an ordinary folder at $dir"
        }
    }
}
