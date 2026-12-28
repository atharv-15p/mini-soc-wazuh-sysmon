param([ValidateSet('Check','Start','Stop','Status','Rules','Evidence','Theme','StockTheme')]$Action='Check')
$ErrorActionPreference='Stop'
$repoRoot = Split-Path -Parent $PSScriptRoot
function Invoke-LabDocker {
    & docker @args
    if ($LASTEXITCODE) { throw "Docker failed ($LASTEXITCODE). Check Docker Desktop and the output above." }
}
Push-Location $repoRoot
try {
    if (!(Test-Path .lab/wazuh-docker)) {
        git -c core.autocrlf=false clone --branch v4.14.5 --depth 1 https://github.com/wazuh/wazuh-docker.git .lab/wazuh-docker
        if ($LASTEXITCODE) { throw 'Template download failed' }
    }
    Set-Location .lab/wazuh-docker/single-node
    $yaml=Get-Content docker-compose.yml -Raw
    $yaml=$yaml.Replace('443:5601','"127.0.0.1:8443:5601"').Replace('restart: always','restart: unless-stopped')
    $yaml=$yaml -replace '(?m)^      - "(151[45]):','      - "127.0.0.1:$1:'
    $yaml=$yaml -replace '(?m)^      - "(514|55000):.*$',''
    $yaml=$yaml -replace '(?m)^    ports:\s+- "9200:9200"',''
    $styles='/usr/share/wazuh-dashboard/src/core/server/rendering/views/styles.js'
    $enabled=$Action -eq 'Theme' -or ($Action -ne 'StockTheme' -and (Test-Path .navy))
    if ($enabled) {
        if ($Action -in 'Theme','Start') {
            $stock=Invoke-LabDocker run --rm --network none --entrypoint cat wazuh/wazuh-dashboard:4.14.5 $styles
            $template=$stock -join "`n"
            $css=Get-Content (Join-Path $repoRoot config/dashboard.css) -Raw
            if (!$template.Contains(':root {') -or $css.Contains('`') -or $css.Contains('${') -or $css -match '<') {
                throw 'Unexpected dashboard template or CSS. Use StockTheme to revert.'
            }
            $template.Replace(':root {',$css+"`n          :root {") | Set-Content navy-styles.js -Encoding utf8NoBOM
            $settings=Get-Content config/wazuh_dashboard/opensearch_dashboards.yml -Raw
            ($settings.TrimEnd()+"`nuiSettings.overrides.theme:darkMode: true") | Set-Content navy.yml -Encoding utf8NoBOM
        }
        $source='./config/wazuh_dashboard/opensearch_dashboards.yml:'
        $yaml=$yaml.Replace($source,"./navy-styles.js:${styles}:ro`n      - ./navy.yml:")
    }
    Set-Content lab.yml $yaml -Encoding ascii
    $compose=@('compose','-p','minisoc','-f','lab.yml')
    $model=Invoke-LabDocker @compose config --format json | ConvertFrom-Json
    $ports=@($model.services.PSObject.Properties.Value | ForEach-Object { if ($_.ports) { $_.ports } })
    if (($ports.published | Sort-Object) -join ',' -ne '1514,1515,8443' -or
        @($ports | Where-Object host_ip -ne '127.0.0.1').Count) { throw 'Unexpected port bindings' }
    switch ($Action) {
        { $_ -in 'Theme','StockTheme' } {
            Invoke-LabDocker @compose up -d --no-deps --force-recreate wazuh.dashboard
            if ($enabled) { Set-Content .navy 'enabled' } elseif (Test-Path .navy) { Remove-Item -LiteralPath .navy }
            return
        }
        'Check' { Write-Host 'Compose validated. Local ports 1514, 1515, 8443.'; return }
        'Stop' { Invoke-LabDocker @compose stop; return }
        'Status' { Invoke-LabDocker @compose ps; Invoke-LabDocker @compose exec -T wazuh.manager /var/ossec/bin/agent_control -l; return }
        'Evidence' {
            $dir=Join-Path $repoRoot evidence
            New-Item -ItemType Directory -Force $dir | Out-Null
            $lines=Invoke-LabDocker @compose exec -T wazuh.manager tail -n 5000 /var/ossec/logs/alerts/alerts.json
            $hits=foreach ($line in $lines) {
                $a=$line | ConvertFrom-Json
                if ($a.rule.id -in '110101','110102','110103') { $line }
            }
            if (!$hits) { throw 'No lab alerts in last 5000 entries of current log' }
            $hits | Set-Content (Join-Path $dir "alerts-$(Get-Date -Format yyyyMMdd-HHmmss).jsonl") -Encoding utf8
            $hits | ForEach-Object { $_ | ConvertFrom-Json } | Select-Object timestamp,@{n='Rule';e={$_.rule.id}},@{n='Agent';e={$_.agent.name}}
            return
        }
        'Start' {
            Invoke-LabDocker info --format '{{.OSType}}'
            if (!(Test-Path config/wazuh_indexer_ssl_certs/root-ca.pem)) {
                Invoke-LabDocker compose -p minisoc -f generate-indexer-certs.yml run --rm generator
                if (!(Test-Path config/wazuh_indexer_ssl_certs/root-ca.pem)) { throw 'Missing CA' }
            }
            Invoke-LabDocker @compose up -d
            Start-Sleep 25
        }
    }
    $src=Join-Path $repoRoot config/mini_soc.xml
    Invoke-LabDocker @compose cp $src wazuh.manager:/tmp/mini_soc.xml
    Invoke-LabDocker @compose exec -T -u root wazuh.manager sh -ec 'cd /var/ossec/etc/rules; if test -f mini_soc.xml; then cp -p mini_soc.xml /tmp/previous.xml; else rm -f /tmp/previous.xml; fi; install -m 640 -o root -g wazuh /tmp/mini_soc.xml mini_soc.xml; if ! /var/ossec/bin/wazuh-analysisd -t; then rm -f mini_soc.xml; if test -f /tmp/previous.xml; then cp -p /tmp/previous.xml mini_soc.xml; fi; exit 1; fi'
    Invoke-LabDocker @compose restart wazuh.manager
    Write-Host 'Allow several minutes for https://127.0.0.1:8443'
} finally { Pop-Location }
