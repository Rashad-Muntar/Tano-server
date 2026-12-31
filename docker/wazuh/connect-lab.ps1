$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true
$manager = 'tano-wazuh-lab-manager-1'
$network = 'tano-ingestion-webhook'
$root = (Resolve-Path (Join-Path $PSScriptRoot '../..')).Path

$tokenPath = Join-Path $root '.secrets/wazuh-token'
if (-not (Test-Path -LiteralPath $tokenPath -PathType Leaf)) {
    throw 'Create the local Tano webhook secret before connecting Wazuh.'
}

$project = docker inspect --format '{{index .Config.Labels "com.docker.compose.project"}}' $manager
if ($project -ne 'tano-wazuh-lab') {
    throw 'The target container is not the Phase 1 Wazuh lab.'
}

$networks = docker inspect --format '{{range $name, $_ := .NetworkSettings.Networks}}{{println $name}}{{end}}' $manager
if ($networks -notcontains $network) {
    docker network connect $network $manager
}

docker cp (Join-Path $PSScriptRoot 'custom-tano') "${manager}:/tmp/tano-integration"
docker exec $manager install -o root -g wazuh -m 0750 /tmp/tano-integration /var/ossec/integrations/custom-tano
Get-Content -LiteralPath $tokenPath -Raw |
    docker exec -i $manager sh -ec 'umask 027; cat > /var/ossec/etc/tano-webhook-token; chown root:wazuh /var/ossec/etc/tano-webhook-token; chmod 0640 /var/ossec/etc/tano-webhook-token'

$originalConfig = (docker exec $manager cat /var/ossec/etc/ossec.conf) -join "`n"
[xml]$config = $originalConfig
[xml]$snippet = Get-Content -LiteralPath (Join-Path $PSScriptRoot 'tano-integration.xml') -Raw
$previous = $config.SelectSingleNode("/ossec_config/integration[name='custom-tano']")
if ($previous) {
    $null = $config.DocumentElement.RemoveChild($previous)
}
$null = $config.DocumentElement.AppendChild($config.ImportNode($snippet.DocumentElement, $true))

function Write-ManagerConfig([string]$content) {
    $content | docker exec -i $manager sh -ec 'umask 027; cat > /var/ossec/etc/ossec.conf.tano; chown root:wazuh /var/ossec/etc/ossec.conf.tano; chmod 0640 /var/ossec/etc/ossec.conf.tano; mv /var/ossec/etc/ossec.conf.tano /var/ossec/etc/ossec.conf'
}

Write-ManagerConfig $config.OuterXml
try {
    docker exec $manager /var/ossec/bin/wazuh-integratord -t
    docker exec $manager /var/ossec/bin/wazuh-control restart
} catch {
    Write-ManagerConfig $originalConfig
    docker exec $manager /var/ossec/bin/wazuh-control restart
    throw
}
