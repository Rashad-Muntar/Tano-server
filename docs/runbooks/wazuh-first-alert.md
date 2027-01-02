# Wazuh Docker lab and first alert

This Phase 1 lab runs Wazuh Manager 4.14.12 on the same Windows machine as the test agent. The Docker stack publishes only the agent and password-protected enrollment ports on `127.0.0.1`. The manager writes alert JSON to a local Docker volume. Indexing, the dashboard, active response, and general Windows log collection are outside this lab.

## Start the manager

From the repository root, run the following in PowerShell. Start Docker Desktop in Linux containers mode first.

```powershell
Set-Location docker/wazuh
New-Item -ItemType Directory -Path .lab -Force | Out-Null
$passwordPath = Join-Path (Get-Location).Path '.lab/authd.pass'
if (-not (Test-Path -LiteralPath $passwordPath)) {
    $passwordBytes = [byte[]]::new(32)
    [Security.Cryptography.RandomNumberGenerator]::Fill($passwordBytes)
    [IO.File]::WriteAllText($passwordPath, [Convert]::ToHexString($passwordBytes) + [char]10)
}
docker compose config -q
docker compose up -d --build --wait
docker compose ps
```

The generated enrollment password is local, excluded from Git and excluded from the Docker build context. Keep the generated file in place while the lab is running.

## Enroll the Windows agent

Run this once from `docker/wazuh` in an administrator PowerShell. Use only the authorized Windows endpoint. If it already runs a Wazuh agent, stop here and check its owner and purpose before changing its settings.

```powershell
$ErrorActionPreference = 'Stop'
if (Get-Service -Name WazuhSvc -ErrorAction SilentlyContinue) {
    throw 'A Wazuh service is already installed.'
}
$installerPath = Join-Path $env:TEMP 'wazuh-agent-4.14.12-1.msi'
Invoke-WebRequest 'https://packages.wazuh.com/4.x/windows/wazuh-agent-4.14.12-1.msi' -OutFile $installerPath
$signature = Get-AuthenticodeSignature -LiteralPath $installerPath
if ($signature.Status -ne 'Valid' -or $signature.SignerCertificate.Subject -notmatch 'Wazuh, Inc') {
    throw 'The installer signature or publisher could not be verified.'
}
$installer = Start-Process -FilePath msiexec.exe -ArgumentList "/i `"$installerPath`" /qn /norestart" -WindowStyle Hidden -Wait -PassThru
if ($installer.ExitCode -ne 0) {
    throw "Windows Installer returned $($installer.ExitCode). Resolve it before continuing."
}
$agentPath = Join-Path ${env:ProgramFiles(x86)} 'ossec-agent'
Copy-Item -LiteralPath windows-agent.conf -Destination (Join-Path $agentPath 'ossec.conf')
Copy-Item -LiteralPath .lab/authd.pass -Destination (Join-Path $agentPath 'authd.pass')
Start-Service -Name WazuhSvc
```

The agent config subscribes only to the Application log event from `TanoLab` with ID `100`. The manager must list `tano-windows-lab` as active before the test event is sent.

```powershell
docker compose exec -T manager /var/ossec/bin/agent_control -lc
```

## Generate and inspect the alert

Run the following from an administrator PowerShell after enrollment. This writes one benign event to the Windows Application log.

```powershell
eventcreate /L APPLICATION /T INFORMATION /SO TanoLab /ID 100 /D "Tano lab alert contract check"
```

From `docker/wazuh`, wait a few seconds, then inspect the selected alert fields. An empty result means the gate is still pending.

```powershell
docker compose exec -T manager cat /var/ossec/logs/alerts/alerts.json |
    ForEach-Object { $_ | ConvertFrom-Json } |
    Where-Object { $_.rule.id -eq '100100' -and $_.agent.name -eq 'tano-windows-lab' } |
    Select-Object -Last 1 -Property id,timestamp,rule,decoder,@{
        Name = 'agentId'; Expression = { $_.agent.id }
    },@{
        Name = 'event'; Expression = {
            $_.data.win.system | Select-Object providerName,eventID,channel,systemTime
        }
    } |
    ConvertTo-Json -Depth 6
```

Confirm a real alert by matching the agent name, rule ID `100100`, provider `TanoLab`, Application channel, event ID `100`, and the time of the test. Save only a sanitized fixture. Replace local identifiers and omit the host name, IP address, full log, and any credential material.

For a known-good lab, stop the manager with `docker compose stop`. Its named volumes retain enrollment and alert data. Stop the Windows agent with `Stop-Service WazuhSvc` from an administrator PowerShell when it is no longer needed.

[Wazuh 4.14 alert management](https://documentation.wazuh.com/4.14/user-manual/manager/alert-management.html) · [Wazuh external API integration](https://documentation.wazuh.com/4.14/user-manual/manager/integration-with-external-apis.html)
