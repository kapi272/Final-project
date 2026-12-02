$ErrorActionPreference = "Stop"

$RootDir = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $RootDir

New-Item -ItemType Directory -Force -Path "data", "honeypot\logs" | Out-Null

$PidFile = Join-Path $RootDir "data\.host_agent.pid"
$TokenFile = Join-Path $RootDir "data\.host_agent.env"
$LogFile = Join-Path $RootDir "data\host_agent.log"
$ErrLogFile = Join-Path $RootDir "data\host_agent.err.log"

# Pick available Python interpreter cleanly
$PythonCmd = $null
foreach ($cand in @("python", "python3", "py")) {
    if (Get-Command $cand -ErrorAction SilentlyContinue) {
        $PythonCmd = $cand
        break
    }
}

# Stop any prior host agent process cleanly
if (Test-Path $PidFile) {
    $OldPidRaw = (Get-Content $PidFile -ErrorAction SilentlyContinue | Select-Object -First 1)
    if ($OldPidRaw -match "^\d+$") {
        $OldProc = Get-Process -Id ([int]$OldPidRaw) -ErrorAction SilentlyContinue
        if ($OldProc) {
            Stop-Process -Id $OldProc.Id -Force -ErrorAction SilentlyContinue
            Start-Sleep -Milliseconds 400
        }
    }
    Remove-Item $PidFile -Force -ErrorAction SilentlyContinue
}

# Generate per-boot shared secret token
$RngBytes = New-Object byte[] 24
[System.Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($RngBytes)
$HostAgentToken = [Convert]::ToBase64String($RngBytes).Replace("+", "-").Replace("/", "_").TrimEnd("=")

$env:HOST_AGENT_TOKEN = $HostAgentToken
$env:HOST_DISCOVERY_AGENT_URL = "http://host.docker.internal:8051"
$env:HOST_CONTROLLER_URL = "http://127.0.0.1:8050"
$env:HOST_PERIMETER_ENABLED = "true"
$env:COWRIE_SSH_PUBLISH = "127.0.0.1:12222:12222"
$env:COWRIE_TELNET_PUBLISH = "127.0.0.1:12223:12223"
$env:MQTT_BROKER_PUBLISH = "127.0.0.1:11883:1883"

@"
HOST_AGENT_TOKEN=$HostAgentToken
HOST_DISCOVERY_AGENT_URL=$($env:HOST_DISCOVERY_AGENT_URL)
HOST_PERIMETER_ENABLED=true
COWRIE_SSH_PUBLISH=$($env:COWRIE_SSH_PUBLISH)
COWRIE_TELNET_PUBLISH=$($env:COWRIE_TELNET_PUBLISH)
MQTT_BROKER_PUBLISH=$($env:MQTT_BROKER_PUBLISH)
"@ | Set-Content -Path $TokenFile -Encoding ASCII

Write-Host "[1/3] Generating host-agent session token & starting 7-container SOC stack..." -ForegroundColor Cyan
docker compose up -d

if ($PythonCmd) {
    Write-Host "[2/3] Starting Host Wi-Fi Discovery + Perimeter Gatekeeper (8051, 2222, 2223, 1883, 8088, 8554)..." -ForegroundColor Cyan
    $AgentProc = Start-Process -FilePath $PythonCmd `
        -ArgumentList "`"$RootDir\scripts\host_discovery_agent.py`"" `
        -WorkingDirectory $RootDir `
        -RedirectStandardOutput $LogFile `
        -RedirectStandardError $ErrLogFile `
        -WindowStyle Hidden `
        -PassThru
    Set-Content -Path $PidFile -Value $AgentProc.Id -Encoding ASCII
    Start-Sleep -Seconds 1

    if (-not $AgentProc.HasExited) {
        Write-Host "      Host Agent + Perimeter Gatekeeper running (PID $($AgentProc.Id))" -ForegroundColor Green
        Write-Host "[3/3] Checking detected host LAN network..." -ForegroundColor Cyan
        & $PythonCmd -c "from scripts.host_discovery_agent import detect_host_network_context; ctx = detect_host_network_context(); print('      Active Interface :', ctx.get('interface')); print('      Host LAN IP      :', ctx.get('host_ip') or 'N/A'); print('      Auto Subnet      :', ctx.get('default_subnet'))"
    } else {
        Write-Warning "Host Agent exited early (check $LogFile and $ErrLogFile). Containers remain active."
    }
} else {
    Write-Warning "Python 3 not found in PATH. Skipping Host Perimeter Agent; Docker containers are running."
}

Write-Host ""
Write-Host "SOC Dashboard Ready: http://localhost:8050" -ForegroundColor Green
