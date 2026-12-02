$ErrorActionPreference = "Stop"

$RootDir = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $RootDir

$PidFile = Join-Path $RootDir "data\.host_agent.pid"
$TokenFile = Join-Path $RootDir "data\.host_agent.env"

if (Test-Path $PidFile) {
    $OldPidRaw = (Get-Content $PidFile -ErrorAction SilentlyContinue | Select-Object -First 1)
    if ($OldPidRaw -match "^\d+$") {
        $OldProc = Get-Process -Id ([int]$OldPidRaw) -ErrorAction SilentlyContinue
        if ($OldProc) {
            Write-Host "Stopping Host Wi-Fi Discovery + Perimeter Agent (PID $($OldProc.Id))..."
            Stop-Process -Id $OldProc.Id -Force -ErrorAction SilentlyContinue
        }
    }
    Remove-Item $PidFile -Force -ErrorAction SilentlyContinue
}

Remove-Item $TokenFile -Force -ErrorAction SilentlyContinue

Write-Host "Stopping Docker Compose stack..."
docker compose down
