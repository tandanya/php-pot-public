$ErrorActionPreference = "Stop"

$WorkspaceRoot = "C:\Users\user\workspace"
$RepoRoot      = "C:\Users\user\workspace\honeypot"
$LocalLogsDir  = Join-Path $RepoRoot "logs"
$LocalQuarDir  = Join-Path $RepoRoot "quarantine"
$OutHtml       = Join-Path $WorkspaceRoot "honeypot-dashboard.html"

New-Item -ItemType Directory -Force -Path $LocalLogsDir | Out-Null
New-Item -ItemType Directory -Force -Path $LocalQuarDir | Out-Null

Write-Host "[*] Refreshing attribution rollup, visitor digests, and Dashboard v5.2 on remote host..." -ForegroundColor Cyan
ssh honeypot "python3 /opt/honeypot/logging/pipeline/export_attribution_rollup.py /opt/honeypot/logs /opt/honeypot/parquet /opt/honeypot/logs/attribution_rollup.json && python3 /opt/honeypot/dashboard/build_dashboard.py"
if ($LASTEXITCODE -ne 0) { throw "Remote dashboard build failed." }

Write-Host "[*] Syncing new quarantine artifacts for clickable local inspection..." -ForegroundColor Cyan
$RemoteFilesRaw = ssh honeypot "ls -1 /opt/honeypot/logs/quarantine 2>/dev/null"
if ($LASTEXITCODE -eq 0 -and $RemoteFilesRaw) {
    $MissingFiles = @()
    foreach ($fn in ($RemoteFilesRaw -split "`r?`n")) {
        $cleanFn = $fn.Trim()
        if ($cleanFn -and $cleanFn -match '^[0-9a-fA-F]{64}\.' -and -not (Test-Path (Join-Path $LocalQuarDir $cleanFn))) {
            $MissingFiles += $cleanFn
        }
    }
    if ($MissingFiles.Count -gt 0) {
        Write-Host ("    Downloading {0} new quarantine sample(s) via tar stream..." -f $MissingFiles.Count) -ForegroundColor DarkCyan
        $TmpTar = Join-Path $env:TEMP "agora_quarantine_sync.tgz"
        ($MissingFiles -join "`n") | ssh honeypot "tr -d '\r' | tar -C /opt/honeypot/logs/quarantine -T - -czf /tmp/agora_q_sync.tgz"
        if ($LASTEXITCODE -eq 0) {
            scp honeypot:/tmp/agora_q_sync.tgz $TmpTar
            ssh honeypot "rm -f /tmp/agora_q_sync.tgz"
            python -m tarfile -e $TmpTar $LocalQuarDir
            Remove-Item -Force -ErrorAction SilentlyContinue $TmpTar
        }
    } else {
        Write-Host "    Local quarantine directory already up to date." -ForegroundColor DarkGray
    }
}

Write-Host "[*] Downloading visitor_digests.json & honeypot-dashboard.html..." -ForegroundColor Cyan
scp honeypot:/opt/honeypot/logs/visitor_digests.json (Join-Path $LocalLogsDir "visitor_digests.json")
scp honeypot:/opt/honeypot/logs/honeypot-dashboard.html $OutHtml
Copy-Item -Path $OutHtml -Destination (Join-Path $LocalLogsDir "honeypot-dashboard.html") -Force

Write-Host "[+] Done! Dashboard v5.2 saved to $OutHtml (with trimmed visitor digests & quarantine links)" -ForegroundColor Green
