<#
.SYNOPSIS
  Build and smoke-test the hardened TIRscr Docker stack (Opengrep, Gitleaks, OSV v2, Checkov, WeasyPrint, zero worker egress).
#>
$ErrorActionPreference = "Stop"

Write-Host "==> 1. Building hardened TIRscr Docker stack..." -ForegroundColor Cyan
docker compose up --build -d

Write-Host "==> 2. Waiting for API /health..." -ForegroundColor Cyan
$ok = $false
for ($i = 0; $i -lt 30; $i++) {
    try {
        $resp = Invoke-RestMethod -Uri "http://127.0.0.1:8000/health" -TimeoutSec 3
        if ($resp.status -eq "ok") {
            Write-Host "    API healthy: $($resp | ConvertTo-Json -Compress)" -ForegroundColor Green
            $ok = $true
            break
        }
    } catch {
        Start-Sleep -Seconds 2
    }
}
if (-not $ok) { throw "API did not become healthy in time." }

Write-Host "==> 3. Verifying scanner binaries & WeasyPrint inside worker container..." -ForegroundColor Cyan
docker compose exec -T worker sh -c "opengrep --version && gitleaks version && osv-scanner --version && checkov --version && python -c 'import weasyprint; print(\"WeasyPrint OK:\", weasyprint.__version__)'"

Write-Host "==> 4. Verifying worker network isolation (outbound internet MUST fail)..." -ForegroundColor Cyan
docker compose exec -T worker sh -c "curl -sS --max-time 3 https://example.com >/dev/null 2>&1 && echo EGRESS_LEAK || echo EGRESS_BLOCKED_OK"

Write-Host "==> 5. Checking /api/v1/system/status..." -ForegroundColor Cyan
Invoke-RestMethod -Uri "http://127.0.0.1:8000/api/v1/system/status" | ConvertTo-Json -Depth 5