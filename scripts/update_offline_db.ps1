$ErrorActionPreference = "Stop"
$timestamp = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
New-Item -ItemType Directory -Path "db_cache\osv" -Force | Out-Null

$meta = @{
    schema_version           = "1.0"
    osv_db_version           = "osv-offline-$timestamp"
    osv_db_updated_at        = $timestamp
    semgrep_rules_version    = "staarken-1.0.0"
    semgrep_rules_updated_at = $timestamp
    gitleaks_rules_version   = "staarken-1.0.0"
    notes                    = "Updated via scripts/update_offline_db.ps1"
} | ConvertTo-Json -Depth 4

$utf8NoBom = New-Object System.Text.UTF8Encoding($false)
[System.IO.File]::WriteAllText((Join-Path (Get-Location).Path "db_cache\metadata.json"), $meta, $utf8NoBom)
Write-Host "==> Updated db_cache\metadata.json ($timestamp)" -ForegroundColor Green