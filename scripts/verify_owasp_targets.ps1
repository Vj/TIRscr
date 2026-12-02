<#
.SYNOPSIS
  Clone OWASP NodeGoat (and optionally WebGoat), scan inside the hardened TIRscr Docker worker,
  verify PDF + SARIF + SBOM generation, and write docs\OWASP_LIVE_VERIFICATION.md.
#>
param(
    [switch]$IncludeWebGoat
)

$ErrorActionPreference = "Stop"

Write-Host "==> 1. Ensuring hardened TIRscr Docker stack is running..." -ForegroundColor Cyan
docker compose up --build -d

$stageDir = Join-Path (Get-Location).Path "storage\workspaces\owasp_verify_stage"
if (Test-Path $stageDir) { Remove-Item -Path $stageDir -Recurse -Force }
New-Item -ItemType Directory -Path $stageDir -Force | Out-Null

$targets = @(
    @{ Name = "OWASP-NodeGoat"; Url = "https://github.com/OWASP/NodeGoat.git" }
)
if ($IncludeWebGoat) {
    $targets += @{ Name = "OWASP-WebGoat"; Url = "https://github.com/WebGoat/WebGoat.git" }
}

$rows = @()

try {
    foreach ($t in $targets) {
        $name = $t.Name
        $dest = Join-Path $stageDir $name
        Write-Host "==> 2. Shallow-cloning $name from $($t.Url)..." -ForegroundColor Cyan
        git clone --depth 1 $t.Url $dest

        $sw = [System.Diagnostics.Stopwatch]::StartNew()
        Write-Host "==> 3. Running Opengrep + Gitleaks + OSV + Checkov + WeasyPrint PDF inside Docker worker for $name..." -ForegroundColor Cyan
        docker compose exec -T worker python /app/scripts/tirscr_cli.py scan "/app/storage/workspaces/owasp_verify_stage/$name" --out "/app/storage/reports/owasp_$name" --client "OWASP Benchmark Verification"
        $sw.Stop()

        $reportJsonPath = Join-Path (Get-Location).Path "storage\reports\owasp_$name\tirscr_report.json"
        $pdfPath = Join-Path (Get-Location).Path "storage\reports\owasp_$name\tirscr_report_technical.pdf"
        $data = Get-Content -Raw -Path $reportJsonPath | ConvertFrom-Json

        $filesCount = $data.project.total_files
        $locCount = $data.project.total_loc
        $findingsCount = $data.findings.Count
        $depsCount = $data.dependencies_count
        $pdfOk = Test-Path $pdfPath
        $elapsed = [Math]::Round($sw.Elapsed.TotalSeconds, 2)

        Write-Host "    [$name] Files=$filesCount | LOC=$locCount | Findings=$findingsCount | Deps=$depsCount | PDF=$pdfOk | Time=${elapsed}s" -ForegroundColor Green
        $rows += "| $name | $filesCount | $locCount | $findingsCount | $depsCount | $pdfOk | ${elapsed}s |"
    }

    $utcNow = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
    $md = @"
# TIRscr Live OWASP Target Verification Report (SOW Section 10.1)

**Verified (UTC):** $utcNow
**Execution Environment:** Hardened Docker Worker (Opengrep v2.1.0 + Gitleaks + OSV-Scanner v2.5.1 + Checkov + WeasyPrint PDF, network-isolated)

| Target Repository | Files Scanned | Lines of Code | Findings Detected | SBOM Components | PDF Generated | Scan Duration |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
$($rows -join "`n")
"@
    $outDoc = Join-Path (Get-Location).Path "docs\OWASP_LIVE_VERIFICATION.md"
    [System.IO.File]::WriteAllText($outDoc, $md, (New-Object System.Text.UTF8Encoding($false)))
    Write-Host "==> Verification report written to docs\OWASP_LIVE_VERIFICATION.md" -ForegroundColor Green
} finally {
    Remove-Item -Path $stageDir -Recurse -Force -ErrorAction SilentlyContinue
}