<#
.SYNOPSIS
  Encrypted backup & verified restore for TIRscr database, evidence, reports, and rules (SOW Section 7).
.DESCRIPTION
  Uses PBKDF2-HMAC-SHA256 (200,000 iterations) + AES-256-CBC + Encrypt-then-MAC (HMAC-SHA256)
  via native .NET cryptography (zero external dependencies, fully offline).
.EXAMPLE
  powershell -File scripts\backup_restore.ps1 -Action backup -Passphrase "StrongBackupSecret!2026" -BackupFile backups\tirscr_backup.enc
  powershell -File scripts\backup_restore.ps1 -Action restore -Passphrase "StrongBackupSecret!2026" -BackupFile backups\tirscr_backup.enc -RestoreDir restored_test
#>
param(
    [Parameter(Mandatory = $true)][ValidateSet("backup", "restore")][string]$Action,
    [Parameter(Mandatory = $true)][string]$Passphrase,
    [Parameter(Mandatory = $true)][string]$BackupFile,
    [string]$SourceRoot = (Get-Location).Path,
    [string]$RestoreDir = ""
)

$ErrorActionPreference = "Stop"
Add-Type -AssemblyName System.IO.Compression.FileSystem

if ($Passphrase.Length -lt 12) {
    throw "Backup passphrase must be at least 12 characters."
}

function Derive-Keys {
    param([string]$Secret, [byte[]]$Salt)
    $kdf = New-Object System.Security.Cryptography.Rfc2898DeriveBytes(
        $Secret,
        $Salt,
        200000,
        [System.Security.Cryptography.HashAlgorithmName]::SHA256
    )
    $encKey = $kdf.GetBytes(32)
    $macKey = $kdf.GetBytes(32)
    $kdf.Dispose()
    return @{ EncKey = $encKey; MacKey = $macKey }
}

function Protect-FileAesHmac {
    param([string]$InputZip, [string]$OutputEnc, [string]$Secret)
    $plain = [System.IO.File]::ReadAllBytes($InputZip)
    $salt = New-Object byte[] 16
    $iv = New-Object byte[] 16
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    $rng.GetBytes($salt)
    $rng.GetBytes($iv)
    $rng.Dispose()

    $keys = Derive-Keys -Secret $Secret -Salt $salt
    $aes = [System.Security.Cryptography.Aes]::Create()
    $aes.KeySize = 256
    $aes.Mode = [System.Security.Cryptography.CipherMode]::CBC
    $aes.Padding = [System.Security.Cryptography.PaddingMode]::PKCS7
    $aes.Key = $keys.EncKey
    $aes.IV = $iv

    $ms = New-Object System.IO.MemoryStream
    $cs = New-Object System.Security.Cryptography.CryptoStream($ms, $aes.CreateEncryptor(), [System.Security.Cryptography.CryptoStreamMode]::Write)
    $cs.Write($plain, 0, $plain.Length)
    $cs.FlushFinalBlock()
    $cipher = $ms.ToArray()
    $cs.Dispose()
    $ms.Dispose()
    $aes.Dispose()

    $magic = [System.Text.Encoding]::ASCII.GetBytes("TIRS")
    $payload = New-Object byte[] ($magic.Length + $salt.Length + $iv.Length + $cipher.Length)
    [Array]::Copy($magic, 0, $payload, 0, 4)
    [Array]::Copy($salt, 0, $payload, 4, 16)
    [Array]::Copy($iv, 0, $payload, 20, 16)
    [Array]::Copy($cipher, 0, $payload, 36, $cipher.Length)

    $hmac = New-Object System.Security.Cryptography.HMACSHA256(,$keys.MacKey)
    $tag = $hmac.ComputeHash($payload)
    $hmac.Dispose()

    $outDir = Split-Path -Parent ([System.IO.Path]::GetFullPath($OutputEnc))
    if ($outDir -and -not (Test-Path $outDir)) { New-Item -ItemType Directory -Path $outDir -Force | Out-Null }

    $final = New-Object byte[] ($payload.Length + $tag.Length)
    [Array]::Copy($payload, 0, $final, 0, $payload.Length)
    [Array]::Copy($tag, 0, $final, $payload.Length, 32)
    [System.IO.File]::WriteAllBytes($OutputEnc, $final)
}

function Unprotect-FileAesHmac {
    param([string]$InputEnc, [string]$OutputZip, [string]$Secret)
    $all = [System.IO.File]::ReadAllBytes($InputEnc)
    if ($all.Length -lt 69) { throw "Encrypted backup file is truncated or corrupt." }

    $payloadLen = $all.Length - 32
    $payload = New-Object byte[] $payloadLen
    $tag = New-Object byte[] 32
    [Array]::Copy($all, 0, $payload, 0, $payloadLen)
    [Array]::Copy($all, $payloadLen, $tag, 0, 32)

    $magic = [System.Text.Encoding]::ASCII.GetString($payload, 0, 4)
    if ($magic -ne "TIRS") { throw "Invalid backup header." }

    $salt = New-Object byte[] 16
    $iv = New-Object byte[] 16
    [Array]::Copy($payload, 4, $salt, 0, 16)
    [Array]::Copy($payload, 20, $iv, 0, 16)

    $keys = Derive-Keys -Secret $Secret -Salt $salt
    $hmac = New-Object System.Security.Cryptography.HMACSHA256(,$keys.MacKey)
    $expectedTag = $hmac.ComputeHash($payload)
    $hmac.Dispose()

    # Constant-time tag check
    $diff = 0
    for ($i = 0; $i -lt 32; $i++) { $diff = $diff -bor ($tag[$i] -bxor $expectedTag[$i]) }
    if ($diff -ne 0) { throw "Backup authentication failed: wrong passphrase or tampered file." }

    $cipherLen = $payloadLen - 36
    $cipher = New-Object byte[] $cipherLen
    [Array]::Copy($payload, 36, $cipher, 0, $cipherLen)

    $aes = [System.Security.Cryptography.Aes]::Create()
    $aes.KeySize = 256
    $aes.Mode = [System.Security.Cryptography.CipherMode]::CBC
    $aes.Padding = [System.Security.Cryptography.PaddingMode]::PKCS7
    $aes.Key = $keys.EncKey
    $aes.IV = $iv

    $ms = New-Object System.IO.MemoryStream
    $cs = New-Object System.Security.Cryptography.CryptoStream($ms, $aes.CreateDecryptor(), [System.Security.Cryptography.CryptoStreamMode]::Write)
    $cs.Write($cipher, 0, $cipher.Length)
    $cs.FlushFinalBlock()
    $plain = $ms.ToArray()
    $cs.Dispose()
    $ms.Dispose()
    $aes.Dispose()

    [System.IO.File]::WriteAllBytes($OutputZip, $plain)
}

if ($Action -eq "backup") {
    $stage = Join-Path ([System.IO.Path]::GetTempPath()) ("tirscr_bk_" + [Guid]::NewGuid().ToString("N"))
    $tmpZip = "$stage.zip"
    New-Item -ItemType Directory -Path $stage -Force | Out-Null
    try {
        $items = @("tirscr_local.db", "rules\staarken", "storage\evidence", "storage\reports", "db_cache\metadata.json")
        foreach ($rel in $items) {
            $srcPath = Join-Path $SourceRoot $rel
            if (Test-Path $srcPath) {
                $dstPath = Join-Path $stage $rel
                $dstParent = Split-Path -Parent $dstPath
                if (-not (Test-Path $dstParent)) { New-Item -ItemType Directory -Path $dstParent -Force | Out-Null }
                Copy-Item -Path $srcPath -Destination $dstPath -Recurse -Force
            }
        }
        [System.IO.Compression.ZipFile]::CreateFromDirectory($stage, $tmpZip)
        Protect-FileAesHmac -InputZip $tmpZip -OutputEnc $BackupFile -Secret $Passphrase
        Write-Host "==> Encrypted backup written to $BackupFile" -ForegroundColor Green
    } finally {
        Remove-Item -Path $stage -Recurse -Force -ErrorAction SilentlyContinue
        Remove-Item -Path $tmpZip -Force -ErrorAction SilentlyContinue
    }
} else {
    if (-not $RestoreDir) { throw "-RestoreDir is required for restore action." }
    $tmpZip = Join-Path ([System.IO.Path]::GetTempPath()) ("tirscr_rst_" + [Guid]::NewGuid().ToString("N") + ".zip")
    try {
        Unprotect-FileAesHmac -InputEnc $BackupFile -OutputZip $tmpZip -Secret $Passphrase
        if (Test-Path $RestoreDir) { Remove-Item -Path $RestoreDir -Recurse -Force }
        New-Item -ItemType Directory -Path $RestoreDir -Force | Out-Null
        [System.IO.Compression.ZipFile]::ExtractToDirectory($tmpZip, $RestoreDir)
        Write-Host "==> Verified & restored backup into $RestoreDir" -ForegroundColor Green
    } finally {
        Remove-Item -Path $tmpZip -Force -ErrorAction SilentlyContinue
    }
}