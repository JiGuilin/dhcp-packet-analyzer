# Builds and packages a local release, mirroring .github/workflows/release.yml:
#   test -> release build -> NSIS installer -> portable zip -> source zip
#   -> SHA256SUMS.txt -> winget manifests
#
# Usage:
#   .\scripts\build.ps1
#   .\scripts\build.ps1 -SkipTests -SkipWinget
#   .\scripts\build.ps1 -OutDir dist
#
# Notes:
#   - Version defaults to Cargo.toml and must match it when passed explicitly.
#   - Code signing is CI-only (SignPath); local artifacts stay unsigned.
#   - The source zip is `git archive HEAD`, so it does NOT include uncommitted changes.

[CmdletBinding()]
param(
    [string]$Version = "",
    [string]$OutDir = "",
    [switch]$SkipTests,
    [switch]$SkipInstaller,
    [switch]$SkipPortable,
    [switch]$SkipSource,
    [switch]$SkipChecksums,
    [switch]$SkipWinget
)

$ErrorActionPreference = "Stop"
Set-StrictMode -Version Latest

$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
Push-Location $RepoRoot
try {
    if (-not $OutDir) { $OutDir = $RepoRoot }
    if (-not (Test-Path $OutDir)) { New-Item -ItemType Directory -Force $OutDir | Out-Null }
    $OutDir = (Resolve-Path $OutDir).Path

    # --- resolve version -----------------------------------------------------
    $cargoVersion = (Select-String -Path "Cargo.toml" -Pattern '^version = "(.+)"' | Select-Object -First 1).Matches.Groups[1].Value
    if (-not $cargoVersion) { throw "Cannot read version from Cargo.toml" }
    if ($Version) {
        if ($Version -ne $cargoVersion) {
            throw "Version $Version does not match Cargo.toml version $cargoVersion"
        }
    } else {
        $Version = $cargoVersion
    }

    Write-Host "==> Version: $Version"
    Write-Host "==> Output:  $OutDir"

    # --- locate tools --------------------------------------------------------
    function Resolve-Tool {
        param([string]$Name, [string[]]$Candidates)
        $cmd = Get-Command $Name -ErrorAction SilentlyContinue
        if ($cmd) { return $cmd.Source }
        foreach ($candidate in $Candidates) {
            if ($candidate -and (Test-Path $candidate)) { return $candidate }
        }
        return $null
    }

    $cargo = Resolve-Tool "cargo" @(
        (Join-Path $env:USERPROFILE ".cargo\bin\cargo.exe")
    )
    if (-not $cargo) {
        throw "cargo not found. Install Rust from https://rustup.rs or add %USERPROFILE%\.cargo\bin to PATH."
    }
    $cargoDir = Split-Path $cargo
    if (($env:PATH -split ';') -notcontains $cargoDir) { $env:PATH = "$cargoDir;$env:PATH" }
    Write-Host "==> cargo:   $cargo"

    # --- test ----------------------------------------------------------------
    if (-not $SkipTests) {
        Write-Host "==> cargo test --locked"
        & $cargo test --locked
        if ($LASTEXITCODE -ne 0) { throw "cargo test failed with exit code $LASTEXITCODE" }
    }

    # --- release build -------------------------------------------------------
    Write-Host "==> cargo build --release --locked"
    & $cargo build --release --locked
    if ($LASTEXITCODE -ne 0) { throw "cargo build failed with exit code $LASTEXITCODE" }
    $exe = Join-Path $RepoRoot "target\release\dhcp-lens.exe"
    if (-not (Test-Path $exe)) { throw "Release binary not found: $exe" }

    # --- NSIS installer ------------------------------------------------------
    $installerPath = Join-Path $OutDir "DHCP-Packet-Analyzer-Setup-$Version.exe"
    if (-not $SkipInstaller) {
        $makensis = Resolve-Tool "makensis" @(
            "C:\Program Files (x86)\NSIS\makensis.exe",
            "C:\Program Files\NSIS\makensis.exe"
        )
        if (-not $makensis) {
            throw "makensis not found. Install NSIS with 'winget install NSIS.NSIS' (or https://nsis.sourceforge.io), then re-run; or pass -SkipInstaller."
        }
        Write-Host "==> makensis: $makensis"
        & $makensis "/DAPP_VERSION=$Version" "installer\dhcp-lens.nsi"
        if ($LASTEXITCODE -ne 0) { throw "makensis failed with exit code $LASTEXITCODE" }

        # The .nsi writes to the repo root (OutFile "..\..."); move it if needed.
        $builtInstaller = Join-Path $RepoRoot "DHCP-Packet-Analyzer-Setup-$Version.exe"
        if (-not (Test-Path $builtInstaller)) { throw "Installer not found: $builtInstaller" }
        if (-not [string]::Equals($builtInstaller, $installerPath, [StringComparison]::OrdinalIgnoreCase)) {
            Move-Item -Force $builtInstaller $installerPath
        }
        Write-Host "    installer: $installerPath"
    } elseif (Test-Path $installerPath) {
        Write-Host "==> Skipping installer; reusing existing $installerPath"
    }

    # --- portable zip --------------------------------------------------------
    if (-not $SkipPortable) {
        $stage = Join-Path ([System.IO.Path]::GetTempPath()) "dhcp-lens-portable-$Version"
        if (Test-Path $stage) { Remove-Item -Recurse -Force $stage }
        New-Item -ItemType Directory -Force $stage | Out-Null
        try {
            Copy-Item $exe $stage
            Copy-Item "README.md", "LICENSE", "run-as-admin.bat" $stage
            Copy-Item -Recurse "docs" (Join-Path $stage "docs")
            Copy-Item -Recurse "assets" (Join-Path $stage "assets")

            $portableZip = Join-Path $OutDir "DHCP-Packet-Analyzer-$Version-portable.zip"
            Compress-Archive -Path (Join-Path $stage "*") -DestinationPath $portableZip -Force
            Write-Host "    portable: $portableZip"
        } finally {
            if (Test-Path $stage) { Remove-Item -Recurse -Force $stage }
        }
    }

    # --- source zip ----------------------------------------------------------
    if (-not $SkipSource) {
        $git = Resolve-Tool "git" @()
        if (-not $git) { throw "git not found; pass -SkipSource to skip the source zip." }
        $sourceZip = Join-Path $OutDir "DHCP-Packet-Analyzer-$Version-source.zip"
        & $git archive --format=zip "--prefix=dhcp-packet-analyzer-$Version/" -o $sourceZip HEAD
        if ($LASTEXITCODE -ne 0) { throw "git archive failed with exit code $LASTEXITCODE" }
        Write-Host "    source:   $sourceZip"
    }

    # --- checksums -----------------------------------------------------------
    if (-not $SkipChecksums) {
        $files = Get-ChildItem -Path $OutDir -Filter "DHCP-Packet-Analyzer-*$Version*" |
            Where-Object { $_.Extension -in ".exe", ".zip" }
        if (-not $files) { throw "No artifacts to checksum in $OutDir" }
        $lines = foreach ($file in $files) {
            "$((Get-FileHash $file.FullName -Algorithm SHA256).Hash.ToLower())  $($file.Name)"
        }
        $sumsPath = Join-Path $OutDir "SHA256SUMS.txt"
        $lines | Set-Content -Path $sumsPath -Encoding ascii
        Write-Host "    sums:     $sumsPath"
    }

    # --- winget manifests ----------------------------------------------------
    if (-not $SkipWinget) {
        if (-not (Test-Path $installerPath)) {
            throw "Installer not found for winget manifests: $installerPath (build it or pass -SkipWinget)"
        }
        Write-Host "==> winget manifests"
        & (Join-Path $PSScriptRoot "..\packaging\winget\generate.ps1") `
            -Version $Version `
            -InstallerPath $installerPath
        if ($LASTEXITCODE -ne 0) { throw "winget manifest generation failed" }
    }

    Write-Host ""
    Write-Host "==> Done. Artifacts in $OutDir"
    Get-ChildItem -Path $OutDir -Filter "DHCP-Packet-Analyzer-*$Version*" |
        Sort-Object Name |
        ForEach-Object { Write-Host ("    {0,10:N0}  {1}" -f $_.Length, $_.Name) }
} finally {
    Pop-Location
}
