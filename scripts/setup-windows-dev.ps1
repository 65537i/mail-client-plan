$ErrorActionPreference = "Stop"

$repoRoot = Split-Path -Parent $PSScriptRoot
Push-Location $repoRoot
try {
  $issues = [System.Collections.Generic.List[string]]::new()

  function Get-CommandVersion([string]$name, [string[]]$arguments) {
    $command = Get-Command $name -ErrorAction SilentlyContinue
    if (-not $command) {
      $issues.Add("$name is not installed")
      return $null
    }

    $output = & $command.Source @arguments 2>&1
    if ($LASTEXITCODE -ne 0) {
      $issues.Add("$name could not run successfully")
      return $null
    }
    return ($output | Out-String).Trim()
  }

  function Get-MsvcComponent([string]$architecture) {
    switch ($architecture) {
      "X64" { return "Microsoft.VisualStudio.Component.VC.Tools.x86.x64" }
      "Arm64" { return "Microsoft.VisualStudio.Component.VC.Tools.ARM64" }
      default { throw "Windows development supports x64 and ARM64, not $architecture" }
    }
  }

  function Get-ToolchainArchitectureIssues([string]$architecture, [string]$nodeArch, [string]$rustInfo) {
    switch ($architecture) {
      "X64" { $expectedNode = "x64"; $expectedRust = "x86_64-pc-windows-msvc" }
      "Arm64" { $expectedNode = "arm64"; $expectedRust = "aarch64-pc-windows-msvc" }
      default { throw "Windows development supports x64 and ARM64, not $architecture" }
    }

    if ($nodeArch -cne $expectedNode) {
      "Node.js must run as $expectedNode on $architecture Windows; found '$nodeArch'"
    }
    $hostLines = @($rustInfo -split "`r?`n" | Where-Object { $_ -clike "host:*" })
    if ($hostLines.Count -ne 1 -or $hostLines[0] -cne "host: $expectedRust") {
      "Rust host must be $expectedRust on $architecture Windows; check rustup's active toolchain"
    }
  }

  $architecture = [System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture.ToString()
  $msvcComponent = Get-MsvcComponent $architecture

  $nodeVersion = Get-CommandVersion "node" @("--version")
  if ($nodeVersion -and $nodeVersion -ne "v26.13.1") {
    $issues.Add("Node.js must be v26.13.1; found $nodeVersion")
  }
  $nodeArch = Get-CommandVersion "node" @("-p", "process.arch")

  $pnpmVersion = Get-CommandVersion "pnpm" @("--version")
  if ($pnpmVersion -and $pnpmVersion -ne "12.14.0") {
    $issues.Add("pnpm must be 12.14.0; found $pnpmVersion")
  }

  $rustVersion = Get-CommandVersion "rustc" @("--version")
  if ($rustVersion -and $rustVersion -notmatch '\b1\.99\.1\b') {
    $issues.Add("Rust must be 1.99.1; found $rustVersion")
  }
  $rustInfo = Get-CommandVersion "rustc" @("-vV")
  foreach ($issue in @(Get-ToolchainArchitectureIssues $architecture $nodeArch $rustInfo)) {
    $issues.Add($issue)
  }

  $null = Get-CommandVersion "cargo" @("--version")

  $vswhere = Join-Path ${env:ProgramFiles(x86)} "Microsoft Visual Studio\Installer\vswhere.exe"
  $hasMsvc = $false
  if (Test-Path $vswhere) {
    $vsInstall = & $vswhere -latest -products "*" -requires $msvcComponent -property installationPath
    $hasMsvc = $LASTEXITCODE -eq 0 -and -not [string]::IsNullOrWhiteSpace(($vsInstall | Out-String).Trim())
  }
  if (-not $hasMsvc) {
    $issues.Add("Visual Studio C++ Build Tools for $architecture are missing ($msvcComponent)")
  }
  if ($architecture -eq "Arm64" -and -not (Get-Command "clang.exe" -ErrorAction SilentlyContinue)) {
    $issues.Add("ARM64 build requires clang.exe on PATH; see ADR-001 for the Visual Studio Clang component")
  }

  $webViewRoots = @(
    (Join-Path ${env:ProgramFiles(x86)} "Microsoft\EdgeWebView\Application"),
    (Join-Path $env:ProgramFiles "Microsoft\EdgeWebView\Application")
  ) | Where-Object { $_ -and (Test-Path $_) }
  $hasWebView2 = $false
  foreach ($root in $webViewRoots) {
    if (Get-ChildItem $root -Filter "msedgewebview2.exe" -File -Recurse -ErrorAction SilentlyContinue | Select-Object -First 1) {
      $hasWebView2 = $true
      break
    }
  }
  if (-not $hasWebView2) {
    $issues.Add("Microsoft Edge WebView2 Runtime is missing")
  }

  if ($issues.Count -gt 0) {
    Write-Error ("Windows development prerequisites are not ready:`n - " + ($issues -join "`n - ") + "`nSee README.md > Development environment for installation steps.")
    exit 1
  }

  Write-Host "Installing frontend dependencies from pnpm-lock.yaml..."
  & pnpm install --frozen-lockfile
  if ($LASTEXITCODE -ne 0) {
    throw "pnpm install --frozen-lockfile failed with exit code $LASTEXITCODE"
  }

  Write-Host "Fetching Rust dependencies from Cargo.lock..."
  & cargo fetch --locked
  if ($LASTEXITCODE -ne 0) {
    throw "cargo fetch --locked failed with exit code $LASTEXITCODE"
  }

  Write-Host "Building the frontend..."
  & pnpm run build
  if ($LASTEXITCODE -ne 0) {
    throw "pnpm run build failed with exit code $LASTEXITCODE"
  }

  Write-Host "Testing the Rust workspace..."
  & cargo test --workspace --locked
  if ($LASTEXITCODE -ne 0) {
    throw "cargo test --workspace --locked failed with exit code $LASTEXITCODE"
  }

  Write-Host "Windows development environment is ready."
}
finally {
  Pop-Location
}
