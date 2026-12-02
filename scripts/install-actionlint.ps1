$ErrorActionPreference = "Stop"
$ProgressPreference = "SilentlyContinue"

$version = "1.7.12"
$assetArchitecture = switch ([System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture.ToString()) {
  "X64" { "amd64" }
  "Arm64" { "arm64" }
  default { throw "actionlint installer supports Windows x64 and ARM64 only." }
}

$assetName = "actionlint_${version}_windows_${assetArchitecture}.zip"
$releaseUrl = "https://github.com/rhysd/actionlint/releases/download/v$version"
$repositoryRoot = Split-Path -Parent $PSScriptRoot
$installDirectory = Join-Path $repositoryRoot ".tools\actionlint"
$temporaryDirectory = Join-Path $env:TEMP ("actionlint-" + [guid]::NewGuid().ToString("N"))
$curl = Get-Command "curl.exe" -ErrorAction SilentlyContinue
if (-not $curl) {
  throw "Windows curl.exe is required to download the verified actionlint release."
}
New-Item -ItemType Directory -Path $temporaryDirectory | Out-Null

try {
  $archivePath = Join-Path $temporaryDirectory $assetName
  $checksumPath = Join-Path $temporaryDirectory "checksums.txt"
  foreach ($download in @(
    @{ Uri = "$releaseUrl/$assetName"; Path = $archivePath },
    @{ Uri = "$releaseUrl/actionlint_${version}_checksums.txt"; Path = $checksumPath }
  )) {
    & $curl.Source --fail --location --proto "=https" --tlsv1.2 --retry 2 --retry-delay 1 --max-time 60 --silent --show-error --output $download.Path $download.Uri
    if ($LASTEXITCODE -ne 0) {
      throw "Download failed for $($download.Uri) (curl exit code $LASTEXITCODE)."
    }
  }

  $matchingLines = @(Get-Content -LiteralPath $checksumPath | Where-Object { $_ -match [regex]::Escape($assetName) })
  if ($matchingLines.Count -ne 1) {
    throw "Expected one official SHA-256 entry for $assetName."
  }
  $checksumParts = $matchingLines[0].Trim() -split "\s+", 2
  $checksumFilename = if ($checksumParts.Count -eq 2) { $checksumParts[1].Trim() } else { "" }
  if ($checksumFilename.StartsWith("*")) {
    $checksumFilename = $checksumFilename.Substring(1)
  }
  if ($checksumParts.Count -ne 2 -or $checksumFilename -cne $assetName -or $checksumParts[0] -notmatch "^[A-Fa-f0-9]{64}$") {
    throw "The official SHA-256 entry for $assetName has an invalid format."
  }
  $sha256 = [System.Security.Cryptography.SHA256]::Create()
  $archiveStream = [System.IO.File]::OpenRead($archivePath)
  try {
    $actualHash = [System.BitConverter]::ToString($sha256.ComputeHash($archiveStream)).Replace("-", "")
  }
  finally {
    $archiveStream.Dispose()
    $sha256.Dispose()
  }
  if ($actualHash -ine $checksumParts[0]) {
    throw "SHA-256 verification failed for $assetName."
  }

  Add-Type -AssemblyName System.IO.Compression.FileSystem
  [System.IO.Compression.ZipFile]::ExtractToDirectory($archivePath, $temporaryDirectory)
  $extractedBinary = Join-Path $temporaryDirectory "actionlint.exe"
  if (-not (Test-Path -LiteralPath $extractedBinary -PathType Leaf)) {
    throw "The verified archive does not contain actionlint.exe."
  }
  $versionOutput = & $extractedBinary -version 2>&1
  if ($LASTEXITCODE -ne 0 -or ($versionOutput | Select-Object -First 1).Trim() -cne $version) {
    throw "The downloaded binary did not report actionlint $version."
  }

  New-Item -ItemType Directory -Path $installDirectory -Force | Out-Null
  Copy-Item -LiteralPath $extractedBinary -Destination (Join-Path $installDirectory "actionlint.exe") -Force
  Write-Host "Installed checksum-verified actionlint $version to $installDirectory."
}
finally {
  if (Test-Path -LiteralPath $temporaryDirectory) {
    Remove-Item -LiteralPath $temporaryDirectory -Recurse -Force
  }
}
