# silk installer for Windows (PowerShell 5.1+).
#
#   irm https://raw.githubusercontent.com/nucplantkid/silkscreen/main/install.ps1 | iex
#
# Uses the prebuilt dist\silk_windows_<arch>.exe next to this script if present,
# otherwise downloads the release zip. Verifies the SHA-256 checksum, then starts
# the guided installer ("silk.exe install"). No Go installation needed.
#
# Environment:
#   SILK_REPO     GitHub repo to download from   (default: nucplantkid/silkscreen)
#   SILK_VERSION  release tag, e.g. v0.2.0       (default: latest)
#   SILK_YES      set to 1 for an unattended install with defaults
$ErrorActionPreference = 'Stop'

$repo    = if ($env:SILK_REPO)    { $env:SILK_REPO }    else { 'nucplantkid/silkscreen' }
$version = if ($env:SILK_VERSION) { $env:SILK_VERSION } else { 'latest' }

$arch = switch ($env:PROCESSOR_ARCHITECTURE) {
  'AMD64' { 'amd64' }
  'ARM64' { 'arm64' }
  default { throw "Unsupported CPU: $env:PROCESSOR_ARCHITECTURE" }
}

function Start-Installer([string]$exe) {
  if ($env:SILK_YES -eq '1') { & $exe install --yes } else { & $exe install }
  if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
}

# 1. Prebuilt binary bundled next to this script (run as: .\install.ps1 from the Silkscreen folder)
if ($PSScriptRoot) {
  $name    = "silk_windows_$arch.exe"
  $bundled = Join-Path $PSScriptRoot "dist\$name"
  if (Test-Path $bundled) {
    Write-Host "Using bundled binary dist\$name"
    $sums = Join-Path $PSScriptRoot 'dist\checksums.txt'
    if (Test-Path $sums) {
      $line = Get-Content $sums | Where-Object { $_ -match " $([regex]::Escape($name))$" }
      if (-not $line) { throw "$name not listed in dist\checksums.txt" }
      $expected = ($line -split ' ')[0]
      $actual   = (Get-FileHash -Algorithm SHA256 $bundled).Hash.ToLower()
      if ($expected -ne $actual) { throw "Checksum mismatch for $name" }
      Write-Host 'Checksum OK.'
    }
    # Run from a temp copy so the installer can copy itself into place.
    $tmpExe = Join-Path ([IO.Path]::GetTempPath()) ("silk-" + [Guid]::NewGuid() + ".exe")
    Copy-Item $bundled $tmpExe
    try { Start-Installer $tmpExe } finally { Remove-Item $tmpExe -ErrorAction SilentlyContinue }
    exit 0
  }
}

# 2. Download a GitHub release
if ($repo -like 'YOUR_GITHUB_USER/*') {
  throw 'No bundled binary found and no public release configured. Run .\install.ps1 from the Silkscreen folder that contains dist\, or set $env:SILK_REPO = "<owner>/silkscreen".'
}
$asset = "silk_windows_$arch.zip"
$base  = if ($version -eq 'latest') { "https://github.com/$repo/releases/latest/download" }
         else { "https://github.com/$repo/releases/download/$version" }

$tmp = Join-Path ([IO.Path]::GetTempPath()) ("silk-" + [Guid]::NewGuid())
New-Item -ItemType Directory -Path $tmp | Out-Null
try {
  [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
  Write-Host "Downloading $asset ($version) from $repo ..."
  Invoke-WebRequest -UseBasicParsing "$base/$asset"        -OutFile (Join-Path $tmp $asset)
  Invoke-WebRequest -UseBasicParsing "$base/checksums.txt" -OutFile (Join-Path $tmp 'checksums.txt')

  $line = Get-Content (Join-Path $tmp 'checksums.txt') | Where-Object { $_ -match " $([regex]::Escape($asset))$" }
  if (-not $line) { throw "$asset not listed in checksums.txt" }
  $expected = ($line -split ' ')[0]
  $actual   = (Get-FileHash -Algorithm SHA256 (Join-Path $tmp $asset)).Hash.ToLower()
  if ($expected -ne $actual) { throw "Checksum mismatch for $asset (expected $expected, got $actual)" }
  Write-Host 'Checksum OK.'

  Expand-Archive -Path (Join-Path $tmp $asset) -DestinationPath $tmp -Force
  Start-Installer (Join-Path $tmp 'silk.exe')
}
finally {
  Remove-Item -Recurse -Force $tmp -ErrorAction SilentlyContinue
}
