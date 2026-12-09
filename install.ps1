#Requires -Version 5.1
param([switch]$Uninstall, [switch]$BuildLocal)
$ErrorActionPreference = "Stop"

$Src = Split-Path -Parent $MyInvocation.MyCommand.Path
$Repo = if ($env:REX_DEVTUNNEL_REPO) { $env:REX_DEVTUNNEL_REPO } else { "Saadnajmi/rex-dev-tunnels" }
$InstalledBin = Join-Path $env:APPDATA "rex\plugins\devtunnel\rex-dev-tunnel.exe"

if ($Uninstall) {
  if (Test-Path $InstalledBin) {
    & $InstalledBin uninstall
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
  }
  Remove-Item -Recurse -Force -ErrorAction SilentlyContinue (Split-Path -Parent $InstalledBin)
  exit 0
}

$tmpDir = Join-Path $env:TEMP ("rex-dev-tunnel-" + [guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Force -Path $tmpDir | Out-Null
$tmpBin = Join-Path $tmpDir "rex-dev-tunnel.exe"
$tmpSums = Join-Path $tmpDir "SHA256SUMS.txt"
$ready = $false

try {
  if (-not $BuildLocal) {
    $arch = if ($env:PROCESSOR_ARCHITECTURE -eq "ARM64") { "arm64" } else { "amd64" }
    $asset = "rex-dev-tunnel-windows-$arch.exe"
    $tag = try { (& git -C $Src describe --tags --exact-match 2>$null).Trim() } catch { "" }
    $base = if ($tag) { "https://github.com/$Repo/releases/download/$tag" } else { "https://github.com/$Repo/releases/latest/download" }
    $downloaded = $false
    try {
      Invoke-WebRequest -UseBasicParsing -Uri "$base/$asset" -OutFile $tmpBin
      Invoke-WebRequest -UseBasicParsing -Uri "$base/SHA256SUMS.txt" -OutFile $tmpSums
      $downloaded = $true
    } catch { }
    if ($downloaded) {
      $escaped = [regex]::Escape($asset)
      $expected = (Get-Content $tmpSums | Where-Object { $_ -match "\s+$escaped$" } | ForEach-Object { ($_ -split "\s+")[0].ToLower() } | Select-Object -First 1)
      if (-not $expected) { throw "SHA256 entry missing for $asset" }
      if ((Get-FileHash -Algorithm SHA256 -Path $tmpBin).Hash.ToLower() -ne $expected) { throw "SHA256 mismatch for $asset" }
      if (Get-Command gh -ErrorAction SilentlyContinue) {
        & gh auth status *> $null
        if ($LASTEXITCODE -eq 0) {
          & gh attestation verify $tmpBin --repo $Repo *> $null
          if ($LASTEXITCODE -ne 0) { throw "SLSA attestation failed for $asset" }
        }
      }
      $ready = $true
    }
  }

  if (-not $ready) {
    if (Get-Command bazel -ErrorAction SilentlyContinue) {
      Push-Location $Src; try { & bazel build //cmd/rex-dev-tunnel:rex-dev-tunnel; if ($LASTEXITCODE -ne 0) { throw "bazel build failed" } } finally { Pop-Location }
      Copy-Item -Force (Join-Path $Src "bazel-bin\cmd\rex-dev-tunnel\rex-dev-tunnel_\rex-dev-tunnel.exe") $tmpBin
    } elseif (Get-Command go -ErrorAction SilentlyContinue) {
      Push-Location $Src; try { $env:CGO_ENABLED = "0"; & go build -o $tmpBin ./cmd/rex-dev-tunnel; if ($LASTEXITCODE -ne 0) { throw "go build failed" } } finally { Pop-Location }
    } else {
      throw "Could not download prebuilt binary and neither bazel nor go is installed."
    }
  }

  & $tmpBin install --src $Src
} finally {
  Remove-Item -Recurse -Force -ErrorAction SilentlyContinue $tmpDir
}
