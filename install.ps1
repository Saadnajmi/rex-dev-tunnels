#Requires -Version 5.1
param(
  [switch]$Uninstall
)
$ErrorActionPreference = "Stop"

$Src = Split-Path -Parent $MyInvocation.MyCommand.Path
$ConfigDir = Join-Path $env:APPDATA "rex"
$PluginDir = Join-Path $ConfigDir "plugins\devtunnel"
$InitLua = Join-Path $ConfigDir "init.lua"
$StartMark = "-- >>> devtunnel >>>"
$EndMark = "-- <<< devtunnel <<<"
$Utf8NoBom = New-Object System.Text.UTF8Encoding($false)

function Remove-ManagedBlock {
  if (-not (Test-Path $InitLua)) { return }
  $lines = [System.IO.File]::ReadAllLines($InitLua, $Utf8NoBom)
  $out = New-Object System.Collections.Generic.List[string]
  $skip = $false
  foreach ($line in $lines) {
    if ($line -eq $StartMark) { $skip = $true; continue }
    if ($line -eq $EndMark) { $skip = $false; continue }
    if (-not $skip -and $line -ne 'require("devtunnel")') { $out.Add($line) }
  }
  $text = ($out -join [Environment]::NewLine)
  if ($text.Length -gt 0) { $text += [Environment]::NewLine }
  [System.IO.File]::WriteAllText($InitLua, $text, $Utf8NoBom)
}

function Find-RealPython {
  foreach ($cand in @(@("py", "-3"), @("python"))) {
    try {
      $exe = $cand[0]
      $pyArgs = @()
      if ($cand.Length -gt 1) { $pyArgs += $cand[1..($cand.Length - 1)] }
      $pyArgs += @("-c", "import sys; print(sys.version_info.major)")
      $out = & $exe @pyArgs 2>$null
      if ($LASTEXITCODE -eq 0 -and ($out -join "").Trim() -eq "3") { return $cand }
    } catch { }
  }
  return $null
}

if ($Uninstall) {
  $py = Find-RealPython
  $helper = Join-Path $PluginDir "rex_dev_tunnel.py"
  if ($py -and (Test-Path $helper)) {
    $exe = $py[0]
    $baseArgs = if ($py.Length -gt 1) { $py[1..($py.Length - 1)] } else { @() }
    try { & $exe @($baseArgs + @($helper, "unshare")) 2>$null | Out-Null } catch { }
    try { & $exe @($baseArgs + @($helper, "disconnect", "--all")) 2>$null | Out-Null } catch { }
  }
  Remove-ManagedBlock
  Remove-Item -Recurse -Force -ErrorAction SilentlyContinue $PluginDir
  Remove-Item -Force -ErrorAction SilentlyContinue (Join-Path $ConfigDir "devtunnel.lua")
  Write-Host "Uninstalled rex-dev-tunnels from $ConfigDir"
  exit 0
}

if (-not (Find-RealPython)) {
  Write-Warning "Python 3 was not found. Install with: winget install Python.Python.3.12"
}
if (-not (Get-Command devtunnel.exe -ErrorAction SilentlyContinue)) {
  Write-Warning "devtunnel.exe was not found on PATH. Install with: winget install Microsoft.devtunnel"
}

New-Item -ItemType Directory -Force -Path $PluginDir | Out-Null
Copy-Item -Force (Join-Path $Src "plugin\init.lua") (Join-Path $PluginDir "init.lua")
Copy-Item -Force (Join-Path $Src "plugin\rex_dev_tunnel.py") (Join-Path $PluginDir "rex_dev_tunnel.py")
Remove-Item -Force -ErrorAction SilentlyContinue (Join-Path $ConfigDir "devtunnel.lua")

Remove-ManagedBlock
$existing = if (Test-Path $InitLua) { [System.IO.File]::ReadAllText($InitLua, $Utf8NoBom) } else { "" }
$luaPath = (Join-Path $PluginDir "init.lua").Replace("\", "\\")
$block = $StartMark + [Environment]::NewLine + "-- Managed by rex-dev-tunnels install.ps1; .\install.ps1 -Uninstall removes it." + [Environment]::NewLine + "dofile(`"$luaPath`").setup({})" + [Environment]::NewLine + $EndMark + [Environment]::NewLine
$sep = if ($existing.Length -gt 0 -and -not $existing.EndsWith("`n")) { [Environment]::NewLine } else { "" }
[System.IO.File]::WriteAllText($InitLua, $existing + $sep + $block, $Utf8NoBom)

Write-Host "Installed rex-dev-tunnels into $PluginDir"
Write-Host "Sign in with: devtunnel user login -e"
