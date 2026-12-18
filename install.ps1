# Installs NetSec Host for the current Windows user only (no admin). Chrome and Edge.
param([string]$ExtensionIds = '')
$ErrorActionPreference = 'Stop'
$name = 'com.netsec.host'
$dir = Join-Path $env:LOCALAPPDATA 'NetSecHost'
$manifest = Join-Path $dir "$name.json"
Write-Host 'NetSec Host installer (current user only, no admin needed)'
Write-Host 'Terms: use only on systems you own or are authorized to test. The host runs only when the NetSec Inspector extension asks it to.'
# Chrome Web Store / Edge Add-ons IDs of NetSec Inspector: fill in after publishing, then rebuild the installer
$KnownStoreIds = @()
# Find NetSec Inspector in every Chrome / Edge profile of this user, so nobody has to paste an ID.
# Security: a name can be copied by any extension, so a found ID is trusted only if it is a known Store ID
# or loaded unpacked (developer mode, location 4 or 8), which another Store extension cannot fake.
function Find-ExtensionIds {
  $found = @()
  foreach ($root in (Join-Path $env:LOCALAPPDATA 'Google\Chrome\User Data'), (Join-Path $env:LOCALAPPDATA 'Microsoft\Edge\User Data')) {
    if (-not (Test-Path $root)) { continue }
    foreach ($pf in Get-ChildItem -Path $root -Recurse -Depth 1 -Include 'Preferences', 'Secure Preferences' -File -ErrorAction SilentlyContinue) {
      # read id -> path pairs with a regex: Windows PowerShell 5.1 ConvertFrom-Json can fail on Chrome's large preference files
      $raw = Get-Content -Raw -Encoding UTF8 $pf.FullName
      $ms = @([regex]::Matches($raw, '"([a-p]{32})"\s*:\s*\{'))
      for ($i = 0; $i -lt $ms.Count; $i++) {
        $id = $ms[$i].Groups[1].Value
        $end = if ($i + 1 -lt $ms.Count) { $ms[$i + 1].Index } else { $raw.Length } # stop at the next extension
        $chunk = $raw.Substring($ms[$i].Index, [Math]::Min(20000, $end - $ms[$i].Index))
        $name = if ($chunk -match '"manifest"\s*:\s*\{[^{}]*?"name"\s*:\s*"([^"]+)"') { $Matches[1] } else { $null }
        if (-not $name -and $chunk -match '"path"\s*:\s*"([^"]+)"') {
          $p = $Matches[1] -replace '\\\\', '\'
          $dir = if ([IO.Path]::IsPathRooted($p)) { $p } else { Join-Path $pf.DirectoryName "Extensions\$p" }
          try { $name = (Get-Content -Raw -Encoding UTF8 (Join-Path $dir 'manifest.json') | ConvertFrom-Json).name } catch { }
        }
        $trusted = ($KnownStoreIds -contains $id) -or ($chunk -match '"location"\s*:\s*(4|8)\b')
        if ($name -like 'NetSec Inspector*' -and $trusted) { $found += $id }
      }
    }
    # Store installs also sit on disk as <profile>\Extensions\<id>\<version>\manifest.json
    foreach ($mf in Get-ChildItem -Path $root -Filter manifest.json -Recurse -Depth 4 -File -ErrorAction SilentlyContinue) {
      if ($mf.FullName -notmatch '[\\/]Extensions[\\/]([a-p]{32})[\\/]') { continue }
      $id = $Matches[1]
      if ($KnownStoreIds -notcontains $id) { continue } # on-disk copies are Store installs: known IDs only
      try { if ((Get-Content -Raw -Encoding UTF8 $mf.FullName | ConvertFrom-Json).name -like 'NetSec Inspector*') { $found += $id } } catch { }
    }
  }
  return @($found | Sort-Object -Unique)
}
if (-not $ExtensionIds) {
  $auto = Find-ExtensionIds
  if ($auto.Count) { Write-Host "Found NetSec Inspector: $($auto -join ', ')"; $ExtensionIds = $auto -join ',' }
  elseif ([Environment]::UserInteractive -and -not ([Environment]::GetCommandLineArgs() -match 'NonInteractive')) { $ExtensionIds = Read-Host 'NetSec Inspector not found. Paste the Extension ID shown on the extension page (several IDs: separate with commas)' }
}
$ids = @($ExtensionIds -split '[,\s]+' | Where-Object { $_ -match '^[a-p]{32}$' })
if (-not $ids.Count) { Write-Host 'NetSec Inspector not found and no valid Extension ID (32 letters a-p) given. Install the extension first. Nothing installed.'; exit 2 }
New-Item -ItemType Directory -Force -Path $dir | Out-Null
Copy-Item -Force (Join-Path $PSScriptRoot 'netsec-host.ps1'), (Join-Path $PSScriptRoot 'netsec-host.bat') $dir
$origins = @($ids | ForEach-Object { "chrome-extension://$_/" })
if (Test-Path $manifest) { $origins += @((Get-Content $manifest -Raw | ConvertFrom-Json).allowed_origins) }
$m = [ordered]@{ name = $name; description = 'NetSec Inspector local helper'; path = (Join-Path $dir 'netsec-host.bat'); type = 'stdio'; allowed_origins = @($origins | Sort-Object -Unique) }
[IO.File]::WriteAllText($manifest, ($m | ConvertTo-Json), (New-Object Text.UTF8Encoding($false)))
foreach ($k in "HKCU:\Software\Google\Chrome\NativeMessagingHosts\$name", "HKCU:\Software\Microsoft\Edge\NativeMessagingHosts\$name") {
  New-Item -Force -Path $k | Out-Null
  Set-Item -Path $k -Value $manifest
}
Write-Host "Installed to $dir for: $($m.allowed_origins -join ', ')"
Write-Host 'Reopen the extension popup to use it. To remove: run uninstall.bat'
