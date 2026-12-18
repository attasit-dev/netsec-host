$name = 'com.netsec.host'
foreach ($k in "HKCU:\Software\Google\Chrome\NativeMessagingHosts\$name", "HKCU:\Software\Microsoft\Edge\NativeMessagingHosts\$name") { Remove-Item -Force -ErrorAction SilentlyContinue $k }
Remove-Item -Recurse -Force -ErrorAction SilentlyContinue (Join-Path $env:LOCALAPPDATA 'NetSecHost')
Write-Host 'NetSec Host removed.'
