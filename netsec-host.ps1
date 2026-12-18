# NetSec Host: local helper for the NetSec Inspector Chrome extension (Chrome Native Messaging).
# Runs only when Chrome starts it for the extension IDs listed in the host manifest. No admin rights, no network listener.
# Uses only built-in Windows PowerShell / .NET APIs; user input is never passed to a shell.
$ErrorActionPreference = 'Stop'
$Version = '1.0.1'

function Read-Message {
  $in = [Console]::OpenStandardInput()
  $lenBytes = New-Object byte[] 4
  if ($in.Read($lenBytes, 0, 4) -lt 4) { return $null }
  $len = [BitConverter]::ToInt32($lenBytes, 0)
  if ($len -le 0 -or $len -gt 65536) { return $null }
  $buf = New-Object byte[] $len; $got = 0
  while ($got -lt $len) { $n = $in.Read($buf, $got, $len - $got); if ($n -le 0) { break }; $got += $n }
  return ([Text.Encoding]::UTF8.GetString($buf, 0, $got) | ConvertFrom-Json)
}

function Write-Message($obj) {
  $json = $obj | ConvertTo-Json -Depth 6 -Compress
  $bytes = [Text.Encoding]::UTF8.GetBytes($json)
  $out = [Console]::OpenStandardOutput()
  $out.Write([BitConverter]::GetBytes([int]$bytes.Length), 0, 4)
  $out.Write($bytes, 0, $bytes.Length); $out.Flush()
}

function Assert-Host([string]$h) {
  if ($h -notmatch '^[A-Za-z0-9.\-:]{1,253}$') { throw "invalid host" }
  return $h
}

function Do-Ping($h, $count) {
  $p = New-Object System.Net.NetworkInformation.Ping
  $r = @()
  for ($i = 0; $i -lt [Math]::Min([Math]::Max($count, 1), 4); $i++) {
    try { $x = $p.Send($h, 2000); $r += @{ status = "$($x.Status)"; ms = $x.RoundtripTime; addr = "$($x.Address)" } }
    catch { $r += @{ status = 'Error'; ms = $null; addr = $null } }
  }
  return @{ replies = $r }
}

function Do-Trace($h, $max) {
  $p = New-Object System.Net.NetworkInformation.Ping
  $buf = New-Object byte[] 32
  $hops = @()
  for ($ttl = 1; $ttl -le [Math]::Min($max, 30); $ttl++) {
    $opt = New-Object System.Net.NetworkInformation.PingOptions($ttl, $true)
    $sw = [Diagnostics.Stopwatch]::StartNew()
    try { $x = $p.Send($h, 2000, $buf, $opt); $addr = "$($x.Address)"; $st = "$($x.Status)" } catch { $addr = ''; $st = 'Error' }
    $hops += @{ ttl = $ttl; addr = $addr; status = $st; ms = $sw.ElapsedMilliseconds }
    if ($st -eq 'Success') { break }
    # 5 silent hops in a row: the path or target drops ICMP, stop instead of waiting for all 30
    $miss = if ($addr -and $addr -ne '0.0.0.0') { 0 } else { $miss + 1 }
    if ($miss -ge 5) { break }
  }
  return @{ hops = $hops }
}

function Do-Tcp($h, $ports, $timeout) {
  # connect to all ports at once, then wait once (20 ports in ~2 s instead of up to 40 s)
  $ip = ([System.Net.Dns]::GetHostAddresses($h) | Select-Object -First 1)
  $try = @()
  foreach ($port in @($ports | Select-Object -First 20)) {
    $port = [int]$port; if ($port -lt 1 -or $port -gt 65535) { continue }
    $c = New-Object System.Net.Sockets.TcpClient($ip.AddressFamily)
    $try += @{ port = $port; c = $c; t = $c.ConnectAsync($ip, $port) }
  }
  try { $null = [System.Threading.Tasks.Task]::WaitAll([System.Threading.Tasks.Task[]]@($try | ForEach-Object { $_.t }), [int]$timeout) } catch { }
  $res = @($try | ForEach-Object { @{ port = $_.port; open = [bool]($_.t.Status -eq 'RanToCompletion' -and $_.c.Connected) }; $_.c.Close() })
  return @{ ports = $res; addr = "$ip" }
}

function Get-KeySize($cert) {
  try { $k = [System.Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPublicKey($cert); if ($k) { return $k.KeySize } } catch { }
  try { $k = [System.Security.Cryptography.X509Certificates.ECDsaCertificateExtensions]::GetECDsaPublicKey($cert); if ($k) { return $k.KeySize } } catch { }
  return $null
}

function Tls-Handshake($h, $port, $proto) {
  $c = New-Object System.Net.Sockets.TcpClient
  if (-not $c.ConnectAsync($h, $port).Wait(5000)) { throw 'connect timeout' }
  $s = New-Object System.Net.Security.SslStream($c.GetStream(), $false, { param($a, $b, $chain, $err) $script:certErr = "$err"; return $true })
  try {
    $s.AuthenticateAsClient($h, $null, $proto, $false)
    $info = @{ protocol = "$($s.SslProtocol)"; cipher = "$($s.CipherAlgorithm) $($s.CipherStrength)"; hash = "$($s.HashAlgorithm)"; kx = "$($s.KeyExchangeAlgorithm)" }
    try { $info.suite = "$($s.NegotiatedCipherSuite)" } catch { }
    $cert = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2($s.RemoteCertificate)
    $san = ($cert.Extensions | Where-Object { $_.Oid.Value -eq '2.5.29.17' } | ForEach-Object { $_.Format($false) }) -join ', '
    $info.cert = @{ subject = $cert.Subject; issuer = $cert.Issuer; notBefore = $cert.NotBefore.ToString('yyyy-MM-dd'); notAfter = $cert.NotAfter.ToString('yyyy-MM-dd'); san = $san; sigAlg = $cert.SignatureAlgorithm.FriendlyName; keySize = (Get-KeySize $cert); chainError = $script:certErr }
    return $info
  } finally { $s.Dispose(); $c.Close() }
}

# Can this PC itself speak a TLS version? If not, a failed handshake says nothing about the server ($null = unknown).
# Windows 11 / Server 2025 (build 22000+) turn TLS 1.0/1.1 off for clients; TLS 1.3 needs build 20348+ (Server 2022 / Win 11) and .NET 4.8+.
function Client-Can($n) {
  if ([Enum]::GetNames([System.Security.Authentication.SslProtocols]) -notcontains $n) { return $false }
  if ($IsWindows -eq $false) { return $true } # PowerShell 7 on Linux/macOS (tests)
  $build = [Environment]::OSVersion.Version.Build
  $name = @{ Tls = 'TLS 1.0'; Tls11 = 'TLS 1.1'; Tls12 = 'TLS 1.2'; Tls13 = 'TLS 1.3' }[$n]
  try { $en = (Get-ItemProperty -ErrorAction Stop "HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\$name\Client").Enabled } catch { $en = $null }
  if ($null -ne $en) { return [bool]$en }
  if ($n -eq 'Tls13') { return $build -ge 20348 }
  if ($n -in 'Tls', 'Tls11') { return $build -lt 22000 }
  return $true
}

function Do-Tls($h, $port) {
  $script:certErr = ''
  $main = Tls-Handshake $h $port ([System.Security.Authentication.SslProtocols]::None)
  $support = @{}
  foreach ($n in 'Tls', 'Tls11', 'Tls12', 'Tls13') {
    try { $p = [System.Security.Authentication.SslProtocols]::$n; $null = Tls-Handshake $h $port $p; $support[$n] = $true }
    catch { $support[$n] = if (Client-Can $n) { $false } else { $null } }
  }
  $main.supports = $support
  return $main
}

function Do-Smtp($h, $port) {
  $c = New-Object System.Net.Sockets.TcpClient
  if (-not $c.ConnectAsync($h, $port).Wait(8000)) { throw 'connect timeout (ISP may block port 25)' }
  $st = $c.GetStream(); $st.ReadTimeout = 8000
  $rd = New-Object IO.StreamReader($st); $wr = New-Object IO.StreamWriter($st); $wr.NewLine = "`r`n"; $wr.AutoFlush = $true
  $banner = $rd.ReadLine(); $l = $banner
  while ($l -match '^\d{3}-') { $l = $rd.ReadLine(); $banner += "`n$l" } # multi-line 220- greeting
  $wr.WriteLine('EHLO netsec-inspector.local')
  $ehlo = @(); do { $l = $rd.ReadLine(); $ehlo += $l } while ($l -match '^\d{3}-')
  $wr.WriteLine('QUIT'); $c.Close()
  return @{ banner = $banner; ehlo = $ehlo; starttls = [bool]($ehlo -match 'STARTTLS') }
}

function Do-Dns($name, $type, $server) {
  if ($type -notin 'A', 'AAAA', 'MX', 'NS', 'TXT', 'SOA', 'PTR', 'CNAME', 'CAA', 'TLSA') { throw 'invalid type' }
  $dq = @{ Name = (Assert-Host $name); Type = $type; DnsOnly = $true; QuickTimeout = $true; ErrorAction = 'Stop' }
  if ($server) { $dq.Server = (Assert-Host $server) }
  try { $r = Resolve-DnsName @dq } catch {
    # NXDOMAIN is an answer (e.g. not listed in a DNSBL), not an error; the id is the same on every Windows language
    if ("$($_.FullyQualifiedErrorId)" -like 'DNS_ERROR_RCODE_NAME_ERROR*') { return @{ answers = @(); nx = $true } }
    return @{ answers = @(); error = $_.Exception.Message } }
  $ans = $r | Where-Object { $_.Section -eq 'Answer' } | ForEach-Object {
    if ($_.IPAddress) { $_.IPAddress } elseif ($_.NameExchange) { "$($_.Preference) $($_.NameExchange)" } elseif ($_.Strings) { $_.Strings -join '' } elseif ($_.NameHost) { $_.NameHost } elseif ($_.PrimaryServer) { "$($_.PrimaryServer) $($_.SerialNumber)" } else { "$_" } }
  return @{ answers = @($ans) }
}

function Do-DnsHealth($domain) {
  $q = Do-Dns $domain 'NS' $null
  if ($q.error) { return @{ servers = @(); error = $q.error } }
  $ns = $q.answers
  $res = @()
  foreach ($n in $ns) {
    $sw = [Diagnostics.Stopwatch]::StartNew()
    $soa = Do-Dns $domain 'SOA' $n
    $serial = if ($soa.answers.Count) { ($soa.answers[0] -split ' ')[-1] } else { $null }
    $res += @{ ns = $n; serial = $serial; ms = $sw.ElapsedMilliseconds; error = $soa.error }
  }
  return @{ servers = $res }
}

try {
  $m = Read-Message
  if (-not $m) { exit 0 }
  $r = switch ($m.op) {
    'hello' { @{ version = $Version; ps = "$($PSVersionTable.PSVersion)"; os = [Environment]::OSVersion.VersionString } }
    'ping' { Do-Ping (Assert-Host $m.host) ([int]$m.count) }
    'trace' { Do-Trace (Assert-Host $m.host) ([int]$m.max) }
    'tcp' { Do-Tcp (Assert-Host $m.host) $m.ports 2000 }
    'tls' { Do-Tls (Assert-Host $m.host) ([int]$(if ($m.port) { $m.port } else { 443 })) }
    'smtp' { Do-Smtp (Assert-Host $m.host) ([int]$(if ($m.port) { $m.port } else { 25 })) }
    'dns' { Do-Dns $m.name $m.type $m.server }
    'dnshealth' { Do-DnsHealth (Assert-Host $m.domain) }
    default { throw 'unknown op' }
  }
  Write-Message @{ ok = $true; result = $r }
} catch { Write-Message @{ ok = $false; error = $_.Exception.Message } }
