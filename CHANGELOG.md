# Changelog

## 2.0.0 (2026-12-18)

Rewritten in Rust as one file, `netsec-host.exe`. Same requests and answers, so NetSec Inspector works with both versions.

- **No PowerShell.** The host and the installer are one exe, so ExecutionPolicy, AppLocker or a disabled PowerShell no longer block it. Starts in milliseconds instead of about 1 second per request.
- **TLS 1.0 / 1.1 / 1.2 checked directly.** The host sends its own ClientHello, so the result no longer depends on which versions Windows allows on this PC (Windows 11 turns TLS 1.0/1.1 off). TLS 1.3 and the certificate use rustls; the chain is checked against the Windows certificate store.
- **TLS-1.0-only servers** now get a result and a fix instead of "cannot check".
- **Installer:** `NetSecHost-Setup.exe` (NSIS) now installs the exe; `--install` writes the manifest and HKCU keys. Upgrading from 1.x removes the old `.ps1`/`.bat` files.
- **New download:** `NetSecHost-win.zip` (exe + `install.bat`) is a release asset; the extension no longer bundles it.
- Ping and traceroute use the Windows ICMP API. IPv6-only targets are not supported yet for ping/trace.

## 1.0.1 (2026-12-17)

- Same shield icon as the extension for the installer, uninstaller and Settings > Apps.
- TLS: versions this PC cannot test are reported as unknown instead of "not supported".
- Traceroute stops after 5 silent hops; TCP ports are checked in parallel; multi-line SMTP banners.
- Installer trusts only unpacked or known Store IDs when it finds the extension (security fix).

## 1.0.0 (2026-12-17)

- First release: PowerShell host, NSIS per-user installer for Chrome and Edge.
