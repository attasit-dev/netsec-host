# NetSec Host

Version 2.0.0, written in Rust (one `netsec-host.exe`, no PowerShell). Optional Windows helper for the [NetSec Inspector](https://github.com/attasit-dev/netsec-inspector) browser extension (Chrome and Edge). It adds checks a browser cannot do by itself, run from your own PC:

- Ping and traceroute (Windows ICMP API, no admin rights; IPv4 targets only for now)
- TLS: negotiated version and cipher, certificate (expiry, issuer, SAN, key size, chain), and which of TLS 1.0 / 1.1 / 1.2 / 1.3 the server accepts
- SMTP banner and STARTTLS on port 25
- TCP port check (the extension runs it only after you confirm you are authorized; at most 20 ports per request)
- DNS lookups through this PC's resolver, and DNS server health (SOA serial on every NS)

Without it the extension still works. Requirements: Windows 10/11 or Windows Server, x64, Chrome or Edge.

It runs only when the extension calls it: it does not listen on any port and sends results only back to the extension.

The older PowerShell version (1.0.x) stays available: release [v1.0.1](../../releases/tag/v1.0.1) and its source under tag `v1.0.1`.

## Install

- Download `NetSecHost-Setup.exe` from [Releases](../../releases/latest) and run it. Check the SHA-256 on the release page: `Get-FileHash .\NetSecHost-Setup.exe`.
- Or download `NetSecHost-win.zip`, extract it, and run `install.bat`.
- Per-user install to `%LOCALAPPDATA%\NetSecHost`, registry under `HKCU` only. No admin rights, no PowerShell.
- The files are not code-signed, so Windows SmartScreen may warn. You can build them yourself (below).
- Uninstall: Settings > Apps > NetSec Host, or `uninstall.bat`.

Thai guide: [README-TH.txt](README-TH.txt). Security model: [SECURITY.md](SECURITY.md). Changes: [CHANGELOG.md](CHANGELOG.md).

## Build

```
rustup target add x86_64-pc-windows-gnu        # on Linux, with mingw-w64 installed
cargo test
cargo build --release --target x86_64-pc-windows-gnu
cp target/x86_64-pc-windows-gnu/release/netsec-host.exe .
makensis netsec-host-setup.nsi                  # -> NetSecHost-Setup.exe
```

On Windows, `cargo build --release` with the MSVC toolchain works too.

## Command line

| Command | What it does |
|---|---|
| `netsec-host.exe --install [ids]` | Registers the host for Chrome and Edge. Without IDs it finds NetSec Inspector itself. Exit code 2 = not found. |
| `netsec-host.exe --uninstall` | Removes the registry keys and manifest. |
| `netsec-host.exe --version` | Prints the version. |
| (no arguments) | Native messaging mode: Chrome sends one JSON request on stdin. |

## Native messaging requests

`{"op": "hello" | "ping" | "trace" | "tcp" | "tls" | "smtp" | "dns" | "dnshealth", ...}` → `{"ok": true, "result": {...}}` or `{"ok": false, "error": "..."}`. See `src/main.rs`.

Use only on systems you own or are authorized to test.

License: MIT, see [LICENSE](LICENSE).
