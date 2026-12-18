# NetSec Host

Optional Windows helper for the NetSec Inspector browser extension (Chrome and Edge). It adds ping, traceroute, TLS, SMTP, TCP port and DNS server health checks run from your own PC. Without it the extension still works.

- Per-user install to `%LOCALAPPDATA%\NetSecHost`, registry under `HKCU` only. No admin rights.
- Download: [Releases](../../releases/latest). Check the SHA-256 shown on the release page: `Get-FileHash .\NetSecHost-Setup.exe`.
- The installer is not code-signed, so Windows SmartScreen may warn. You can build it yourself: `makensis netsec-host-setup.nsi`.
- Uninstall: Settings > Apps > NetSec Host, or `uninstall.bat`.

Thai guide: [README-TH.txt](README-TH.txt). Security model: [SECURITY.md](SECURITY.md).

Use only on systems you own or are authorized to test.

License: MIT, see [LICENSE](LICENSE).
