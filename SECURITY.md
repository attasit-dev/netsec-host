# Security model

- **Who can call it:** Chrome and Edge start the host only for extension IDs listed in `allowed_origins` of `com.netsec.host.json`. Web pages and other extensions cannot call it.
- **Which IDs are added:** IDs you type in the installer, a Store ID pinned in `KNOWN_STORE_IDS` (`src/install.rs`), or NetSec Inspector loaded unpacked in developer mode. An extension that only copies the name "NetSec Inspector" from the Store is not trusted.
- **What it can do:** a fixed set of read-only network checks (`hello`, `ping`, `trace`, `tcp`, `tls`, `smtp`, `dns`, `dnshealth`). No file access, no shell, no PowerShell.
- **Input checks:** host names must contain only letters, digits, `.`, `-`, `:` (1-253 chars); at most 20 TCP ports per call; DNS types from a fixed list; messages over 64 KB are rejected.
- **TLS checks:** certificates are always accepted so the check can finish, but the result of real verification (Windows certificate store) is reported as `chainError`. The host never sends data over these connections.
- **Runs as you:** no service, no admin, no auto-start, no listening port. It exits after each request.
- **Memory safety:** written in Rust. `unsafe` is limited to the Windows ICMP and registry calls (`src/net.rs`, `src/install.rs`).
- **Not signed:** verify the SHA-256 on the release page, or build from source.

Report vulnerabilities through GitHub private security advisories (Security tab > Report a vulnerability).
