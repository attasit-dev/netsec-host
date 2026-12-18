# Security model

- **Who can call it:** Chrome/Edge start the host only for extension IDs listed in `allowed_origins` of `com.netsec.host.json`. Web pages and other extensions cannot call it.
- **Which IDs are added:** IDs you type in the installer, a Store ID pinned in `$KnownStoreIds` (`install.ps1`), or NetSec Inspector loaded unpacked in developer mode. An extension that only copies the name "NetSec Inspector" from the Store is not trusted.
- **What it can do:** a fixed set of read-only network checks (`hello`, `ping`, `trace`, `tcp`, `tls`, `smtp`, `dns`, `dnshealth`). No file access, no shell commands, no `Invoke-Expression`.
- **Input checks:** host names must match `^[A-Za-z0-9.\-:]{1,253}$`; at most 20 TCP ports per call; messages over 64 KB are rejected.
- **Runs as you:** no service, no admin, no auto-start. It exits after each request.
- **Not signed:** verify the SHA-256 on the release page, or build from source.

Report vulnerabilities through GitHub private security advisories.
