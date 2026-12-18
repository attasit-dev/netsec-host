//! Ping, traceroute, TCP ports, SMTP banner and DNS checks.

use hickory_resolver::config::{NameServerConfigGroup, ResolverConfig, ResolverOpts};
use hickory_resolver::name_server::TokioConnectionProvider;
use hickory_resolver::proto::rr::{RData, RecordType};
use hickory_resolver::{ResolveError, TokioResolver};
use serde_json::{Value, json};
use std::io::{BufRead, BufReader, Write};
use std::net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs};
use std::time::{Duration, Instant};

pub fn resolve(h: &str, port: u16) -> Result<SocketAddr, String> {
    let mut all: Vec<SocketAddr> = (h, port).to_socket_addrs().map_err(|e| format!("No such host: {e}"))?.collect();
    all.sort_by_key(|a| a.is_ipv6()); // prefer IPv4, like most Windows tools
    all.into_iter().next().ok_or_else(|| "No such host".to_string())
}

pub fn connect(h: &str, port: u16, ms: u64) -> Result<TcpStream, String> {
    let addr = resolve(h, port)?;
    let s = TcpStream::connect_timeout(&addr, Duration::from_millis(ms)).map_err(|e| match e.kind() {
        std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock => "connect timeout".to_string(),
        std::io::ErrorKind::ConnectionRefused => "connection refused".to_string(),
        _ => e.to_string(),
    })?;
    s.set_read_timeout(Some(Duration::from_millis(ms))).ok();
    s.set_write_timeout(Some(Duration::from_millis(ms))).ok();
    Ok(s)
}

// ---------- ICMP ----------

/// One echo with a TTL: (status, responding address, round trip ms). Status names follow .NET IPStatus.
#[cfg(windows)]
fn echo(ip: std::net::Ipv4Addr, ttl: u8, timeout_ms: u32) -> (String, String, u64) {
    use windows_sys::Win32::Foundation::{GetLastError, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::NetworkManagement::IpHelper::{ICMP_ECHO_REPLY, IP_OPTION_INFORMATION, IcmpCloseHandle, IcmpCreateFile, IcmpSendEcho};
    let data = [0x61u8; 32];
    let mut reply = vec![0u8; std::mem::size_of::<ICMP_ECHO_REPLY>() + data.len() + 8 + 64];
    let t0 = Instant::now();
    // SAFETY: plain Win32 calls with buffers sized as the IcmpSendEcho docs require; the handle is closed before return.
    unsafe {
        let h = IcmpCreateFile();
        if h == INVALID_HANDLE_VALUE {
            return ("Error".into(), String::new(), 0);
        }
        let mut opt: IP_OPTION_INFORMATION = std::mem::zeroed();
        opt.Ttl = ttl;
        let n = IcmpSendEcho(h, u32::from_ne_bytes(ip.octets()), data.as_ptr() as _, data.len() as u16, &opt, reply.as_mut_ptr() as _, reply.len() as u32, timeout_ms);
        let err = GetLastError();
        IcmpCloseHandle(h);
        let r = &*(reply.as_ptr() as *const ICMP_ECHO_REPLY);
        let code = if n == 0 && r.Status == 0 { err } else { r.Status };
        let addr = if r.Address != 0 { std::net::Ipv4Addr::from(r.Address.to_ne_bytes()).to_string() } else { String::new() };
        let ms = if code == 0 { r.RoundTripTime as u64 } else { t0.elapsed().as_millis() as u64 };
        let st = match code {
            0 => "Success",
            11010 => "TimedOut",
            11013 => "TtlExpired",
            11002 => "DestinationNetworkUnreachable",
            11003 => "DestinationHostUnreachable",
            11005 => "DestinationPortUnreachable",
            _ => "Error",
        };
        (st.into(), if code == 11010 { String::new() } else { addr }, ms)
    }
}

/// shortcut: non-Windows builds (developer tests only) shell out to the system `ping` with a parsed IP; Windows uses the ICMP API.
#[cfg(not(windows))]
fn echo(ip: std::net::Ipv4Addr, ttl: u8, timeout_ms: u32) -> (String, String, u64) {
    let t0 = Instant::now();
    let out = std::process::Command::new("ping").args(["-n", "-c", "1", "-W", &(timeout_ms / 1000).max(1).to_string(), "-t", &ttl.to_string(), &ip.to_string()]).output();
    let txt = out.map(|o| String::from_utf8_lossy(&o.stdout).into_owned()).unwrap_or_default();
    let from = txt.lines().find_map(|l| l.split("From ").nth(1).or_else(|| l.split(" from ").nth(1))).and_then(|r| r.split([' ', ':']).next()).unwrap_or("").to_string();
    let ms = txt.split("time=").nth(1).and_then(|r| r.split([' ', 'm']).next()).and_then(|x| x.parse::<f64>().ok());
    match ms {
        Some(ms) => ("Success".into(), from, ms.round() as u64),
        None if !from.is_empty() => ("TtlExpired".into(), from, t0.elapsed().as_millis() as u64),
        None => ("TimedOut".into(), String::new(), t0.elapsed().as_millis() as u64),
    }
}

fn v4(h: &str) -> Result<std::net::Ipv4Addr, String> {
    match resolve(h, 0)?.ip() {
        IpAddr::V4(ip) => Ok(ip),
        // shortcut: ICMPv6 (Icmp6SendEcho2) not done yet; IPv6-only targets report this instead
        IpAddr::V6(_) => Err("IPv6-only host: ping/trace support IPv4 only in this version".into()),
    }
}

pub fn ping(h: &str, count: u32) -> Result<Value, String> {
    let ip = v4(h)?;
    let replies: Vec<Value> = (0..count).map(|_| {
        let (st, addr, ms) = echo(ip, 128, 2000);
        json!({ "status": st, "ms": if st == "Success" { json!(ms) } else { Value::Null }, "addr": if addr.is_empty() { Value::Null } else { json!(addr) } })
    }).collect();
    Ok(json!({ "replies": replies }))
}

pub fn trace(h: &str, max: u8) -> Result<Value, String> {
    let ip = v4(h)?;
    let (mut hops, mut miss) = (Vec::new(), 0);
    for ttl in 1..=max {
        let (st, addr, ms) = echo(ip, ttl, 2000);
        let done = st == "Success";
        miss = if addr.is_empty() || addr == "0.0.0.0" { miss + 1 } else { 0 };
        hops.push(json!({ "ttl": ttl, "addr": addr, "status": st, "ms": ms }));
        // 5 silent hops in a row: the path drops ICMP, stop instead of waiting for all 30
        if done || miss >= 5 {
            break;
        }
    }
    Ok(json!({ "hops": hops }))
}

// ---------- TCP / SMTP ----------

pub fn tcp(h: &str, ports: &[u16], ms: u64) -> Result<Value, String> {
    let ip = resolve(h, 0)?.ip();
    // all ports at once: 20 ports take ~2 s instead of up to 40 s
    let res: Vec<Value> = std::thread::scope(|sc| {
        let jobs: Vec<_> = ports.iter().map(|&p| sc.spawn(move || (p, TcpStream::connect_timeout(&SocketAddr::new(ip, p), Duration::from_millis(ms)).is_ok()))).collect();
        jobs.into_iter().filter_map(|j| j.join().ok()).map(|(p, open)| json!({ "port": p, "open": open })).collect()
    });
    Ok(json!({ "ports": res, "addr": ip.to_string() }))
}

/// Reads one SMTP reply, joining multi-line `250-` continuations.
fn smtp_reply(r: &mut impl BufRead) -> Result<Vec<String>, String> {
    let mut lines = Vec::new();
    loop {
        let mut l = String::new();
        if r.read_line(&mut l).map_err(|e| e.to_string())? == 0 {
            break;
        }
        let l = l.trim_end().to_string();
        let more = l.len() > 3 && l.as_bytes()[3] == b'-';
        lines.push(l);
        if !more || lines.len() > 100 {
            break;
        }
    }
    if lines.is_empty() { Err("connection closed".into()) } else { Ok(lines) }
}

pub fn smtp(h: &str, port: u16) -> Result<Value, String> {
    let s = connect(h, port, 8000).map_err(|e| if e.contains("timeout") { "connect timeout (ISP may block port 25)".into() } else { e })?;
    let mut w = s.try_clone().map_err(|e| e.to_string())?;
    let mut r = BufReader::new(s);
    let banner = smtp_reply(&mut r)?.join("\n");
    w.write_all(b"EHLO netsec-inspector.local\r\n").map_err(|e| e.to_string())?;
    let ehlo = smtp_reply(&mut r)?;
    let _ = w.write_all(b"QUIT\r\n");
    let starttls = ehlo.iter().any(|l| l.to_ascii_uppercase().contains("STARTTLS"));
    Ok(json!({ "banner": banner, "ehlo": ehlo, "starttls": starttls }))
}

// ---------- DNS ----------

const TYPES: [&str; 10] = ["A", "AAAA", "MX", "NS", "TXT", "SOA", "PTR", "CNAME", "CAA", "TLSA"];

fn opts() -> ResolverOpts {
    let mut o = ResolverOpts::default();
    o.timeout = Duration::from_secs(2);
    o.attempts = 1;
    o.cache_size = 0;
    o
}

fn resolver(server: Option<IpAddr>) -> Result<TokioResolver, String> {
    match server {
        None => {
            let mut b = TokioResolver::builder_tokio().map_err(|e| e.to_string())?;
            *b.options_mut() = opts();
            Ok(b.build())
        }
        Some(ip) => {
            let cfg = ResolverConfig::from_parts(None, vec![], NameServerConfigGroup::from_ips_clear(&[ip], 53, true));
            let mut b = TokioResolver::builder_with_config(cfg, TokioConnectionProvider::default());
            *b.options_mut() = opts();
            Ok(b.build())
        }
    }
}

fn name(n: &impl ToString) -> String {
    n.to_string().trim_end_matches('.').to_string()
}

/// Same text shapes as the old PowerShell host: MX "pref host", SOA "primary serial", TXT joined.
fn rdata(r: &RData) -> String {
    match r {
        RData::A(a) => a.to_string(),
        RData::AAAA(a) => a.to_string(),
        RData::MX(m) => format!("{} {}", m.preference(), name(m.exchange())),
        RData::NS(x) => name(&x.0),
        RData::CNAME(x) => name(&x.0),
        RData::PTR(x) => name(&x.0),
        RData::SOA(s) => format!("{} {}", name(s.mname()), s.serial()),
        RData::TXT(t) => t.txt_data().iter().map(|b| String::from_utf8_lossy(b).into_owned()).collect(),
        other => other.to_string(),
    }
}

fn rt() -> Result<tokio::runtime::Runtime, String> {
    tokio::runtime::Builder::new_current_thread().enable_all().build().map_err(|e| e.to_string())
}

async fn lookup(res: &TokioResolver, q: &str, t: RecordType) -> Result<Vec<String>, ResolveError> {
    let l = res.lookup(q, t).await?;
    Ok(l.iter().map(rdata).collect())
}

fn answer(r: Result<Vec<String>, ResolveError>) -> Value {
    match r {
        Ok(a) => json!({ "answers": a }),
        // NXDOMAIN is an answer (e.g. not listed in a DNSBL), not an error
        Err(e) if e.is_nx_domain() => json!({ "answers": [], "nx": true }),
        Err(e) if e.is_no_records_found() => json!({ "answers": [] }),
        Err(e) => json!({ "answers": [], "error": e.to_string() }),
    }
}

async fn server_ip(s: &str) -> Result<IpAddr, String> {
    if let Ok(ip) = s.parse() {
        return Ok(ip);
    }
    let res = resolver(None)?;
    res.lookup_ip(s).await.map_err(|e| e.to_string())?.iter().min_by_key(|ip| ip.is_ipv6()).ok_or_else(|| format!("No such host: {s}"))
}

pub fn dns(q: &str, t: &str, server: Option<&str>) -> Value {
    if !TYPES.contains(&t) {
        return json!({ "answers": [], "error": "invalid type" });
    }
    let rtype: RecordType = t.parse().unwrap_or(RecordType::A);
    let run = async {
        let ip = match server { Some(s) => Some(server_ip(s).await?), None => None };
        Ok::<_, String>(answer(lookup(&resolver(ip)?, q, rtype).await))
    };
    match rt().and_then(|r| r.block_on(run)) {
        Ok(v) => v,
        Err(e) => json!({ "answers": [], "error": e }),
    }
}

pub fn dns_health(domain: &str) -> Value {
    let run = async {
        let ns = match lookup(&resolver(None)?, domain, RecordType::NS).await {
            Ok(ns) => ns,
            Err(e) if e.is_no_records_found() || e.is_nx_domain() => return Ok(json!({ "servers": [], "error": "No NS records for this name" })),
            Err(e) => return Ok(json!({ "servers": [], "error": e.to_string() })),
        };
        let mut servers = Vec::new();
        for n in ns {
            let t0 = Instant::now();
            let soa = match server_ip(&n).await {
                Ok(ip) => answer(lookup(&resolver(Some(ip))?, domain, RecordType::SOA).await),
                Err(e) => json!({ "answers": [], "error": e }),
            };
            let serial = soa["answers"].get(0).and_then(Value::as_str).and_then(|a| a.rsplit(' ').next()).map(String::from);
            servers.push(json!({ "ns": n, "serial": serial, "ms": t0.elapsed().as_millis() as u64, "error": soa.get("error") }));
        }
        Ok::<_, String>(json!({ "servers": servers }))
    };
    rt().and_then(|r| r.block_on(run)).unwrap_or_else(|e| json!({ "servers": [], "error": e }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn smtp_multiline_reply() {
        let mut r = Cursor::new(b"220-mx.example ESMTP\r\n220 ready\r\n250-mx\r\n250-STARTTLS\r\n250 OK\r\n".to_vec());
        assert_eq!(smtp_reply(&mut r).unwrap(), ["220-mx.example ESMTP", "220 ready"]);
        assert_eq!(smtp_reply(&mut r).unwrap().len(), 3);
    }

    #[test]
    fn tcp_open_and_closed() {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let open = l.local_addr().unwrap().port();
        let v = tcp("127.0.0.1", &[open, 1], 1000).unwrap();
        assert_eq!(v["ports"][0]["open"], true);
        assert_eq!(v["ports"][1]["open"], false);
    }
}
