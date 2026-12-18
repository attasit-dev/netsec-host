//! NetSec Host: local helper for the NetSec Inspector browser extension (Chrome / Edge Native Messaging).
//! Chrome starts it only for the extension IDs in the host manifest; it answers one request and exits.
//! No admin rights, no network listener, no shell: user input is validated and never passed to a command line
//! (except the `ping` fallback on non-Windows test machines, which only receives a parsed IP address).

mod install;
mod net;
mod tls;

use serde_json::{Value, json};
use std::io::{Read, Write};

pub const VERSION: &str = env!("CARGO_PKG_VERSION");
const MAX_MSG: usize = 64 * 1024;

fn read_message(r: &mut impl Read) -> Option<Value> {
    let mut len = [0u8; 4];
    r.read_exact(&mut len).ok()?;
    let len = u32::from_le_bytes(len) as usize; // Chrome uses native byte order: little-endian on Windows x86/ARM
    if len == 0 || len > MAX_MSG {
        return None;
    }
    let mut buf = vec![0u8; len];
    r.read_exact(&mut buf).ok()?;
    serde_json::from_slice(&buf).ok()
}

fn write_message(w: &mut impl Write, v: &Value) -> std::io::Result<()> {
    let b = serde_json::to_vec(v).unwrap_or_default();
    w.write_all(&(b.len() as u32).to_le_bytes())?;
    w.write_all(&b)?;
    w.flush()
}

/// Host names and IP literals only: letters, digits, dot, dash, colon (IPv6), 1-253 chars.
pub fn check_host(h: &str) -> Result<&str, String> {
    if !h.is_empty() && h.len() <= 253 && h.bytes().all(|c| c.is_ascii_alphanumeric() || b".-:".contains(&c)) {
        Ok(h)
    } else {
        Err("invalid host".into())
    }
}

fn s<'a>(m: &'a Value, k: &str) -> &'a str {
    m.get(k).and_then(Value::as_str).unwrap_or("")
}
fn n(m: &Value, k: &str, def: u64) -> u64 {
    m.get(k).and_then(Value::as_u64).unwrap_or(def)
}

pub fn handle(m: &Value) -> Result<Value, String> {
    match s(m, "op") {
        "hello" => Ok(json!({ "version": VERSION, "engine": "Rust", "os": format!("{} {}", std::env::consts::OS, std::env::consts::ARCH) })),
        "ping" => net::ping(check_host(s(m, "host"))?, n(m, "count", 4).clamp(1, 4) as u32),
        "trace" => net::trace(check_host(s(m, "host"))?, n(m, "max", 30).clamp(1, 30) as u8),
        "tcp" => {
            let ports: Vec<u16> = m.get("ports").and_then(Value::as_array).map(|a| a.iter().filter_map(Value::as_u64).filter(|p| (1..=65535).contains(p)).map(|p| p as u16).take(20).collect()).unwrap_or_default();
            net::tcp(check_host(s(m, "host"))?, &ports, 2000)
        }
        "tls" => tls::check(check_host(s(m, "host"))?, n(m, "port", 443).clamp(1, 65535) as u16),
        "smtp" => net::smtp(check_host(s(m, "host"))?, n(m, "port", 25).clamp(1, 65535) as u16),
        "dns" => {
            let server = match s(m, "server") { "" => None, x => Some(check_host(x)?) };
            Ok(net::dns(check_host(s(m, "name"))?, s(m, "type"), server))
        }
        "dnshealth" => Ok(net::dns_health(check_host(s(m, "domain"))?)),
        _ => Err("unknown op".into()),
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("--install") => std::process::exit(install::install(&args[1..].join(","))),
        Some("--uninstall") => std::process::exit(install::uninstall()),
        Some("--version") => return println!("NetSec Host {VERSION}"),
        _ => {}
    }
    // Chrome passes the caller origin as an argument; the manifest's allowed_origins already restricts who may start us.
    let Some(m) = read_message(&mut std::io::stdin().lock()) else { return };
    let out = match handle(&m) {
        Ok(r) => json!({ "ok": true, "result": r }),
        Err(e) => json!({ "ok": false, "error": e }),
    };
    let _ = write_message(&mut std::io::stdout().lock(), &out);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn framing_round_trip_and_limits() {
        let mut buf = Vec::new();
        write_message(&mut buf, &json!({"op": "hello"})).unwrap();
        assert_eq!(read_message(&mut &buf[..]).unwrap()["op"], "hello");
        let big = ((MAX_MSG + 1) as u32).to_le_bytes();
        assert!(read_message(&mut &big[..]).is_none());
        assert!(read_message(&mut &[1u8, 0][..]).is_none());
    }

    #[test]
    fn rejects_bad_input() {
        for h in ["", "a b", "x;calc", "a&b", "$(x)", &"a".repeat(254)] {
            assert!(check_host(h).is_err(), "{h}");
        }
        assert!(check_host("2001:db8::1").is_ok());
        assert!(handle(&json!({"op": "nope"})).is_err());
        assert!(handle(&json!({"op": "dns", "name": "example.com", "type": "ANY"})).unwrap()["error"].is_string());
        assert_eq!(handle(&json!({"op": "hello"})).unwrap()["engine"], "Rust");
    }
}
