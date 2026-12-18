//! TLS check: negotiated protocol and certificate (rustls), plus which versions the server accepts.
//! TLS 1.0 / 1.1 / 1.2 are probed with a hand-written ClientHello, so the answer no longer depends on
//! which versions Windows (SChannel) allows on this PC; TLS 1.3 is tested with rustls.

use rustls::client::WebPkiServerVerifier;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, ClientConnection, DigitallySignedStruct, RootCertStore, SignatureScheme};
use serde_json::{Value, json};
use std::io::{Read, Write};
use std::sync::{Arc, Mutex};
use x509_parser::prelude::*;

/// Accepts every certificate so the handshake finishes, but records what the real verifier said (shown as chainError).
#[derive(Debug)]
struct Recorder {
    inner: Arc<WebPkiServerVerifier>,
    result: Arc<Mutex<String>>,
}

impl ServerCertVerifier for Recorder {
    fn verify_server_cert(&self, ee: &CertificateDer<'_>, im: &[CertificateDer<'_>], sn: &ServerName<'_>, ocsp: &[u8], now: UnixTime) -> Result<ServerCertVerified, rustls::Error> {
        *self.result.lock().unwrap() = match self.inner.verify_server_cert(ee, im, sn, ocsp, now) {
            Ok(_) => "None".into(),
            Err(e) => e.to_string(),
        };
        Ok(ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(&self, m: &[u8], c: &CertificateDer<'_>, d: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls12_signature(m, c, d)
    }
    fn verify_tls13_signature(&self, m: &[u8], c: &CertificateDer<'_>, d: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls13_signature(m, c, d)
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

fn roots() -> RootCertStore {
    let mut r = RootCertStore::empty();
    // Windows certificate store (includes the organisation's own CAs)
    for c in rustls_native_certs::load_native_certs().certs {
        let _ = r.add(c);
    }
    r
}

fn config(versions: &[&'static rustls::SupportedProtocolVersion], result: Arc<Mutex<String>>) -> Result<ClientConfig, String> {
    #[allow(deprecated)] // ring: no post-quantum key exchange, but it cross-compiles for Windows without cmake/nasm
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let inner = WebPkiServerVerifier::builder_with_provider(Arc::new(roots()), provider.clone()).build().map_err(|e| e.to_string())?;
    Ok(ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(versions)
        .map_err(|e| e.to_string())?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(Recorder { inner, result }))
        .with_no_client_auth())
}

fn handshake(h: &str, port: u16, versions: &[&'static rustls::SupportedProtocolVersion], result: Arc<Mutex<String>>) -> Result<ClientConnection, String> {
    let cfg = config(versions, result)?;
    let name = ServerName::try_from(h.to_string()).map_err(|e| e.to_string())?;
    let mut conn = ClientConnection::new(Arc::new(cfg), name).map_err(|e| e.to_string())?;
    let mut sock = crate::net::connect(h, port, 5000)?;
    while conn.is_handshaking() {
        conn.complete_io(&mut sock).map_err(|e| format!("TLS handshake failed: {e}"))?;
    }
    conn.send_close_notify();
    let _ = conn.write_tls(&mut sock);
    Ok(conn)
}

fn cert_info(der: &[u8], chain_error: String) -> Value {
    let Ok((_, c)) = X509Certificate::from_der(der) else { return json!({ "chainError": chain_error }) };
    let san = c.subject_alternative_name().ok().flatten().map(|e| e.value.general_names.iter().map(|g| match g {
        GeneralName::DNSName(d) => format!("DNS Name={d}"),
        GeneralName::IPAddress(ip) => format!("IP Address={}", ip.iter().map(|b| b.to_string()).collect::<Vec<_>>().join(".")),
        other => other.to_string(),
    }).collect::<Vec<_>>().join(", ")).unwrap_or_default();
    let key = match c.public_key().parsed() {
        Ok(x509_parser::public_key::PublicKey::RSA(k)) => json!(k.key_size()),
        Ok(x509_parser::public_key::PublicKey::EC(k)) => json!(k.key_size()),
        _ => Value::Null,
    };
    let sig = x509_parser::objects::oid2sn(&c.signature_algorithm.algorithm, x509_parser::objects::oid_registry()).map(String::from).unwrap_or_else(|_| c.signature_algorithm.algorithm.to_id_string());
    json!({
        "subject": c.subject().to_string(), "issuer": c.issuer().to_string(),
        "notBefore": c.validity().not_before.to_datetime().date().to_string(),
        "notAfter": c.validity().not_after.to_datetime().date().to_string(),
        "san": san, "sigAlg": sig, "keySize": key, "chainError": chain_error,
    })
}

// ---------- raw ClientHello probe for TLS 1.0 / 1.1 / 1.2 ----------

fn u16b(v: usize) -> [u8; 2] {
    (v as u16).to_be_bytes()
}

fn ext(id: u16, body: &[u8]) -> Vec<u8> {
    [&id.to_be_bytes()[..], &u16b(body.len()), body].concat()
}

/// A ClientHello offering exactly one version, with suites common to old and new servers.
pub fn client_hello(host: &str, version: u16) -> Vec<u8> {
    let suites: [u16; 18] = [0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc009, 0xc013, 0xc00a, 0xc014, 0x009c, 0x009d, 0x002f, 0x0035, 0x000a, 0x0033, 0x0039, 0x00ff];
    let suites: Vec<u8> = suites.iter().flat_map(|s| s.to_be_bytes()).collect();
    let mut exts = Vec::new();
    if host.parse::<std::net::IpAddr>().is_err() {
        let n = host.as_bytes();
        exts.extend(ext(0x0000, &[&u16b(n.len() + 3)[..], &[0], &u16b(n.len()), n].concat()));
    }
    exts.extend(ext(0x000a, &[0, 6, 0x00, 0x1d, 0x00, 0x17, 0x00, 0x18])); // x25519, P-256, P-384
    exts.extend(ext(0x000b, &[1, 0]));
    if version >= 0x0303 {
        let sig: Vec<u8> = [0x0403u16, 0x0503, 0x0603, 0x0804, 0x0805, 0x0806, 0x0401, 0x0501, 0x0601, 0x0201].iter().flat_map(|s| s.to_be_bytes()).collect();
        exts.extend(ext(0x000d, &[&u16b(sig.len())[..], &sig].concat()));
    }
    let random: Vec<u8> = (0..32u8).map(|i| i.wrapping_mul(73).wrapping_add(std::process::id() as u8)).collect();
    let body = [&version.to_be_bytes()[..], &random, &[0], &u16b(suites.len()), &suites, &[1, 0], &u16b(exts.len()), &exts].concat();
    let hs = [&[1u8][..], &(body.len() as u32).to_be_bytes()[1..], &body].concat();
    [&[0x16u8, 0x03, 0x01][..], &u16b(hs.len()), &hs].concat()
}

/// Reads the server's first record: Some(true) if it answered with ServerHello for that version.
pub fn parse_reply(buf: &[u8], version: u16) -> bool {
    buf.len() >= 11 && buf[0] == 0x16 && buf[5] == 0x02 && u16::from_be_bytes([buf[9], buf[10]]) == version
}

fn probe(h: &str, port: u16, version: u16) -> Option<bool> {
    let mut s = crate::net::connect(h, port, 5000).ok()?;
    s.write_all(&client_hello(h, version)).ok()?;
    let mut buf = [0u8; 11];
    let mut got = 0;
    while got < buf.len() {
        match s.read(&mut buf[got..]) {
            Ok(0) | Err(_) => break, // closed or reset: version refused
            Ok(k) => got += k,
        }
    }
    Some(parse_reply(&buf[..got], version))
}

fn probes(h: &str, port: u16) -> (Option<bool>, Option<bool>, Option<bool>) {
    // in parallel: 3 connections, a few seconds in total
    std::thread::scope(|sc| {
        let a = sc.spawn(|| probe(h, port, 0x0301));
        let b = sc.spawn(|| probe(h, port, 0x0302));
        let c = sc.spawn(|| probe(h, port, 0x0303));
        (a.join().ok().flatten(), b.join().ok().flatten(), c.join().ok().flatten())
    })
}

pub fn check(h: &str, port: u16) -> Result<Value, String> {
    let chain = Arc::new(Mutex::new(String::new()));
    let conn = match handshake(h, port, rustls::ALL_VERSIONS, chain.clone()) {
        Ok(c) => c,
        Err(e) => {
            // rustls speaks only TLS 1.2/1.3: a server stuck on TLS 1.0/1.1 still gets a result (and a fix) from the probes
            let (t10, t11, t12) = probes(h, port);
            let best = if t12 == Some(true) { None } else if t11 == Some(true) { Some("Tls11") } else if t10 == Some(true) { Some("Tls") } else { None };
            return match best {
                Some(p) => Ok(json!({ "protocol": p, "suite": "", "cert": null, "note": e, "supports": { "Tls": t10, "Tls11": t11, "Tls12": t12, "Tls13": false } })),
                None => Err(e),
            };
        }
    };
    let protocol = match conn.protocol_version() {
        Some(rustls::ProtocolVersion::TLSv1_3) => "Tls13",
        Some(rustls::ProtocolVersion::TLSv1_2) => "Tls12",
        _ => "Unknown",
    };
    let suite = conn.negotiated_cipher_suite().map(|s| format!("{:?}", s.suite())).unwrap_or_default();
    let cert = conn.peer_certificates().and_then(|c| c.first()).map(|c| cert_info(c, chain.lock().unwrap().clone())).unwrap_or(Value::Null);
    let tls13 = handshake(h, port, &[&rustls::version::TLS13], Arc::new(Mutex::new(String::new()))).is_ok();
    let (t10, t11, t12) = probes(h, port);
    Ok(json!({
        "protocol": protocol, "suite": suite, "cert": cert,
        "supports": { "Tls": t10, "Tls11": t11, "Tls12": t12.map(|x| x || protocol == "Tls12"), "Tls13": tls13 },
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hello_is_well_formed() {
        let h = client_hello("example.com", 0x0301);
        assert_eq!(&h[..3], &[0x16, 0x03, 0x01]);
        assert_eq!(u16::from_be_bytes([h[3], h[4]]) as usize, h.len() - 5);
        assert_eq!(h[5], 1); // ClientHello
        assert_eq!(&h[9..11], &[0x03, 0x01]);
        assert!(h.windows(11).any(|w| w == b"example.com"));
        assert!(!client_hello("10.0.0.1", 0x0303).windows(8).any(|w| w == b"10.0.0.1")); // no SNI for IPs
    }

    #[test]
    fn reply_parsing() {
        let sh = [0x16, 0x03, 0x01, 0x00, 0x4a, 0x02, 0x00, 0x00, 0x46, 0x03, 0x01];
        assert!(parse_reply(&sh, 0x0301));
        assert!(!parse_reply(&sh, 0x0303));
        assert!(!parse_reply(&[0x15, 0x03, 0x01, 0x00, 0x02, 0x02, 0x46], 0x0301)); // alert
        assert!(!parse_reply(&[], 0x0301));
    }
}
