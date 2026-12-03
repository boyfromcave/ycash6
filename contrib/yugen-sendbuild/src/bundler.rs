// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php .

//! The bundler route (doc/yugen-bundler-first.md, rules 2, 4, 5): `submittransfer` and
//! `gettransferstatus` at a bundler's JSON-RPC (yugen-bundler docs/contract.md §2.1, §2.2).
//!
//!   submit: {"bundlers": [url, ...], "route": "leaf"|"deposit", "tx": hex}
//!     -> {"accepted": true, "bundler": url, "nf1": hex, "reason"?: "duplicate"}
//!     -> {"accepted": false, "bundler": url, "reason": verdict, "nf1"?}   (final: no fallback)
//!     -> {"error": "transport: ..."} with exit 1 when every bundler failed at the transport level
//!        or answered `busy` (the caller may fall back to a leaf, rule 5)
//!   status: {"bundler": url, "nf1": hex} -> the bundler's answer ({"status": ...}) or {"error"}
//!
//! Bundlers are tried in order, one at a time (rule 7). A URL is `https://`, or `http://` to a
//! loopback address only (rule 4); credentials ride in the URL's user part (HTTP basic). Connect
//! 10 s, reply 120 s, each.

use base64::Engine;
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::time::Duration;

const CONNECT: Duration = Duration::from_secs(10);
const REPLY: Duration = Duration::from_secs(120);

/// A failure that is not a verdict on the transfer (the next bundler is tried).
pub const TRANSPORT: &str = "transport: ";

#[derive(Debug)]
pub struct Url {
    tls: bool,
    host: String,
    port: u16,
    path: String,
    auth: Option<String>,
}

pub fn parse_url(u: &str) -> Result<Url, String> {
    let (tls, rest) = if let Some(r) = u.strip_prefix("https://") {
        (true, r)
    } else if let Some(r) = u.strip_prefix("http://") {
        (false, r)
    } else {
        return Err(format!("bundler URL {u}: https:// (or http:// to a loopback address) required"));
    };
    let (hostpart, path) = match rest.find('/') {
        Some(i) => (&rest[..i], rest[i..].to_string()),
        None => (rest, "/".to_string()),
    };
    let (auth, hp) = match hostpart.rfind('@') {
        Some(i) => (Some(base64::engine::general_purpose::STANDARD.encode(&hostpart[..i])), &hostpart[i + 1..]),
        None => (None, hostpart),
    };
    let def = if tls { 443 } else { 80 };
    let (host, port) = if let Some(r) = hp.strip_prefix('[') {
        let end = r.find(']').ok_or(format!("bundler URL {u}: bad IPv6 host"))?;
        let port = match &r[end + 1..] {
            "" => def,
            p => p.strip_prefix(':').and_then(|p| p.parse().ok()).ok_or(format!("bundler URL {u}: bad port"))?,
        };
        (r[..end].to_string(), port)
    } else {
        match hp.rsplit_once(':') {
            Some((h, p)) => (h.to_string(), p.parse().map_err(|_| format!("bundler URL {u}: bad port"))?),
            None => (hp.to_string(), def),
        }
    };
    if host.is_empty() {
        return Err(format!("bundler URL {u}: no host"));
    }
    let url = Url { tls, host, port, path, auth };
    if !tls && !url.loopback() {
        return Err(format!("bundler URL {u}: plain http:// only to a loopback address; use https://"));
    }
    Ok(url)
}

impl Url {
    fn addrs(&self) -> Vec<SocketAddr> {
        (self.host.as_str(), self.port).to_socket_addrs().map(|a| a.collect()).unwrap_or_default()
    }
    fn loopback(&self) -> bool {
        let a = self.addrs();
        !a.is_empty() && a.iter().all(|x| x.ip().is_loopback())
    }
}

fn tls_config() -> Arc<rustls::ClientConfig> {
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let cfg = rustls::ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
        .with_safe_default_protocol_versions()
        .expect("ring supports the default protocol versions")
        .with_root_certificates(roots)
        .with_no_client_auth();
    Arc::new(cfg)
}

/// One JSON-RPC 2.0 call; Err is always a transport-level failure (prefixed TRANSPORT).
fn call(url: &Url, method: &str, params: Value) -> Result<Value, String> {
    let t = |e: String| format!("{TRANSPORT}{}:{}: {e}", url.host, url.port);
    let addrs = url.addrs();
    if addrs.is_empty() {
        return Err(t("cannot resolve".into()));
    }
    let mut tcp = None;
    let mut last = String::new();
    for a in &addrs {
        match TcpStream::connect_timeout(a, CONNECT) {
            Ok(s) => {
                tcp = Some(s);
                break;
            }
            Err(e) => last = e.to_string(),
        }
    }
    let tcp = tcp.ok_or_else(|| t(format!("connect: {last}")))?;
    tcp.set_read_timeout(Some(REPLY)).map_err(|e| t(e.to_string()))?;
    tcp.set_write_timeout(Some(REPLY)).map_err(|e| t(e.to_string()))?;
    let body = json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).to_string();
    let mut req = format!(
        "POST {} HTTP/1.1\r\nHost: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n",
        url.path,
        url.host,
        body.len()
    );
    if let Some(a) = &url.auth {
        req += &format!("Authorization: Basic {a}\r\n");
    }
    req += "\r\n";
    req += &body;
    let deadline = std::time::Instant::now() + REPLY;
    let resp = if url.tls {
        let name = rustls::pki_types::ServerName::try_from(url.host.clone()).map_err(|e| t(e.to_string()))?;
        let conn = rustls::ClientConnection::new(tls_config(), name).map_err(|e| t(e.to_string()))?;
        let mut s = rustls::StreamOwned::new(conn, tcp);
        s.write_all(req.as_bytes()).map_err(|e| t(e.to_string()))?;
        read_all(&mut s, deadline).map_err(t)?
    } else {
        let mut s = tcp;
        s.write_all(req.as_bytes()).map_err(|e| t(e.to_string()))?;
        read_all(&mut s, deadline).map_err(t)?
    };
    let text = String::from_utf8_lossy(&resp);
    let (head, body) = text.split_once("\r\n\r\n").ok_or_else(|| t("no HTTP reply".into()))?;
    let body = if head.to_ascii_lowercase().contains("transfer-encoding: chunked") { dechunk(body) } else { body.to_string() };
    let v: Value = serde_json::from_str(&body).map_err(|_| t(format!("not JSON-RPC: {}", head.lines().next().unwrap_or(""))))?;
    if !v["error"].is_null() {
        // An RPC error (auth, a length out of range, an unknown method): not a verdict on the transfer.
        return Err(t(format!("rpc error {}: {}", v["error"]["code"], v["error"]["message"].as_str().unwrap_or(""))));
    }
    Ok(v["result"].clone())
}

fn read_all<R: Read>(s: &mut R, deadline: std::time::Instant) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    let mut buf = [0u8; 65536];
    loop {
        if std::time::Instant::now() > deadline {
            return Err("reply timed out".into());
        }
        match s.read(&mut buf) {
            Ok(0) => return Ok(out),
            Ok(n) => out.extend_from_slice(&buf[..n]),
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            // A peer that closes without TLS close_notify after a whole reply.
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof && !out.is_empty() => return Ok(out),
            Err(e) => return Err(e.to_string()),
        }
    }
}

fn dechunk(b: &str) -> String {
    let mut out = String::new();
    let mut rest = b;
    while let Some((len, r)) = rest.split_once("\r\n") {
        let n = usize::from_str_radix(len.trim(), 16).unwrap_or(0);
        if n == 0 || r.len() < n {
            break;
        }
        out.push_str(&r[..n]);
        rest = r[n..].trim_start_matches("\r\n");
    }
    out
}

pub fn submit(inp: &Value) -> Result<Value, String> {
    let route = inp["route"].as_str().ok_or("route")?;
    if route != "leaf" && route != "deposit" {
        return Err("route: leaf or deposit".into());
    }
    let tx = inp["tx"].as_str().ok_or("tx: hex")?;
    let list = inp["bundlers"].as_array().ok_or("bundlers: a list of URLs")?;
    if list.is_empty() {
        return Err("no bundler configured".into());
    }
    let mut failures = Vec::new();
    for b in list {
        let u = b.as_str().ok_or("bundlers: strings")?;
        let url = parse_url(u)?; // a bad URL is a configuration error, never silently skipped
        match call(&url, "submittransfer", json!([{"route": route, "tx": tx}])) {
            Err(e) => failures.push(format!("{u}: {e}")),
            Ok(r) => {
                let accepted = r["accepted"].as_bool().unwrap_or(false);
                let reason = r["reason"].as_str().unwrap_or("");
                if !accepted && (reason == "busy" || reason.is_empty() && r["accepted"].is_null()) {
                    failures.push(format!("{u}: {}", if reason.is_empty() { "malformed reply" } else { reason }));
                    continue;
                }
                let mut o = json!({"accepted": accepted, "bundler": u, "nf1": r["nf1"]});
                if !reason.is_empty() {
                    o["reason"] = json!(reason);
                }
                return Ok(o);
            }
        }
    }
    Err(format!("{TRANSPORT}every bundler failed: {}", failures.join("; ")))
}

pub fn status(inp: &Value) -> Result<Value, String> {
    let url = parse_url(inp["bundler"].as_str().ok_or("bundler: URL")?)?;
    let nf1 = inp["nf1"].as_str().ok_or("nf1: hex")?;
    call(&url, "gettransferstatus", json!([nf1]))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn urls() {
        let u = parse_url("https://user:pw@bundler.example:8443/rpc").unwrap();
        assert!(u.tls && u.host == "bundler.example" && u.port == 8443 && u.path == "/rpc");
        assert_eq!(u.auth.as_deref(), Some(base64::engine::general_purpose::STANDARD.encode("user:pw").as_str()));
        let u = parse_url("http://127.0.0.1:9000").unwrap();
        assert!(!u.tls && u.port == 9000 && u.path == "/");
        assert!(parse_url("http://[::1]:9000/").is_ok());
        assert!(parse_url("http://192.0.2.1:9000").unwrap_err().contains("loopback"));
        assert!(parse_url("ftp://x").is_err());
        assert!(parse_url("https://").is_err());
    }

    #[test]
    fn submit_all_transport_failures() {
        // A closed loopback port: a transport failure, reported for the fallback.
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        drop(l);
        let e = submit(&json!({"bundlers": [format!("http://127.0.0.1:{port}")], "route": "leaf", "tx": "00"})).unwrap_err();
        assert!(e.starts_with(TRANSPORT), "{e}");
    }

    #[test]
    fn submit_verdict_and_busy() {
        use std::net::TcpListener;
        let serve = |reply: &'static str| {
            let l = TcpListener::bind("127.0.0.1:0").unwrap();
            let port = l.local_addr().unwrap().port();
            std::thread::spawn(move || {
                let (mut s, _) = l.accept().unwrap();
                let mut buf = [0u8; 4096];
                let _ = s.read(&mut buf);
                let body = format!("{{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{reply}}}");
                let _ = write!(s, "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{}", body.len(), body);
            });
            format!("http://127.0.0.1:{port}")
        };
        let busy = serve(r#"{"nf1":"aa","route":"leaf","accepted":false,"reason":"busy"}"#);
        let bad = serve(r#"{"nf1":"aa","route":"leaf","accepted":false,"reason":"bad-proof"}"#);
        let r = submit(&json!({"bundlers": [busy, bad.clone()], "route": "leaf", "tx": "00"})).unwrap();
        assert_eq!(r["accepted"], false);
        assert_eq!(r["reason"], "bad-proof");
        assert_eq!(r["bundler"], bad.as_str());
        let ok = serve(r#"{"nf1":"bb","route":"deposit","accepted":true}"#);
        let r = submit(&json!({"bundlers": [ok], "route": "deposit", "tx": "00"})).unwrap();
        assert_eq!(r["accepted"], true);
        assert_eq!(r["nf1"], "bb");
    }
}
