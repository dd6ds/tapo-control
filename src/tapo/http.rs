//! Minimaler HTTPS-Client auf Basis von OpenSSL.
//!
//! Tapo-Kameras nutzen selbstsignierte Zertifikate und teils sehr alte
//! TLS-Cipher. pytapo setzt deshalb `ALL:@SECLEVEL=0`; rustls unterstützt
//! diese Cipher nicht, daher hier OpenSSL mit derselben Einstellung.

use anyhow::{anyhow, bail, Context, Result};
use openssl::ssl::{SslConnector, SslMethod, SslVerifyMode};
use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::time::Duration;

pub struct HttpResponse {
    pub status: u16,
    pub body: Vec<u8>,
}

impl HttpResponse {
    pub fn json(&self) -> Result<serde_json::Value> {
        serde_json::from_slice(&self.body).with_context(|| {
            format!(
                "Ungültige JSON-Antwort (HTTP {}): {}",
                self.status,
                String::from_utf8_lossy(&self.body[..self.body.len().min(200)])
            )
        })
    }
}

fn connector() -> Result<SslConnector> {
    let mut b = SslConnector::builder(SslMethod::tls_client())?;
    b.set_verify(SslVerifyMode::NONE);
    // Wie pytapo: alle Cipher, Sicherheitsstufe 0 (alte Kamera-Firmware).
    let _ = b.set_cipher_list("ALL:@SECLEVEL=0");
    b.set_security_level(0);
    let _ = b.set_min_proto_version(None);
    Ok(b.build())
}

/// Sendet einen HTTPS-POST und liefert Status + Body.
pub fn post(
    host: &str,
    port: u16,
    path: &str,
    content_type: &str,
    extra_headers: &[(&str, String)],
    body: &[u8],
    timeout: Duration,
) -> Result<HttpResponse> {
    let addr = (host, port)
        .to_socket_addrs()
        .with_context(|| format!("Adresse {host}:{port} nicht auflösbar"))?
        .next()
        .ok_or_else(|| anyhow!("Keine Adresse für {host}"))?;
    let tcp = TcpStream::connect_timeout(&addr, timeout)
        .with_context(|| format!("Verbindung zu {addr} fehlgeschlagen"))?;
    tcp.set_read_timeout(Some(timeout))?;
    tcp.set_write_timeout(Some(timeout))?;
    let _ = tcp.set_nodelay(true);

    let conn = connector()?;
    let mut cfg = conn.configure()?;
    cfg.set_verify_hostname(false);
    cfg.set_use_server_name_indication(false);
    let mut tls = cfg
        .connect(host, tcp)
        .map_err(|e| anyhow!("TLS-Handshake mit {addr} fehlgeschlagen: {e}"))?;

    let host_hdr = if port == 443 { host.to_string() } else { format!("{host}:{port}") };
    let mut req = format!(
        "POST {path} HTTP/1.1\r\nHost: {host_hdr}\r\nReferer: https://{host_hdr}\r\n\
         User-Agent: Tapo CameraClient Android\r\nrequestByApp: true\r\n\
         Accept: {accept}\r\nContent-Type: {content_type}\r\nContent-Length: {len}\r\n\
         Connection: close\r\n",
        accept = if content_type.starts_with("application/json") {
            "application/json"
        } else {
            content_type
        },
        len = body.len()
    );
    for (k, v) in extra_headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");
    tls.write_all(req.as_bytes())?;
    tls.write_all(body)?;
    tls.flush()?;

    // Antwort lesen: zuerst Header, dann Body (Content-Length, chunked oder bis EOF).
    let mut buf = Vec::with_capacity(4096);
    let mut chunk = [0u8; 8192];
    let header_end;
    loop {
        if let Some(pos) = find(&buf, b"\r\n\r\n") {
            header_end = pos + 4;
            break;
        }
        let n = read_some(&mut tls, &mut chunk)?;
        if n == 0 {
            bail!("Verbindung vor Ende der HTTP-Header geschlossen");
        }
        buf.extend_from_slice(&chunk[..n]);
    }
    let head = String::from_utf8_lossy(&buf[..header_end]).to_string();
    let mut lines = head.split("\r\n");
    let status_line = lines.next().unwrap_or_default();
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| anyhow!("Ungültige Statuszeile: {status_line}"))?;
    let mut content_length: Option<usize> = None;
    let mut chunked = false;
    for l in lines {
        if let Some((k, v)) = l.split_once(':') {
            let k = k.trim().to_ascii_lowercase();
            let v = v.trim();
            if k == "content-length" {
                content_length = v.parse().ok();
            } else if k == "transfer-encoding" && v.to_ascii_lowercase().contains("chunked") {
                chunked = true;
            }
        }
    }
    let mut rest = buf[header_end..].to_vec();
    if let Some(len) = content_length.filter(|_| !chunked) {
        while rest.len() < len {
            let n = read_some(&mut tls, &mut chunk)?;
            if n == 0 {
                break;
            }
            rest.extend_from_slice(&chunk[..n]);
        }
        rest.truncate(len);
    } else {
        loop {
            if chunked && chunked_complete(&rest) {
                break;
            }
            let n = read_some(&mut tls, &mut chunk)?;
            if n == 0 {
                break;
            }
            rest.extend_from_slice(&chunk[..n]);
        }
        if chunked {
            rest = dechunk(&rest)?;
        }
    }
    Ok(HttpResponse { status, body: rest })
}

/// Liest; ein unsauberes TLS-Ende (kein close_notify) gilt als EOF.
fn read_some<R: Read>(r: &mut R, buf: &mut [u8]) -> Result<usize> {
    match r.read(buf) {
        Ok(n) => Ok(n),
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => Ok(0),
        Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset => Ok(0),
        Err(e) if e.kind() == std::io::ErrorKind::Other && e.to_string().contains("unexpected EOF") => {
            Ok(0)
        }
        Err(e) => Err(e.into()),
    }
}

fn find(h: &[u8], n: &[u8]) -> Option<usize> {
    h.windows(n.len()).position(|w| w == n)
}

fn chunked_complete(data: &[u8]) -> bool {
    dechunk_inner(data).map(|(_, done)| done).unwrap_or(false)
}

fn dechunk(data: &[u8]) -> Result<Vec<u8>> {
    Ok(dechunk_inner(data)?.0)
}

fn dechunk_inner(mut data: &[u8]) -> Result<(Vec<u8>, bool)> {
    let mut out = Vec::new();
    loop {
        let Some(pos) = find(data, b"\r\n") else { return Ok((out, false)) };
        let size_str = String::from_utf8_lossy(&data[..pos]);
        let size_str = size_str.split(';').next().unwrap_or("").trim();
        let size = usize::from_str_radix(size_str, 16)
            .map_err(|_| anyhow!("Ungültige Chunk-Größe: {size_str}"))?;
        data = &data[pos + 2..];
        if size == 0 {
            return Ok((out, true));
        }
        if data.len() < size + 2 {
            out.extend_from_slice(&data[..data.len().min(size)]);
            return Ok((out, false));
        }
        out.extend_from_slice(&data[..size]);
        data = &data[size + 2..];
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn dechunk_works() {
        let d = b"4\r\nWiki\r\n5\r\npedia\r\n0\r\n\r\n";
        assert_eq!(dechunk(d).unwrap(), b"Wikipedia");
        assert!(chunked_complete(d));
        assert!(!chunked_complete(b"4\r\nWiki\r\n"));
    }
}
