//! Automatische Suche nach Tapo-Kameras im lokalen Netz.
//!
//! Drei sich ergänzende Verfahren (alle parallel):
//! 1. **TDP** – TP-Link Discovery Protocol, UDP 20002/20004 (wie python-kasa),
//!    per Broadcast *und* per Unicast an jede Adresse des Subnetzes.
//!    Unicast ist wichtig: Antworten auf Broadcasts werden von stateful
//!    Firewalls (firewalld, ufw, Windows-Firewall) oft verworfen, weil die
//!    Antwort-IP nicht zur Zieladresse 255.255.255.255 passt.
//! 2. **ONVIF WS-Discovery** – Multicast 239.255.255.250:3702.
//! 3. **Port-Scan** – TCP 2020 (ONVIF der Tapo) + 443, bestätigt durch eine
//!    echte Tapo-Login-Anfrage. Funktioniert auch, wenn UDP komplett
//!    blockiert ist.
//!
//! Zweistufig: Zuerst nur Broadcast/Multicast (schnell, unauffällig). Erst
//! wenn das nichts findet, folgen Unicast an alle Adressen und Port-Scan –
//! so wirkt das Programm auf Virenscanner mit Verhaltensanalyse
//! (z. B. McAfee Real Protect) nicht unnötig wie ein Netzwerk-Scanner.
//! Zusätzlich wird der DNS-Name (z. B. `c510w.home`) per Reverse-Lookup ermittelt.

use serde_json::{json, Value};
use socket2::{Domain, Protocol, Socket, Type};
use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4, TcpStream, UdpSocket};
use std::sync::mpsc;
use std::time::{Duration, Instant};

const PUBKEY_PEM: &str = include_str!("../assets/discovery_pubkey.pem");
const TDP_PORTS: [u16; 2] = [20002, 20004];
/// Ports der Tapo-Kameras (für den Scan)
const TAPO_ONVIF_PORT: u16 = 2020;
const TAPO_HTTPS_PORT: u16 = 443;

#[derive(Debug, Clone, Default, serde::Serialize)]
pub struct Discovered {
    pub ip: String,
    pub mac: String,
    pub model: String,
    pub device_type: String,
    pub name: String,
    pub hostname: String,
    pub firmware: String,
    pub sources: Vec<&'static str>,
}

impl Discovered {
    pub fn is_camera(&self) -> bool {
        let t = self.device_type.to_uppercase();
        if !t.is_empty() {
            return t.contains("IPCAMERA") || t.contains("CAMERA");
        }
        self.sources.iter().any(|s| *s == "onvif" || *s == "scan") || self.model.to_uppercase().starts_with('C')
    }
    pub fn supported(&self) -> bool {
        crate::tapo::is_supported_model(&self.model)
    }
    /// Modell bekannt, aber nicht C510W/C630
    pub fn untested(&self) -> bool {
        !self.model.is_empty() && !self.supported()
    }
    pub fn label(&self) -> String {
        let model = if self.model.is_empty() { "Tapo".to_string() } else { self.model.clone() };
        let name = if !self.name.is_empty() { &self.name } else { &self.hostname };
        if name.is_empty() {
            model
        } else {
            format!("{name} ({model})")
        }
    }
}

/// Welche Verfahren verwendet werden. `scan` umfasst Unicast-TDP an jede
/// Adresse des Subnetzes und den TCP-Port-Scan.
#[derive(Debug, Clone, Copy)]
pub struct Methods {
    pub tdp: bool,
    pub onvif: bool,
    pub scan: bool,
}
impl Methods {
    /// Schnelle Suche: nur Broadcast/Multicast
    pub const QUICK: Methods = Methods { tdp: true, onvif: true, scan: false };
    /// Gründliche Suche: Unicast an alle Adressen + Port-Scan
    pub const DEEP: Methods = Methods { tdp: true, onvif: false, scan: true };
}

// ---------------------------------------------------------------------------
// Netzwerk-Schnittstellen und Subnetze
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct Iface {
    name: String,
    ip: Ipv4Addr,
    mask: Ipv4Addr,
    broadcast: Option<Ipv4Addr>,
}

fn ipv4_interfaces() -> Vec<Iface> {
    let mut v = vec![];
    if let Ok(ifs) = if_addrs::get_if_addrs() {
        for i in ifs {
            if i.is_loopback() {
                continue;
            }
            if let if_addrs::IfAddr::V4(a) = &i.addr {
                if a.ip.is_link_local() {
                    continue;
                }
                v.push(Iface { name: i.name.clone(), ip: a.ip, mask: a.netmask, broadcast: a.broadcast });
            }
        }
    }
    v
}

/// Virtuelle Schnittstellen (Docker, VMs, VPN) nicht durchscannen.
fn is_virtual(name: &str) -> bool {
    let n = name.to_lowercase();
    ["docker", "veth", "br-", "virbr", "vboxnet", "vmnet", "podman", "cni", "flannel", "cali", "tun", "tap", "wg", "zt", "tailscale", "lxc", "lxd"]
        .iter()
        .any(|p| n.starts_with(p))
}

/// Alle Host-Adressen der lokalen Subnetze (max. /22; größere Netze → nur das eigene /24).
fn scan_targets() -> Vec<Ipv4Addr> {
    let mut out = vec![];
    for i in ipv4_interfaces() {
        if is_virtual(&i.name) {
            continue;
        }
        let ip = u32::from(i.ip);
        let mut prefix = u32::from(i.mask).count_ones();
        if prefix < 22 {
            prefix = 24;
        }
        if prefix >= 31 {
            continue;
        }
        let mask = if prefix == 0 { 0 } else { u32::MAX << (32 - prefix) };
        let net = ip & mask;
        let bcast = net | !mask;
        for h in (net + 1)..bcast {
            let a = Ipv4Addr::from(h);
            if a != i.ip && !out.contains(&a) {
                out.push(a);
            }
        }
    }
    out
}

// ---------------------------------------------------------------------------
// 1. TDP (UDP 20002/20004)
// ---------------------------------------------------------------------------

/// TDP-Anfrage wie python-kasa `_AesDiscoveryQuery.generate_query`.
pub fn tdp_query() -> Vec<u8> {
    let payload = serde_json::to_vec(&json!({"params": {"rsa_key": PUBKEY_PEM}})).unwrap();
    let secret: u32 = rand::random();
    let mut q = Vec::with_capacity(16 + payload.len());
    q.push(2); // Version
    q.push(0); // msg_type
    q.extend_from_slice(&1u16.to_be_bytes()); // op_code: probe
    q.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    q.push(17); // flags
    q.push(0);
    q.extend_from_slice(&secret.to_be_bytes());
    q.extend_from_slice(&0x5A6B7C8Du32.to_be_bytes());
    q.extend_from_slice(&payload);
    let crc = crc32fast::hash(&q);
    q[12..16].copy_from_slice(&crc.to_be_bytes());
    q
}

pub fn parse_tdp_response(data: &[u8], from: IpAddr) -> Option<Discovered> {
    if data.len() <= 16 {
        return None;
    }
    let v: Value = serde_json::from_slice(&data[16..]).ok()?;
    let r = v.get("result")?;
    let s = |k: &str| r.get(k).and_then(|x| x.as_str()).unwrap_or("").to_string();
    let ip = {
        let i = s("ip");
        if i.is_empty() {
            from.to_string()
        } else {
            i
        }
    };
    let mut name = s("device_name");
    // device_name ist bei manchen Geräten Base64-kodiert
    if !name.is_empty() {
        use base64::Engine;
        if let Ok(b) = base64::engine::general_purpose::STANDARD.decode(&name) {
            if let Ok(t) = String::from_utf8(b) {
                if t.chars().all(|c| !c.is_control()) {
                    name = t;
                }
            }
        }
    }
    let fw = {
        let f = s("firmware_version");
        if f.is_empty() {
            s("fw_ver")
        } else {
            f
        }
    };
    Some(Discovered {
        ip,
        mac: s("mac").replace('-', ":"),
        model: s("device_model"),
        device_type: s("device_type"),
        name,
        firmware: fw,
        sources: vec!["tdp"],
        ..Default::default()
    })
}

fn tdp_discover(timeout: Duration, unicast: &[Ipv4Addr]) -> Vec<Discovered> {
    let mut out = vec![];
    let Ok(sock) = UdpSocket::bind("0.0.0.0:0") else { return out };
    let _ = sock.set_broadcast(true);
    let deadline = Instant::now() + timeout;
    let mut targets: Vec<Ipv4Addr> = vec![Ipv4Addr::BROADCAST];
    for i in ipv4_interfaces() {
        if let Some(b) = i.broadcast {
            if !targets.contains(&b) {
                targets.push(b);
            }
        }
    }
    // Broadcasts zuerst, dann Unicast an jede Adresse (geht durch Firewalls)
    targets.extend(unicast.iter().copied());
    // Senden in eigenem Thread, damit langsames Senden (ARP) den Empfang nicht bremst
    if let Ok(tx_sock) = sock.try_clone() {
        let query = tdp_query();
        std::thread::spawn(move || {
            for round in 0..2 {
                for t in &targets {
                    for p in TDP_PORTS {
                        let _ = tx_sock.send_to(&query, SocketAddrV4::new(*t, p));
                    }
                    if Instant::now() >= deadline {
                        return;
                    }
                }
                if round == 0 {
                    // zweite Runde, UDP kann verloren gehen
                    std::thread::sleep(timeout / 3);
                }
            }
        });
    }
    let mut buf = [0u8; 4096];
    let _ = sock.set_read_timeout(Some(Duration::from_millis(150)));
    while Instant::now() < deadline {
        if let Ok((n, from)) = sock.recv_from(&mut buf) {
            log::debug!("TDP-Antwort von {from} ({n} Byte)");
            if let Some(d) = parse_tdp_response(&buf[..n], from.ip()) {
                out.push(d);
            }
        }
    }
    out
}

// ---------------------------------------------------------------------------
// 2. ONVIF WS-Discovery
// ---------------------------------------------------------------------------

const WS_PROBE: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<e:Envelope xmlns:e="http://www.w3.org/2003/05/soap-envelope" xmlns:w="http://schemas.xmlsoap.org/ws/2004/08/addressing" xmlns:d="http://schemas.xmlsoap.org/ws/2005/04/discovery" xmlns:dn="http://www.onvif.org/ver10/network/wsdl">
<e:Header><w:MessageID>uuid:MSGID</w:MessageID><w:To e:mustUnderstand="true">urn:schemas-xmlsoap-org:ws:2005:04:discovery</w:To><w:Action e:mustUnderstand="true">http://schemas.xmlsoap.org/ws/2005/04/discovery/Probe</w:Action></e:Header>
<e:Body><d:Probe><d:Types>dn:NetworkVideoTransmitter</d:Types></d:Probe></e:Body></e:Envelope>"#;

/// Tapo-Kameras melden sich bei ONVIF als "TP-IPC" bzw. mit Port 2020.
fn is_tapo_onvif(xml: &str) -> bool {
    let l = xml.to_lowercase();
    l.contains("tp-link") || l.contains("tplink") || l.contains("tapo") || l.contains("tp-ipc") || l.contains(":2020/onvif")
}

fn onvif_discover(timeout: Duration) -> Vec<Discovered> {
    let mut socks = vec![];
    let ifs = ipv4_interfaces();
    let addrs: Vec<Ipv4Addr> =
        if ifs.is_empty() { vec![Ipv4Addr::UNSPECIFIED] } else { ifs.iter().map(|i| i.ip).collect() };
    let msgid = format!("{:032x}", rand::random::<u128>());
    let probe = WS_PROBE.replace(
        "MSGID",
        &format!("{}-{}-{}-{}-{}", &msgid[0..8], &msgid[8..12], &msgid[12..16], &msgid[16..20], &msgid[20..32]),
    );
    let dst = SocketAddr::from(SocketAddrV4::new(Ipv4Addr::new(239, 255, 255, 250), 3702));
    for a in addrs {
        let Ok(s) = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP)) else { continue };
        if s.bind(&SocketAddr::from(SocketAddrV4::new(a, 0)).into()).is_err() {
            continue;
        }
        if !a.is_unspecified() {
            let _ = s.set_multicast_if_v4(&a);
        }
        let _ = s.set_multicast_ttl_v4(2);
        let _ = s.send_to(probe.as_bytes(), &dst.into());
        let u: UdpSocket = s.into();
        let _ = u.set_read_timeout(Some(Duration::from_millis(100)));
        socks.push(u);
    }
    let mut out = vec![];
    let start = Instant::now();
    let mut buf = [0u8; 8192];
    while start.elapsed() < timeout && !socks.is_empty() {
        for s in &socks {
            if let Ok((n, from)) = s.recv_from(&mut buf) {
                let text = String::from_utf8_lossy(&buf[..n]);
                log::debug!("ONVIF-Antwort von {from}");
                if !is_tapo_onvif(&text) {
                    continue;
                }
                let ip = xaddr_host(&text).unwrap_or_else(|| from.ip().to_string());
                let model = scope_value(&text, "hardware/").unwrap_or_default();
                out.push(Discovered {
                    ip,
                    model,
                    sources: vec!["onvif"],
                    ..Default::default()
                });
            }
        }
    }
    out
}

fn xaddr_host(xml: &str) -> Option<String> {
    let start = xml.find("XAddrs>")? + 7;
    let rest = &xml[start..];
    let url = rest.split(['<', ' ']).next()?;
    let after = url.split("://").nth(1)?;
    let hostport = after.split('/').next()?;
    Some(hostport.split(':').next()?.to_string())
}

fn scope_value(xml: &str, key: &str) -> Option<String> {
    let start = xml.find("Scopes>")? + 7;
    let scopes = xml[start..].split('<').next()?;
    scopes.split_whitespace().find_map(|s| s.split(key).nth(1).map(|v| v.replace("%20", " ")))
}

// ---------------------------------------------------------------------------
// 3. Port-Scan (TCP) mit Tapo-Bestätigung
// ---------------------------------------------------------------------------

fn tcp_open(ip: Ipv4Addr, port: u16, t: Duration) -> bool {
    TcpStream::connect_timeout(&SocketAddr::from(SocketAddrV4::new(ip, port)), t).is_ok()
}

/// Echte Tapo-Login-Anfrage: Antwort mit `error_code` = Tapo-Gerät.
fn confirm_tapo(ip: Ipv4Addr) -> bool {
    let body = br#"{"method":"login","params":{"sub_method":"discover"}}"#;
    match crate::tapo::http::post(
        &ip.to_string(),
        TAPO_HTTPS_PORT,
        "/",
        "application/json; charset=UTF-8",
        &[],
        body,
        Duration::from_millis(2500),
    ) {
        Ok(r) => r.json().map(|v| v.get("error_code").is_some()).unwrap_or(false),
        Err(e) => {
            log::debug!("{ip}: Tapo-Bestätigung fehlgeschlagen: {e:#}");
            false
        }
    }
}

fn port_scan(hosts: &[Ipv4Addr], timeout: Duration) -> Vec<Discovered> {
    const WORKERS: usize = 64;
    let connect_t = Duration::from_millis(350).min(timeout);
    let hosts = std::sync::Arc::new(hosts.to_vec());
    let next = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let (tx, rx) = mpsc::channel();
    let mut handles = vec![];
    for _ in 0..WORKERS.min(hosts.len().max(1)) {
        let (hosts, next, tx) = (hosts.clone(), next.clone(), tx.clone());
        handles.push(std::thread::spawn(move || loop {
            let i = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let Some(ip) = hosts.get(i).copied() else { break };
            if tcp_open(ip, TAPO_ONVIF_PORT, connect_t) && tcp_open(ip, TAPO_HTTPS_PORT, connect_t) {
                log::debug!("{ip}: Ports 2020+443 offen, prüfe Tapo-API");
                if confirm_tapo(ip) {
                    let _ = tx.send(Discovered {
                        ip: ip.to_string(),
                        device_type: "SMART.IPCAMERA".into(),
                        sources: vec!["scan"],
                        ..Default::default()
                    });
                }
            }
        }));
    }
    drop(tx);
    for h in handles {
        let _ = h.join();
    }
    rx.into_iter().collect()
}

// ---------------------------------------------------------------------------

/// DNS-Namen parallel auflösen (max. ~1,5 s).
fn resolve_hostnames(list: &mut [Discovered]) {
    let (tx, rx) = mpsc::channel();
    for (i, d) in list.iter().enumerate() {
        let Ok(ip) = d.ip.parse::<IpAddr>() else { continue };
        let tx = tx.clone();
        std::thread::spawn(move || {
            if let Ok(name) = dns_lookup::lookup_addr(&ip) {
                if name != ip.to_string() {
                    let _ = tx.send((i, name));
                }
            }
        });
    }
    drop(tx);
    let deadline = Instant::now() + Duration::from_millis(1500);
    while let Ok((i, name)) = rx.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
        list[i].hostname = name.trim_end_matches('.').to_string();
    }
}

/// Sucht Kameras: erst schnell, nur wenn nichts gefunden wird gründlich.
/// `only_cameras` filtert Steckdosen, Lampen usw. aus.
pub fn discover(timeout: Duration, only_cameras: bool) -> Vec<Discovered> {
    let quick = discover_with(timeout, only_cameras, Methods::QUICK);
    if !quick.is_empty() {
        return quick;
    }
    log::info!("Schnelle Suche ohne Ergebnis – gründliche Suche im Subnetz");
    discover_with(timeout, only_cameras, Methods::DEEP)
}

pub fn discover_with(timeout: Duration, only_cameras: bool, m: Methods) -> Vec<Discovered> {
    // Adressliste nur für die gründliche Suche
    let hosts = if m.scan { scan_targets() } else { vec![] };
    log::debug!("Suche in {} Adressen", hosts.len());
    let mut jobs: Vec<std::thread::JoinHandle<Vec<Discovered>>> = vec![];
    if m.tdp {
        let h = hosts.clone();
        jobs.push(std::thread::spawn(move || tdp_discover(timeout, &h)));
    }
    if m.onvif {
        jobs.push(std::thread::spawn(move || onvif_discover(timeout)));
    }
    if m.scan {
        let h = hosts.clone();
        jobs.push(std::thread::spawn(move || port_scan(&h, timeout)));
    }
    let mut all = vec![];
    for j in jobs {
        all.extend(j.join().unwrap_or_default());
    }

    let mut merged: BTreeMap<Ipv4Addr, Discovered> = BTreeMap::new();
    for d in all {
        let key: Ipv4Addr = d.ip.parse().unwrap_or(Ipv4Addr::UNSPECIFIED);
        match merged.get_mut(&key) {
            Some(e) => {
                for (dst, src) in [
                    (&mut e.mac, &d.mac),
                    (&mut e.model, &d.model),
                    (&mut e.name, &d.name),
                    (&mut e.firmware, &d.firmware),
                ] {
                    if dst.is_empty() {
                        *dst = src.clone();
                    }
                }
                // TDP liefert den genauesten Gerätetyp
                if e.device_type.is_empty() || d.sources.contains(&"tdp") {
                    if !d.device_type.is_empty() {
                        e.device_type = d.device_type.clone();
                    }
                }
                for s in d.sources {
                    if !e.sources.contains(&s) {
                        e.sources.push(s);
                    }
                }
            }
            None => {
                merged.insert(key, d);
            }
        }
    }
    let mut list: Vec<Discovered> = merged.into_values().filter(|d| !only_cameras || d.is_camera()).collect();
    resolve_hostnames(&mut list);
    // Modell aus dem DNS-Namen raten, falls sonst unbekannt (z. B. "c510w.home")
    for d in &mut list {
        if d.model.is_empty() {
            let h = d.hostname.to_uppercase();
            if let Some(m) = crate::tapo::SUPPORTED_MODELS.iter().find(|m| h.starts_with(*m)) {
                d.model = m.to_string();
            }
        }
    }
    list
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn query_has_valid_crc() {
        let mut q = tdp_query();
        assert_eq!(q[0], 2);
        let len = u16::from_be_bytes([q[4], q[5]]) as usize;
        assert_eq!(len, q.len() - 16);
        let crc = u32::from_be_bytes([q[12], q[13], q[14], q[15]]);
        q[12..16].copy_from_slice(&0x5A6B7C8Du32.to_be_bytes());
        assert_eq!(crc, crc32fast::hash(&q));
    }

    #[test]
    fn parses_camera_reply() {
        let body = br#"{"result":{"device_id":"x","device_type":"SMART.IPCAMERA","device_model":"C510W(EU)","ip":"192.168.1.50","mac":"AA-BB-CC-DD-EE-FF","factory_default":false},"error_code":0}"#;
        let mut pkt = vec![0u8; 16];
        pkt.extend_from_slice(body);
        let d = parse_tdp_response(&pkt, "192.168.1.50".parse().unwrap()).unwrap();
        assert_eq!(d.model, "C510W(EU)");
        assert_eq!(d.mac, "AA:BB:CC:DD:EE:FF");
        assert!(d.is_camera() && d.supported());
    }

    #[test]
    fn parses_onvif() {
        let xml = "<d:XAddrs>http://192.168.1.60:2020/onvif/device_service</d:XAddrs><d:Scopes>onvif://www.onvif.org/name/TP-IPC onvif://www.onvif.org/hardware/C630</d:Scopes>";
        assert_eq!(xaddr_host(xml).unwrap(), "192.168.1.60");
        assert_eq!(scope_value(xml, "hardware/").unwrap(), "C630");
        assert!(is_tapo_onvif(xml));
        assert!(!is_tapo_onvif("<d:XAddrs>http://10.0.0.5/onvif/device_service</d:XAddrs> name/Hikvision"));
    }

    #[test]
    fn unknown_model_is_not_untested() {
        let d = Discovered { ip: "1.2.3.4".into(), sources: vec!["scan"], device_type: "SMART.IPCAMERA".into(), ..Default::default() };
        assert!(d.is_camera() && !d.untested());
    }
}
