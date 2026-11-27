//! Die beiden Anmelde-/Transportverfahren der Tapo-Kameras.
//!
//! * `Legacy`: Login mit `encrypt_type 3` (Nonce + SHA256/MD5), danach
//!   AES-128-CBC über `securePassthrough` (ältere Firmware). Ganz alte
//!   Firmware ohne Verschlüsselung wird ebenfalls unterstützt.
//! * `Tpap`: SPAKE2+-Login (`pake_register`/`pake_share`), danach
//!   AES-128-CCM als Binärkanal (neuere Firmware, z. B. C510W ab 1.3.x).

use super::crypto::*;
use super::http;
use anyhow::{anyhow, bail, Context, Result};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use serde_json::{json, Value};
use std::time::{Duration, Instant};

pub const CAMERA_USER: &str = "admin";

/// Fehler, die die Oberfläche gezielt behandeln soll.
#[derive(Debug)]
pub enum TapoError {
    InvalidAuth,
    Locked(u64),
    NeedsTpap,
    Device(i64, String),
}

impl std::fmt::Display for TapoError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            TapoError::InvalidAuth => write!(f, "{}", crate::i18n::t("err.invalid_auth")),
            TapoError::Locked(s) => {
                write!(f, "{}", crate::i18n::tf("err.locked", &[("sec", &s.to_string())]))
            }
            TapoError::NeedsTpap => write!(f, "Kamera verlangt TPAP-Login (-40211)"),
            TapoError::Device(c, m) => write!(f, "{} {c}: {m}", crate::i18n::t("err.device")),
        }
    }
}
impl std::error::Error for TapoError {}

pub fn error_code(v: &Value) -> i64 {
    v.get("error_code").and_then(|c| c.as_i64()).unwrap_or(0)
}

/// Sperrzeit aus einer Login-Antwort (falls die Kamera eine meldet).
pub fn lockout_seconds(v: &Value) -> u64 {
    for holder in [
        v.get("error_info"),
        v.get("data"),
        v.get("result").and_then(|r| r.get("data")),
    ]
    .into_iter()
    .flatten()
    {
        if let Some(s) = holder.get("sec_left").and_then(|s| s.as_u64()) {
            if s > 0 {
                return s;
            }
        }
    }
    0
}

#[derive(Clone)]
pub struct Endpoint {
    pub host: String,
    pub port: u16,
    pub timeout: Duration,
}

impl Endpoint {
    pub fn post_json(&self, path: &str, body: &Value, headers: &[(&str, String)]) -> Result<Value> {
        let data = serde_json::to_vec(body)?;
        let r = http::post(&self.host, self.port, path, "application/json; charset=UTF-8", headers, &data, self.timeout)?;
        r.json()
    }

    pub fn login(&self, params: Value) -> Result<Value> {
        self.post_json("/", &json!({"method": "login", "params": params}), &[])
    }

    /// `login/discover`: verrät bei neuer Firmware die TPAP-Parameter.
    pub fn discover_login(&self) -> Option<Value> {
        self.login(json!({"sub_method": "discover"})).ok()
    }
}

// ---------------------------------------------------------------------------
// Legacy (encrypt_type 3)
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq)]
enum HashMethod {
    Md5,
    Sha256,
}

pub struct LegacyTransport {
    ep: Endpoint,
    user: String,
    md5_pw: String,
    sha_pw: String,
    method: Option<HashMethod>,
    secure: bool,
    cnonce: String,
    stok: Option<String>,
    seq: i64,
    lsk: [u8; 16],
    ivb: [u8; 16],
}

impl LegacyTransport {
    pub fn new(ep: Endpoint, user: &str, password: &str) -> Self {
        Self {
            ep,
            user: user.to_string(),
            md5_pw: md5_hex_upper(password),
            sha_pw: sha256_hex_upper(password),
            method: None,
            secure: true,
            cnonce: String::new(),
            stok: None,
            seq: 0,
            lsk: [0; 16],
            ivb: [0; 16],
        }
    }

    fn hashed(&self) -> &str {
        match self.method {
            Some(HashMethod::Md5) => &self.md5_pw,
            _ => &self.sha_pw,
        }
    }

    fn token(&self, kind: &str, nonce: &str) -> [u8; 16] {
        let hashed_key = sha256_hex_upper(&format!("{}{}{}", self.cnonce, self.hashed(), nonce));
        let d = sha2::Digest::finalize(sha2::Digest::chain_update(
            <sha2::Sha256 as sha2::Digest>::new(),
            format!("{kind}{}{nonce}{hashed_key}", self.cnonce).as_bytes(),
        ));
        let mut out = [0u8; 16];
        out.copy_from_slice(&d[..16]);
        out
    }

    pub fn login(&mut self) -> Result<()> {
        self.stok = None;
        self.cnonce = random_hex_upper(8);
        let r = self.ep.login(json!({
            "encrypt_type": "3",
            "username": self.user,
            "cnonce": self.cnonce,
        }))?;
        let code = error_code(&r);
        if code == -40211 {
            return Err(TapoError::NeedsTpap.into());
        }
        let locked = lockout_seconds(&r);
        let data = r.get("result").and_then(|x| x.get("data"));
        let offers3 = data
            .and_then(|d| d.get("encrypt_type"))
            .map(|e| e.to_string().contains('3'))
            .unwrap_or(false);
        self.secure = code == -40413 && offers3;

        if !self.secure {
            if locked > 0 {
                return Err(TapoError::Locked(locked).into());
            }
            // Sehr alte Firmware: gehashtes Passwort im Klartext-Login.
            self.method = Some(HashMethod::Md5);
            let r = self.ep.login(json!({
                "hashed": true, "password": self.md5_pw, "username": self.user,
            }))?;
            return self.finish_plain_login(&r);
        }

        let data = data.unwrap();
        let (nonce, confirm) = match (
            data.get("nonce").and_then(|v| v.as_str()),
            data.get("device_confirm").and_then(|v| v.as_str()),
        ) {
            (Some(n), Some(c)) => (n.to_string(), c.to_string()),
            _ => {
                if locked > 0 {
                    return Err(TapoError::Locked(locked).into());
                }
                bail!("Login-Antwort ohne Nonce: {r}");
            }
        };
        let with = |pw: &str| sha256_hex_upper(&format!("{}{pw}{nonce}", self.cnonce)) + &nonce + &self.cnonce;
        self.method = if confirm == with(&self.sha_pw) {
            Some(HashMethod::Sha256)
        } else if confirm == with(&self.md5_pw) {
            Some(HashMethod::Md5)
        } else {
            if locked > 0 {
                return Err(TapoError::Locked(locked).into());
            }
            return Err(TapoError::InvalidAuth.into());
        };
        let digest = sha256_hex_upper(&format!("{}{}{}", self.hashed(), self.cnonce, nonce));
        let r = self.ep.login(json!({
            "cnonce": self.cnonce,
            "encrypt_type": "3",
            "digest_passwd": format!("{digest}{}{nonce}", self.cnonce),
            "username": self.user,
        }))?;
        let result = r.get("result");
        let Some(start_seq) = result.and_then(|x| x.get("start_seq")).and_then(|s| s.as_i64()) else {
            let l = lockout_seconds(&r);
            if l > 0 {
                return Err(TapoError::Locked(l).into());
            }
            return Err(TapoError::InvalidAuth.into());
        };
        if let Some(g) = result.and_then(|x| x.get("user_group")).and_then(|g| g.as_str()) {
            if g != "root" {
                // Verschlüsselte Steuerung mit Drittanbieter-Konto wird nicht unterstützt.
                return Err(TapoError::InvalidAuth.into());
            }
        }
        self.lsk = self.token("lsk", &nonce);
        self.ivb = self.token("ivb", &nonce);
        self.seq = start_seq;
        self.stok = Some(
            result
                .and_then(|x| x.get("stok"))
                .and_then(|s| s.as_str())
                .ok_or_else(|| anyhow!("Login ohne stok"))?
                .to_string(),
        );
        Ok(())
    }

    fn finish_plain_login(&mut self, r: &Value) -> Result<()> {
        if let Some(stok) = r.get("result").and_then(|x| x.get("stok")).and_then(|s| s.as_str()) {
            self.stok = Some(stok.to_string());
            return Ok(());
        }
        let l = lockout_seconds(r);
        if l > 0 {
            return Err(TapoError::Locked(l).into());
        }
        Err(TapoError::InvalidAuth.into())
    }

    fn encrypt(&self, data: &[u8]) -> Vec<u8> {
        use cbc::cipher::{block_padding::Pkcs7, BlockEncryptMut, KeyIvInit};
        cbc::Encryptor::<aes::Aes128>::new(&self.lsk.into(), &self.ivb.into()).encrypt_padded_vec_mut::<Pkcs7>(data)
    }

    fn decrypt(&self, data: &[u8]) -> Result<Vec<u8>> {
        use cbc::cipher::{block_padding::Pkcs7, BlockDecryptMut, KeyIvInit};
        cbc::Decryptor::<aes::Aes128>::new(&self.lsk.into(), &self.ivb.into())
            .decrypt_padded_vec_mut::<Pkcs7>(data)
            .map_err(|_| anyhow!("Antwort nicht entschlüsselbar (Padding)"))
    }

    fn send_once(&mut self, request: &Value) -> Result<Value> {
        if self.stok.is_none() {
            self.login()?;
        }
        let path = format!("/stok={}/ds", self.stok.as_deref().unwrap_or(""));
        if !self.secure {
            return self.ep.post_json(&path, request, &[]);
        }
        let inner = serde_json::to_vec(request)?;
        let full = json!({
            "method": "securePassthrough",
            "params": {"request": B64.encode(self.encrypt(&inner))},
        });
        let body = serde_json::to_string(&full)?;
        let tag1 = sha256_hex_upper(&format!("{}{}", self.hashed(), self.cnonce));
        let tag = sha256_hex_upper(&format!("{tag1}{body}{}", self.seq));
        let headers = [("Seq", self.seq.to_string()), ("Tapo_tag", tag)];
        self.seq += 1;
        let r = http::post(
            &self.ep.host, self.ep.port, &path, "application/json; charset=UTF-8",
            &headers, body.as_bytes(), self.ep.timeout,
        )?;
        let v = r.json()?;
        if let Some(enc) = v.get("result").and_then(|x| x.get("response")).and_then(|x| x.as_str()) {
            let plain = self.decrypt(&B64.decode(enc)?)?;
            return serde_json::from_slice(&plain).context("Entschlüsselte Antwort ist kein JSON");
        }
        Ok(v)
    }

    pub fn send(&mut self, request: &Value) -> Result<Value> {
        let mut last = None;
        for attempt in 0..2 {
            match self.send_once(request) {
                Ok(v) => {
                    let c = error_code(&v);
                    if attempt == 0 && matches!(c, -40401 | -1 | -40413) {
                        // Sitzung abgelaufen → neu anmelden
                        self.stok = None;
                        last = Some(v);
                        continue;
                    }
                    return Ok(v);
                }
                Err(e) if e.downcast_ref::<TapoError>().is_some() => return Err(e),
                Err(e) => {
                    self.stok = None;
                    if attempt == 1 {
                        return Err(e);
                    }
                }
            }
        }
        Ok(last.unwrap_or(Value::Null))
    }
}

// ---------------------------------------------------------------------------
// TPAP (SPAKE2+, AES-128-CCM)
// ---------------------------------------------------------------------------

pub struct TpapTransport {
    ep: Endpoint,
    password: String,
    info: Value,
    stok: Option<String>,
    seq: u32,
    key: [u8; 16],
    nonce: [u8; 12],
    expires: Instant,
    passcode_index: Option<usize>,
    had_session: bool,
}

impl TpapTransport {
    pub fn new(ep: Endpoint, password: &str, tpap_info: Option<Value>) -> Self {
        let passcode_index = passcode_cache_get(&ep.host);
        Self {
            ep,
            password: password.to_string(),
            info: tpap_info.unwrap_or(Value::Null),
            stok: None,
            seq: 0,
            key: [0; 16],
            nonce: [0; 12],
            expires: Instant::now(),
            passcode_index,
            had_session: false,
        }
    }

    fn username(&self) -> String {
        if self.info.get("user_hash_type").and_then(|v| v.as_i64()) == Some(1) {
            sha256_hex_upper(CAMERA_USER)
        } else {
            md5_hex(CAMERA_USER)
        }
    }

    fn logged_in(&self) -> bool {
        self.stok.is_some() && Instant::now() < self.expires
    }

    pub fn login(&mut self) -> Result<()> {
        if self.password.is_empty() {
            return Err(TapoError::InvalidAuth.into());
        }
        if self.info.is_null() {
            self.info = self
                .ep
                .discover_login()
                .and_then(|d| d.get("result").and_then(|r| r.get("tpap")).cloned())
                .unwrap_or(json!({}));
        }
        // Gleiche Kandidaten und Reihenfolge wie die App.
        let passcodes = [md5_hex(&self.password), sha256_hex_upper(&self.password)];
        // Bekannter Passcode zuerst (spart Fehlversuche, die zur Sperre zählen)
        let attempts: Vec<usize> = match self.passcode_index {
            // Manche Kameras lehnen das erste pake_share nach Sitzungsende ab
            // und akzeptieren denselben Passcode Sekunden später (pytapo, C200).
            Some(i) if i < 2 && self.had_session => vec![i, i],
            Some(i) if i < 2 => vec![i, 1 - i],
            _ => vec![0, 1],
        };
        let mut last: Option<anyhow::Error> = None;
        for (n, idx) in attempts.iter().enumerate() {
            if n > 0 && attempts[n - 1] == *idx {
                std::thread::sleep(Duration::from_secs(2));
            }
            match self.login_with(&passcodes[*idx]) {
                Ok(()) => {
                    if self.passcode_index != Some(*idx) {
                        passcode_cache_set(&self.ep.host, *idx);
                    }
                    self.passcode_index = Some(*idx);
                    self.had_session = true;
                    return Ok(());
                }
                Err(e) => {
                    let refused = matches!(e.downcast_ref::<TapoError>(), Some(TapoError::Device(-40401, _)));
                    if !refused {
                        return Err(e);
                    }
                    last = Some(e);
                }
            }
        }
        let _ = last;
        Err(TapoError::InvalidAuth.into())
    }

    fn login_with(&mut self, passcode: &str) -> Result<()> {
        let user_random = random_bytes(32);
        let reg = self.ep.login(json!({
            "sub_method": "pake_register",
            "username": self.username(),
            "user_random": B64.encode(&user_random),
            "cipher_suites": [1],
            "encryption": ["aes_128_ccm"],
            "passcode_type": "userpw",
        }))?;
        let Some(result) = reg.get("result") else {
            let l = lockout_seconds(&reg);
            if l > 0 {
                return Err(TapoError::Locked(l).into());
            }
            return Err(TapoError::Device(error_code(&reg), "pake_register".into()).into());
        };
        let credential = apply_extra_crypt(passcode, result.get("extra_crypt"))?;
        let client = Spake2pClient::new(result, &user_random, &credential)?;
        let share = self.ep.login(json!({
            "sub_method": "pake_share",
            "user_share": B64.encode(&client.user_share),
            "user_confirm": B64.encode(&client.user_confirm),
        }))?;
        let Some(sr) = share.get("result") else {
            let l = lockout_seconds(&share);
            if l > 0 {
                return Err(TapoError::Locked(l).into());
            }
            return Err(TapoError::Device(error_code(&share), "pake_share".into()).into());
        };
        let dev_confirm = B64.decode(sr.get("dev_confirm").and_then(|v| v.as_str()).unwrap_or(""))?;
        if !client.device_confirm_ok(&dev_confirm) {
            bail!("Gerätebestätigung (dev_confirm) passt nicht");
        }
        let (key, nonce) = client.session_key_and_nonce();
        self.key = key;
        self.nonce = nonce;
        self.stok = Some(sr.get("stok").and_then(|v| v.as_str()).ok_or_else(|| anyhow!("kein stok"))?.to_string());
        self.seq = sr
            .get("start_seq")
            .and_then(|v| v.as_u64().or_else(|| v.as_str().and_then(|s| s.parse().ok())))
            .unwrap_or(1) as u32;
        let exp = sr
            .get("expired")
            .and_then(|v| v.as_u64().or_else(|| v.as_str().and_then(|s| s.parse().ok())))
            .unwrap_or(3600);
        self.expires = Instant::now() + Duration::from_secs(exp.max(30));
        Ok(())
    }

    fn nonce_for(&self, seq: u32) -> [u8; 12] {
        let mut n = [0u8; 12];
        n[..8].copy_from_slice(&self.nonce[..8]);
        n[8..].copy_from_slice(&seq.to_be_bytes());
        n
    }

    fn round_trip(&mut self, payload: &[u8]) -> Result<Value> {
        use ccm::aead::{generic_array::GenericArray, Aead, KeyInit};
        type Aes128Ccm = ccm::Ccm<aes::Aes128, ccm::consts::U16, ccm::consts::U12>;
        let cipher = Aes128Ccm::new(GenericArray::from_slice(&self.key));
        let seq = self.seq;
        self.seq = self.seq.wrapping_add(1);
        let ct = cipher
            .encrypt(GenericArray::from_slice(&self.nonce_for(seq)), payload)
            .map_err(|_| anyhow!("CCM-Verschlüsselung fehlgeschlagen"))?;
        let mut body = seq.to_be_bytes().to_vec();
        body.extend_from_slice(&ct);
        let path = format!("/stok={}/ds", self.stok.as_deref().unwrap_or(""));
        let r = http::post(&self.ep.host, self.ep.port, &path, "application/octet-stream", &[], &body, self.ep.timeout)?;
        let raw = r.body;
        if raw.first() == Some(&b'{') {
            let v: Value = serde_json::from_slice(&raw).unwrap_or(Value::Null);
            return Err(TapoError::Device(error_code(&v), "request refused".into()).into());
        }
        if raw.len() < 20 {
            bail!("Zu kurze Antwort ({} Byte, HTTP {})", raw.len(), r.status);
        }
        let rseq = u32::from_be_bytes([raw[0], raw[1], raw[2], raw[3]]);
        let plain = cipher
            .decrypt(GenericArray::from_slice(&self.nonce_for(rseq)), &raw[4..])
            .map_err(|_| anyhow!("Antwort konnte nicht authentifiziert werden"))?;
        Ok(serde_json::from_slice(&plain)?)
    }

    pub fn send(&mut self, request: &Value) -> Result<Value> {
        // Der /ds-Kanal nimmt nur multipleRequest an.
        let single = request.get("method").and_then(|m| m.as_str()) != Some("multipleRequest");
        let inner = if single {
            json!({"method": "multipleRequest", "params": {"requests": [request]}})
        } else {
            request.clone()
        };
        let payload = serde_json::to_vec(&inner)?;
        let mut response = Value::Null;
        for attempt in 0..2 {
            if !self.logged_in() {
                self.login()?;
            }
            match self.round_trip(&payload) {
                Ok(v) => {
                    response = v;
                    break;
                }
                Err(e) => {
                    self.stok = None;
                    let session_err = matches!(
                        e.downcast_ref::<TapoError>(),
                        Some(TapoError::Device(-40401 | -40421, _))
                    ) || e.downcast_ref::<TapoError>().is_none();
                    if attempt == 1 || !session_err {
                        return Err(e);
                    }
                }
            }
        }
        if single {
            if let Some(first) = response
                .get("result")
                .and_then(|r| r.get("responses"))
                .and_then(|r| r.as_array())
                .and_then(|a| a.first())
            {
                return Ok(first.clone());
            }
        }
        Ok(response)
    }
}

/// Merkt sich pro Kamera, welche Passcode-Variante (MD5/SHA256) funktioniert hat.
fn passcode_cache_path() -> Option<std::path::PathBuf> {
    crate::config::config_path().map(|p| p.with_file_name("tpap_cache.json"))
}
fn passcode_cache_get(host: &str) -> Option<usize> {
    let s = std::fs::read_to_string(passcode_cache_path()?).ok()?;
    let v: Value = serde_json::from_str(&s).ok()?;
    v.get(host)?.as_u64().map(|x| x as usize)
}
fn passcode_cache_set(host: &str, idx: usize) {
    let Some(p) = passcode_cache_path() else { return };
    let mut v: Value = std::fs::read_to_string(&p).ok().and_then(|s| serde_json::from_str(&s).ok()).unwrap_or(json!({}));
    v[host] = json!(idx);
    if let Some(d) = p.parent() {
        let _ = std::fs::create_dir_all(d);
    }
    let _ = std::fs::write(&p, v.to_string());
}

// ---------------------------------------------------------------------------

pub enum Transport {
    Legacy(LegacyTransport),
    Tpap(TpapTransport),
}

impl Transport {
    pub fn name(&self) -> &'static str {
        match self {
            Transport::Legacy(l) if !l.secure => "Legacy (unverschlüsselt)",
            Transport::Legacy(_) => "encrypt_type 3 / AES-CBC",
            Transport::Tpap(_) => "TPAP / SPAKE2+ / AES-CCM",
        }
    }

    /// Ermittelt das passende Verfahren und meldet sich an.
    pub fn connect(host: &str, port: u16, user: &str, password: &str) -> Result<Self> {
        let ep = Endpoint { host: host.to_string(), port, timeout: Duration::from_secs(8) };
        let disc = ep.discover_login();
        if let Some(info) = disc
            .as_ref()
            .and_then(|d| d.get("result"))
            .and_then(|r| r.get("tpap"))
            .filter(|t| t.get("pake").map(|p| p.to_string().contains('2')).unwrap_or(false))
        {
            log::info!("{host}: TPAP-Login (laut discover)");
            let mut t = TpapTransport::new(ep, password, Some(info.clone()));
            t.login()?;
            return Ok(Transport::Tpap(t));
        }
        let mut l = LegacyTransport::new(ep.clone(), user, password);
        match l.login() {
            Ok(()) => Ok(Transport::Legacy(l)),
            Err(e) if matches!(e.downcast_ref::<TapoError>(), Some(TapoError::NeedsTpap)) => {
                log::info!("{host}: TPAP-Login (Legacy-Login mit -40211 abgelehnt)");
                let mut t = TpapTransport::new(ep, password, None);
                t.info = json!({});
                t.login()?;
                Ok(Transport::Tpap(t))
            }
            Err(e) => Err(e),
        }
    }

    pub fn send(&mut self, request: &Value) -> Result<Value> {
        match self {
            Transport::Legacy(t) => t.send(request),
            Transport::Tpap(t) => t.send(request),
        }
    }
}
