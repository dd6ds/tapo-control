//! Hilfsfunktionen: Hashes, SHA-256-crypt und SPAKE2+ (P-256) für den
//! TPAP-Login neuerer Tapo-Firmware.
//!
//! Die SPAKE2+-Details (Transkript, Schlüsselableitung, Passwort-Shadow)
//! folgen pytapo (`transport/tpap/spake2p.py`), das wiederum auf dem
//! Reverse Engineering von https://github.com/freeKC/tapo-v4-protocol basiert.

use anyhow::{anyhow, bail, Result};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use md5::Md5;
use p256::elliptic_curve::sec1::{FromEncodedPoint, ToEncodedPoint};
use p256::elliptic_curve::Field;
use p256::{AffinePoint, EncodedPoint, ProjectivePoint, Scalar};
use sha2::{Digest, Sha256};

type HmacSha256 = Hmac<Sha256>;

pub fn md5_hex(s: &str) -> String {
    hex::encode(Md5::digest(s.as_bytes()))
}
pub fn md5_hex_upper(s: &str) -> String {
    md5_hex(s).to_uppercase()
}
pub fn sha256_hex_upper(s: &str) -> String {
    hex::encode_upper(Sha256::digest(s.as_bytes()))
}
#[allow(dead_code)]
pub fn sha256_hex_upper_bytes(b: &[u8]) -> String {
    hex::encode_upper(Sha256::digest(b))
}
pub fn sha1_hex(s: &str) -> String {
    hex::encode(sha1::Sha1::digest(s.as_bytes()))
}

pub fn random_hex_upper(n_bytes: usize) -> String {
    use rand::RngCore;
    let mut b = vec![0u8; n_bytes];
    rand::thread_rng().fill_bytes(&mut b);
    hex::encode_upper(b)
}

pub fn random_bytes(n: usize) -> Vec<u8> {
    use rand::RngCore;
    let mut b = vec![0u8; n];
    rand::thread_rng().fill_bytes(&mut b);
    b
}

// ---------------------------------------------------------------------------
// SHA-256-crypt ("$5$", Drepper) wie Spake2pExtraCryptBean.sha256Shadow
// ---------------------------------------------------------------------------

const CRYPT_B64: &[u8] = b"./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
const CRYPT_ORDER: [(usize, usize, usize); 10] = [
    (0, 10, 20),
    (21, 1, 11),
    (12, 22, 2),
    (3, 13, 23),
    (24, 4, 14),
    (15, 25, 5),
    (6, 16, 26),
    (27, 7, 17),
    (18, 28, 8),
    (9, 19, 29),
];

fn to64(mut v: u32, n: usize, out: &mut String) {
    for _ in 0..n {
        out.push(CRYPT_B64[(v & 0x3f) as usize] as char);
        v >>= 6;
    }
}

fn repeat(d: &[u8], len: usize) -> Vec<u8> {
    d.iter().copied().cycle().take(len).collect()
}

pub fn sha256_crypt(key: &str, prefix: &str) -> String {
    let mut rest = prefix.strip_prefix("$5$").unwrap_or(prefix);
    let mut rounds: u64 = 5000;
    let mut explicit = false;
    if let Some(r) = rest.strip_prefix("rounds=") {
        if let Some((head, tail)) = r.split_once('$') {
            if !tail.is_empty() {
                rounds = head.parse::<u64>().unwrap_or(5000).clamp(1000, 999_999_999);
                rest = tail;
                explicit = true;
            }
        }
    }
    let end = match rest.find('$') {
        Some(e) if e > 0 => e,
        _ => rest.len(),
    };
    let salt = &rest[..end.min(16).min(rest.len())];
    let k = key.as_bytes();
    let s = salt.as_bytes();

    let b = Sha256::new().chain_update(k).chain_update(s).chain_update(k).finalize();
    let mut a = Sha256::new();
    a.update(k);
    a.update(s);
    a.update(repeat(&b, k.len()));
    let mut n = k.len();
    while n > 0 {
        if n & 1 == 1 {
            a.update(b);
        } else {
            a.update(k);
        }
        n >>= 1;
    }
    let a = a.finalize();
    let mut dp = Sha256::new();
    for _ in 0..k.len() {
        dp.update(k);
    }
    let p = repeat(&dp.finalize(), k.len());
    let mut ds = Sha256::new();
    for _ in 0..(16 + a[0] as usize) {
        ds.update(s);
    }
    let sb = repeat(&ds.finalize(), s.len());

    let mut c: Vec<u8> = a.to_vec();
    for i in 0..rounds {
        let mut h = Sha256::new();
        if i & 1 == 1 {
            h.update(&p);
        } else {
            h.update(&c);
        }
        if i % 3 != 0 {
            h.update(&sb);
        }
        if i % 7 != 0 {
            h.update(&p);
        }
        if i & 1 == 1 {
            h.update(&c);
        } else {
            h.update(&p);
        }
        c = h.finalize().to_vec();
    }
    let mut enc = String::new();
    for (x, y, z) in CRYPT_ORDER {
        to64(((c[x] as u32) << 16) | ((c[y] as u32) << 8) | c[z] as u32, 4, &mut enc);
    }
    to64(((c[31] as u32) << 8) | c[30] as u32, 3, &mut enc);
    let rp = if explicit { format!("rounds={rounds}$") } else { String::new() };
    format!("$5${rp}{salt}${enc}")
}

/// Wendet das von der Kamera verlangte `extra_crypt` auf den Passcode an.
pub fn apply_extra_crypt(passcode: &str, extra: Option<&serde_json::Value>) -> Result<String> {
    let Some(extra) = extra.filter(|v| !v.is_null()) else {
        return Ok(passcode.to_string());
    };
    let kind = extra.get("type").and_then(|v| v.as_str()).unwrap_or("").to_lowercase();
    if kind.is_empty() {
        return Ok(passcode.to_string());
    }
    let params = extra.get("params").cloned().unwrap_or_default();
    if kind == "password_shadow" {
        let id = params
            .get("passwd_id")
            .and_then(|v| v.as_i64().or_else(|| v.as_str().and_then(|s| s.parse().ok())))
            .unwrap_or(0);
        return match id {
            5 => {
                let prefix = params.get("passwd_prefix").and_then(|v| v.as_str()).unwrap_or("");
                Ok(sha256_crypt(passcode, prefix))
            }
            2 => Ok(sha1_hex(passcode)),
            _ => bail!("Nicht unterstützte password_shadow passwd_id {id}"),
        };
    }
    bail!("Nicht unterstützter extra_crypt-Typ {kind:?}")
}

// ---------------------------------------------------------------------------
// SPAKE2+ (P-256, RFC 9383 M/N)
// ---------------------------------------------------------------------------

const M_HEX: &str = "02886e2f97ace46e55ba9dd7242579f2993b64e16ef3dcab95afd497333d8fa12f";
const N_HEX: &str = "03d8bbd6c639c62937b04d997f38c3770719c629d7014d49a24b4f98baa1292b49";

fn decode_point(b: &[u8]) -> Result<ProjectivePoint> {
    let ep = EncodedPoint::from_bytes(b).map_err(|_| anyhow!("Ungültiger Punkt"))?;
    let ap: Option<AffinePoint> = AffinePoint::from_encoded_point(&ep).into();
    Ok(ProjectivePoint::from(ap.ok_or_else(|| anyhow!("Punkt nicht auf der Kurve"))?))
}

pub fn encode_point(p: &ProjectivePoint) -> Vec<u8> {
    p.to_affine().to_encoded_point(false).as_bytes().to_vec()
}

fn m_point() -> ProjectivePoint {
    decode_point(&hex::decode(M_HEX).unwrap()).unwrap()
}
fn n_point() -> ProjectivePoint {
    decode_point(&hex::decode(N_HEX).unwrap()).unwrap()
}

/// Big-Endian-Bytes beliebiger Länge modulo n reduzieren.
fn scalar_from_be_mod_n(bytes: &[u8]) -> Scalar {
    let base = Scalar::from(256u64);
    bytes.iter().fold(Scalar::ZERO, |acc, b| acc * base + Scalar::from(*b as u64))
}

fn len_prefixed(chunks: &[&[u8]]) -> Vec<u8> {
    let mut out = Vec::new();
    for c in chunks {
        out.extend_from_slice(&(c.len() as u64).to_le_bytes());
        out.extend_from_slice(c);
    }
    out
}

fn hkdf(ikm: &[u8], salt: Option<&[u8]>, info: &[u8], len: usize) -> Vec<u8> {
    let hk = Hkdf::<Sha256>::new(salt, ikm);
    let mut out = vec![0u8; len];
    hk.expand(info, &mut out).expect("HKDF-Länge");
    out
}

fn hmac(key: &[u8], data: &[u8]) -> Vec<u8> {
    let mut m = <HmacSha256 as Mac>::new_from_slice(key).unwrap();
    m.update(data);
    m.finalize().into_bytes().to_vec()
}

/// Aus Passwort/Salt die SPAKE2+-Werte w0, w1 ableiten (PBKDF2-HMAC-SHA256, 80 Byte).
pub fn derive_w0_w1(credential: &str, salt: &[u8], iterations: u32) -> (Scalar, Scalar) {
    let mut dk = [0u8; 80];
    pbkdf2::pbkdf2_hmac::<Sha256>(credential.as_bytes(), salt, iterations, &mut dk);
    (scalar_from_be_mod_n(&dk[..40]), scalar_from_be_mod_n(&dk[40..]))
}

pub struct Spake2pClient {
    pub user_share: Vec<u8>,
    pub user_confirm: Vec<u8>,
    kcb: Vec<u8>,
    shared_key: Vec<u8>,
}

/// Gemeinsamer Teil von Client und (Test-)Gerät: Transkript → Schlüssel.
pub fn spake2p_keys(
    context: &[u8],
    x_enc: &[u8],
    y_enc: &[u8],
    z_enc: &[u8],
    v_enc: &[u8],
    w0: &Scalar,
) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    let m = encode_point(&m_point());
    let n = encode_point(&n_point());
    let w0b = w0.to_bytes();
    let transcript = len_prefixed(&[context, b"", b"", &m, &n, x_enc, y_enc, z_enc, v_enc, &w0b]);
    let ke = Sha256::digest(&transcript);
    let conf = hkdf(&ke, None, b"ConfirmationKeys", 64);
    let shared = hkdf(&ke, None, b"SharedKey", 32);
    (conf[..32].to_vec(), conf[32..].to_vec(), shared)
}

pub fn spake2p_context(user_random: &[u8], dev_random: &[u8]) -> Vec<u8> {
    Sha256::new()
        .chain_update(b"PAKE V1")
        .chain_update(user_random)
        .chain_update(dev_random)
        .finalize()
        .to_vec()
}

impl Spake2pClient {
    /// `register` ist das `result`-Objekt der pake_register-Antwort.
    pub fn new(register: &serde_json::Value, user_random: &[u8], credential: &str) -> Result<Self> {
        let get = |k: &str| -> Result<Vec<u8>> {
            let s = register
                .get(k)
                .and_then(|v| v.as_str())
                .ok_or_else(|| anyhow!("pake_register: Feld {k} fehlt"))?;
            Ok(B64.decode(s)?)
        };
        let dev_salt = get("dev_salt")?;
        let dev_share = get("dev_share")?;
        let dev_random = get("dev_random")?;
        let iterations = register
            .get("iterations")
            .and_then(|v| v.as_u64().or_else(|| v.as_str().and_then(|s| s.parse().ok())))
            .ok_or_else(|| anyhow!("pake_register: iterations fehlt"))? as u32;

        let (w0, w1) = derive_w0_w1(credential, &dev_salt, iterations);
        let y = decode_point(&dev_share)?;
        let x = Scalar::random(&mut rand::rngs::OsRng);
        let x_pt = ProjectivePoint::GENERATOR * x + m_point() * w0;
        let h = y - n_point() * w0;
        let x_enc = encode_point(&x_pt);
        let y_enc = encode_point(&y);
        let context = spake2p_context(user_random, &dev_random);
        let z = encode_point(&(h * x));
        let v = encode_point(&(h * w1));
        let (kca, kcb, shared_key) = spake2p_keys(&context, &x_enc, &y_enc, &z, &v, &w0);
        let user_confirm = hmac(&kca, &y_enc);
        Ok(Self { user_share: x_enc, user_confirm, kcb, shared_key })
    }

    pub fn device_confirm_ok(&self, dev_confirm: &[u8]) -> bool {
        let mut m = <HmacSha256 as Mac>::new_from_slice(&self.kcb).unwrap();
        m.update(&self.user_share);
        m.verify_slice(dev_confirm).is_ok()
    }

    /// (AES-128-Schlüssel, 12-Byte-Basisnonce) für den verschlüsselten Kanal.
    pub fn session_key_and_nonce(&self) -> ([u8; 16], [u8; 12]) {
        session_key_and_nonce(&self.shared_key)
    }
}

pub fn session_key_and_nonce(shared_key: &[u8]) -> ([u8; 16], [u8; 12]) {
    let k = hkdf(shared_key, Some(b"tp-kdf-salt-aes128-key"), b"tp-kdf-info-aes128-key", 32);
    let n = hkdf(shared_key, Some(b"tp-kdf-salt-aes128-iv"), b"tp-kdf-info-aes128-iv", 32);
    let mut key = [0u8; 16];
    key.copy_from_slice(&k[..16]);
    let mut nonce = [0u8; 12];
    nonce.copy_from_slice(&n[..12]);
    (key, nonce)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hashes() {
        assert_eq!(md5_hex("admin"), "21232f297a57a5a743894a0e4a801fc3");
        assert_eq!(
            sha256_hex_upper("admin"),
            "8C6976E5B5410415BDE908BD4DEE15DFB167A9C873FC4BB8A81F6F2AB448A918"
        );
    }

    #[test]
    fn sha256_crypt_reference() {
        // Referenzwerte aus `openssl passwd -5` (identisch mit pytapo)
        assert_eq!(
            sha256_crypt("Hello world!", "$5$saltstring"),
            "$5$saltstring$5B8vYYiY.CVt1RlTTf8KbXBH3hsxY/GNooZaBBGWEc5"
        );
        assert_eq!(
            sha256_crypt("Hello world!", "$5$rounds=10000$saltstringsaltstring"),
            "$5$rounds=10000$saltstringsaltst$3xv.VbSHBb41AL9AvLeujZkZRBAwqFMz2.opqey6IcA"
        );
    }

    #[test]
    fn scalar_reduction_matches_small_values() {
        let s = scalar_from_be_mod_n(&[0x01, 0x00]);
        assert_eq!(s, Scalar::from(256u64));
    }

    #[test]
    fn spake2p_roundtrip_against_device_side() {
        // Gerät simulieren: L = w1*G, Y = y*G + w0*N
        let cred = "geheim";
        let salt = b"saltsaltsaltsalt";
        let (w0, w1) = derive_w0_w1(cred, salt, 1000);
        let yv = Scalar::random(&mut rand::rngs::OsRng);
        let y_pt = ProjectivePoint::GENERATOR * yv + n_point() * w0;
        let dev_random = random_bytes(32);
        let user_random = random_bytes(32);
        let reg = serde_json::json!({
            "dev_salt": B64.encode(salt),
            "dev_share": B64.encode(encode_point(&y_pt)),
            "dev_random": B64.encode(&dev_random),
            "iterations": 1000,
        });
        let c = Spake2pClient::new(&reg, &user_random, cred).unwrap();
        // Geräteseite
        let x_pt = decode_point(&c.user_share).unwrap();
        let z = encode_point(&((x_pt - m_point() * w0) * yv));
        let v = encode_point(&((ProjectivePoint::GENERATOR * w1) * yv));
        let ctx = spake2p_context(&user_random, &dev_random);
        let (kca, kcb, shared) =
            spake2p_keys(&ctx, &c.user_share, &encode_point(&y_pt), &z, &v, &w0);
        assert_eq!(hmac(&kca, &encode_point(&y_pt)), c.user_confirm);
        assert!(c.device_confirm_ok(&hmac(&kcb, &c.user_share)));
        assert_eq!(c.session_key_and_nonce(), session_key_and_nonce(&shared));
    }
}
