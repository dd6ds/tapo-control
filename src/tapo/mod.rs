pub mod camera;
pub mod crypto;
pub mod http;
pub mod transport;

pub use camera::{Camera, DeviceInfo, Direction, NightVision};

/// Modelle, für die das Programm gezielt entwickelt wurde.
pub const SUPPORTED_MODELS: &[&str] = &["C510W", "C630"];

pub fn is_supported_model(model: &str) -> bool {
    let m = model.to_uppercase();
    SUPPORTED_MODELS.iter().any(|s| m.starts_with(s))
}

/// RTSP-URL (Kamerakonto aus der Tapo-App → Erweiterte Einstellungen → Kamerakonto).
pub fn rtsp_url(host: &str, user: &str, password: &str, hd: bool) -> String {
    let enc = |s: &str| {
        s.bytes()
            .map(|b| match b {
                b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => (b as char).to_string(),
                _ => format!("%{b:02X}"),
            })
            .collect::<String>()
    };
    let stream = if hd { "stream1" } else { "stream2" };
    if user.is_empty() {
        format!("rtsp://{host}:554/{stream}")
    } else {
        format!("rtsp://{}:{}@{host}:554/{stream}", enc(user), enc(password))
    }
}
