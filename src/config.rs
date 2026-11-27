//! Gespeicherte Kameras und Einstellungen (JSON im Konfigurationsverzeichnis).
//! Linux/FreeBSD: ~/.config/tapo-control, macOS: ~/Library/Application Support/…,
//! Windows: %APPDATA%\tapo-control

use serde::{Deserialize, Serialize};
use std::path::PathBuf;

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct SavedCamera {
    pub name: String,
    pub host: String,
    #[serde(default)]
    pub model: String,
    #[serde(default)]
    pub mac: String,
    /// Tapo-Cloud-Passwort (für die Steuerung). Leer = bei jedem Start fragen.
    #[serde(default)]
    pub password: String,
    /// Kamerakonto (für RTSP-Livebild)
    #[serde(default)]
    pub rtsp_user: String,
    #[serde(default)]
    pub rtsp_password: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Config {
    #[serde(default)]
    pub language: Option<String>,
    #[serde(default)]
    pub cameras: Vec<SavedCamera>,
    #[serde(default)]
    pub live_hd: bool,
    #[serde(default = "default_step")]
    pub ptz_step: i32,
}

fn default_step() -> i32 {
    10
}

impl Default for Config {
    fn default() -> Self {
        Self { language: None, cameras: vec![], live_hd: false, ptz_step: 10 }
    }
}

pub fn config_path() -> Option<PathBuf> {
    directories::ProjectDirs::from("de", "dd6ds", "tapo-control").map(|d| d.config_dir().join("config.json"))
}

impl Config {
    pub fn load() -> Self {
        config_path()
            .and_then(|p| std::fs::read_to_string(p).ok())
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default()
    }

    pub fn save(&self) -> anyhow::Result<()> {
        let Some(p) = config_path() else { return Ok(()) };
        if let Some(dir) = p.parent() {
            std::fs::create_dir_all(dir)?;
        }
        std::fs::write(&p, serde_json::to_string_pretty(self)?)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            // enthält ggf. Passwörter → nur für den Benutzer lesbar
            let _ = std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600));
        }
        Ok(())
    }

    pub fn upsert(&mut self, cam: SavedCamera) {
        if let Some(c) = self.cameras.iter_mut().find(|c| c.host == cam.host || (!cam.mac.is_empty() && c.mac == cam.mac)) {
            *c = cam;
        } else {
            self.cameras.push(cam);
        }
    }
}
