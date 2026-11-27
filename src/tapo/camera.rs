//! High-Level-API einer Tapo-Kamera (Methodennamen wie in der Tapo-App bzw. pytapo).

use super::transport::{error_code, TapoError, Transport, CAMERA_USER};
use anyhow::{anyhow, Result};
use serde_json::{json, Value};

#[allow(dead_code)]
pub struct Camera {
    pub host: String,
    transport: Transport,
}

#[derive(Debug, Clone, Default)]
#[allow(dead_code)]
pub struct DeviceInfo {
    pub model: String,
    pub alias: String,
    pub firmware: String,
    pub hardware: String,
    pub mac: String,
    pub device_type: String,
    pub raw: Value,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NightVision {
    Auto,
    On,
    Off,
}

impl NightVision {
    pub fn as_str(self) -> &'static str {
        match self {
            NightVision::Auto => "auto",
            NightVision::On => "on",
            NightVision::Off => "off",
        }
    }
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "auto" | "md_night_vision" => Some(Self::Auto),
            "on" | "inf_night_vision" => Some(Self::On),
            "off" | "wtl_night_vision" => Some(Self::Off),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Direction {
    Up,
    Down,
    Left,
    Right,
}

fn on_off(b: bool) -> &'static str {
    if b {
        "on"
    } else {
        "off"
    }
}

fn is_on(v: Option<&Value>) -> Option<bool> {
    v.and_then(|x| x.as_str()).map(|s| s == "on")
}

/// Navigiert durch verschachteltes JSON: `path(&v, &["a","b"])`.
pub fn path<'a>(v: &'a Value, keys: &[&str]) -> Option<&'a Value> {
    keys.iter().try_fold(v, |cur, k| cur.get(*k))
}

#[allow(dead_code)]
impl Camera {
    pub fn connect(host: &str, password: &str) -> Result<Self> {
        Self::connect_with(host, 443, CAMERA_USER, password)
    }

    pub fn connect_with(host: &str, port: u16, user: &str, password: &str) -> Result<Self> {
        let transport = Transport::connect(host, port, user, password)?;
        Ok(Self { host: host.to_string(), transport })
    }

    pub fn protocol_name(&self) -> &'static str {
        self.transport.name()
    }

    /// Rohe Anfrage (wie pytapo `performRequest`).
    pub fn perform(&mut self, request: Value) -> Result<Value> {
        let r = self.transport.send(&request)?;
        let c = error_code(&r);
        if c != 0 {
            return Err(TapoError::Device(c, error_text(c)).into());
        }
        Ok(r)
    }

    /// Einzelne Funktion über `multipleRequest` (wie pytapo `executeFunction`).
    pub fn execute(&mut self, method: &str, params: Value) -> Result<Value> {
        let r = self.perform(json!({
            "method": "multipleRequest",
            "params": {"requests": [{"method": method, "params": params}]}
        }))?;
        let first = path(&r, &["result", "responses"])
            .and_then(|a| a.as_array())
            .and_then(|a| a.first())
            .cloned()
            .ok_or_else(|| anyhow!("Leere Antwort auf {method}"))?;
        let c = error_code(&first);
        if c != 0 {
            let msg = first.get("err_msg").and_then(|m| m.as_str()).map(String::from).unwrap_or_else(|| error_text(c));
            return Err(TapoError::Device(c, format!("{method}: {msg}")).into());
        }
        Ok(first.get("result").cloned().unwrap_or(first))
    }

    // ---- Info ------------------------------------------------------------

    pub fn device_info(&mut self) -> Result<DeviceInfo> {
        let r = self.execute("getDeviceInfo", json!({"device_info": {"name": ["basic_info"]}}))?;
        let b = path(&r, &["device_info", "basic_info"]).cloned().unwrap_or_default();
        let s = |k: &str| b.get(k).and_then(|v| v.as_str()).unwrap_or("").to_string();
        Ok(DeviceInfo {
            model: s("device_model"),
            alias: s("device_alias"),
            firmware: s("sw_version"),
            hardware: s("hw_version"),
            mac: s("mac"),
            device_type: s("device_type"),
            raw: b,
        })
    }

    pub fn sd_card(&mut self) -> Result<Value> {
        let r = self.execute("getSdCardStatus", json!({"harddisk_manage": {"table": ["hd_info"]}}))?;
        Ok(path(&r, &["harddisk_manage", "hd_info"]).cloned().unwrap_or(r))
    }

    pub fn clock(&mut self) -> Result<Value> {
        self.execute("getClockStatus", json!({"system": {"name": "clock_status"}}))
    }

    // ---- Schwenken / Neigen ---------------------------------------------

    /// Relative Bewegung (wie Joystick in der App). Werte typ. -50..50.
    pub fn move_motor(&mut self, x: i32, y: i32) -> Result<()> {
        self.execute("motorMove", json!({"motor": {"move": {"x_coord": x.to_string(), "y_coord": y.to_string()}}}))?;
        Ok(())
    }

    pub fn move_dir(&mut self, d: Direction, step: i32) -> Result<()> {
        let (x, y) = match d {
            Direction::Up => (0, step),
            Direction::Down => (0, -step),
            Direction::Left => (-step, 0),
            Direction::Right => (step, 0),
        };
        self.move_motor(x, y)
    }

    /// Schritt in eine Richtung (Winkel 0..359°).
    pub fn move_step(&mut self, angle: u16) -> Result<()> {
        self.execute("relativeMove", json!({"motor": {"movestep": {"direction": (angle % 360).to_string()}}}))?;
        Ok(())
    }

    pub fn calibrate(&mut self) -> Result<()> {
        self.execute("manualCalibrate", json!({"motor": {"manual_cali": ""}}))?;
        Ok(())
    }

    // ---- Presets ---------------------------------------------------------

    pub fn presets(&mut self) -> Result<Vec<(String, String)>> {
        let r = self.execute("getPresetConfig", json!({"preset": {"name": ["preset"]}}))?;
        let p = path(&r, &["preset", "preset"]).cloned().unwrap_or_default();
        let ids = p.get("id").and_then(|v| v.as_array()).cloned().unwrap_or_default();
        let names = p.get("name").and_then(|v| v.as_array()).cloned().unwrap_or_default();
        Ok(ids
            .iter()
            .zip(names.iter())
            .map(|(i, n)| {
                (
                    i.as_str().map(String::from).unwrap_or_else(|| i.to_string()),
                    n.as_str().map(String::from).unwrap_or_else(|| n.to_string()),
                )
            })
            .collect())
    }

    pub fn goto_preset(&mut self, id: &str) -> Result<()> {
        self.execute("motorMoveToPreset", json!({"preset": {"goto_preset": {"id": id}}}))?;
        Ok(())
    }

    pub fn save_preset(&mut self, name: &str) -> Result<()> {
        // ja, der Tippfehler "Postion" ist im Original-API so
        self.execute("addMotorPostion", json!({"preset": {"set_preset": {"name": name, "save_ptz": "1"}}}))?;
        Ok(())
    }

    pub fn delete_preset(&mut self, id: &str) -> Result<()> {
        self.execute("deletePreset", json!({"preset": {"remove_preset": {"id": [id]}}}))?;
        Ok(())
    }

    // ---- Schalter --------------------------------------------------------

    pub fn privacy(&mut self) -> Result<bool> {
        let r = self.execute("getLensMaskConfig", json!({"lens_mask": {"name": ["lens_mask_info"]}}))?;
        is_on(path(&r, &["lens_mask", "lens_mask_info", "enabled"])).ok_or_else(|| anyhow!("unbekannt"))
    }
    pub fn set_privacy(&mut self, on: bool) -> Result<()> {
        self.execute("setLensMaskConfig", json!({"lens_mask": {"lens_mask_info": {"enabled": on_off(on)}}}))?;
        Ok(())
    }

    pub fn led(&mut self) -> Result<bool> {
        let r = self.execute("getLedStatus", json!({"led": {"name": ["config"]}}))?;
        is_on(path(&r, &["led", "config", "enabled"])).ok_or_else(|| anyhow!("unbekannt"))
    }
    pub fn set_led(&mut self, on: bool) -> Result<()> {
        self.execute("setLedStatus", json!({"led": {"config": {"enabled": on_off(on)}}}))?;
        Ok(())
    }

    pub fn motion_detection(&mut self) -> Result<(bool, Option<String>)> {
        let r = self.execute("getDetectionConfig", json!({"motion_detection": {"name": ["motion_det"]}}))?;
        let m = path(&r, &["motion_detection", "motion_det"]).cloned().unwrap_or_default();
        Ok((
            is_on(m.get("enabled")).unwrap_or(false),
            m.get("digital_sensitivity").and_then(|v| v.as_str()).map(String::from),
        ))
    }
    /// sensitivity: "low" (20), "normal" (50), "high" (80)
    pub fn set_motion_detection(&mut self, on: bool, sensitivity: Option<&str>) -> Result<()> {
        let mut md = json!({"enabled": on_off(on)});
        if let Some(s) = sensitivity {
            let digital = match s {
                "low" => "20",
                "high" => "80",
                _ => "50",
            };
            md["digital_sensitivity"] = json!(digital);
            md["sensitivity"] = json!(s);
        }
        self.execute("setDetectionConfig", json!({"motion_detection": {"motion_det": md}}))?;
        Ok(())
    }

    pub fn person_detection(&mut self) -> Result<bool> {
        let r = self.execute("getPersonDetectionConfig", json!({"people_detection": {"name": ["detection"]}}))?;
        is_on(path(&r, &["people_detection", "detection", "enabled"])).ok_or_else(|| anyhow!("unbekannt"))
    }
    pub fn set_person_detection(&mut self, on: bool) -> Result<()> {
        self.execute("setPersonDetectionConfig", json!({"people_detection": {"detection": {"enabled": on_off(on)}}}))?;
        Ok(())
    }

    pub fn auto_track(&mut self) -> Result<bool> {
        let r = self.execute("getTargetTrackConfig", json!({"target_track": {"name": ["target_track_info"]}}))?;
        is_on(path(&r, &["target_track", "target_track_info", "enabled"])).ok_or_else(|| anyhow!("unbekannt"))
    }
    pub fn set_auto_track(&mut self, on: bool) -> Result<()> {
        self.execute("setTargetTrackConfig", json!({"target_track": {"target_track_info": {"enabled": on_off(on)}}}))?;
        Ok(())
    }

    pub fn flip(&mut self) -> Result<bool> {
        let r = self.execute("getLdc", json!({"image": {"name": ["switch"]}}))?;
        Ok(path(&r, &["image", "switch", "flip_type"]).and_then(|v| v.as_str()) == Some("center"))
    }
    pub fn set_flip(&mut self, on: bool) -> Result<()> {
        let v = if on { "center" } else { "off" };
        self.execute("setLdc", json!({"image": {"switch": {"flip_type": v}}}))?;
        Ok(())
    }

    /// Tag/Nacht-Modus. Ältere Firmware: `inf_type`, neuere: `night_vision_mode`.
    pub fn night_vision(&mut self) -> Result<NightVision> {
        if let Ok(r) = self.execute("getNightVisionModeConfig", json!({"image": {"name": ["switch"]}})) {
            if let Some(m) = path(&r, &["image", "switch", "night_vision_mode"]).and_then(|v| v.as_str()) {
                if let Some(n) = NightVision::parse(m) {
                    return Ok(n);
                }
            }
        }
        let r = self.execute("getLightFrequencyInfo", json!({"image": {"name": "common"}}))?;
        path(&r, &["image", "common", "inf_type"])
            .and_then(|v| v.as_str())
            .and_then(NightVision::parse)
            .ok_or_else(|| anyhow!("unbekannt"))
    }
    pub fn set_night_vision(&mut self, mode: NightVision) -> Result<()> {
        match self.execute("setDayNightModeConfig", json!({"image": {"common": {"inf_type": mode.as_str()}}})) {
            Ok(_) => Ok(()),
            Err(e) => {
                // Neuere Modelle mit Farb-Nachtsicht
                let m = match mode {
                    NightVision::On => "inf_night_vision",
                    NightVision::Off => "wtl_night_vision",
                    NightVision::Auto => "md_night_vision",
                };
                self.execute("setNightVisionModeConfig", json!({"image": {"switch": {"night_vision_mode": m}}}))
                    .map(|_| ())
                    .map_err(|_| e)
            }
        }
    }

    /// Spotlight/Weißlicht dauerhaft an (z. B. C510W).
    pub fn set_whitelight(&mut self, on: bool) -> Result<()> {
        self.execute("setLdc", json!({"image": {"switch": {"force_wtl_state": on_off(on)}}}))?;
        Ok(())
    }

    // ---- Alarm -----------------------------------------------------------

    pub fn alarm(&mut self) -> Result<Value> {
        let r = self.execute("getLastAlarmInfo", json!({"msg_alarm": {"name": ["chn1_msg_alarm_info"]}}))?;
        Ok(path(&r, &["msg_alarm", "chn1_msg_alarm_info"]).cloned().unwrap_or(r))
    }
    pub fn set_alarm(&mut self, on: bool, sound: bool, light: bool) -> Result<()> {
        let mut modes = vec![];
        if sound {
            modes.push("sound");
        }
        if light {
            modes.push("light");
        }
        if modes.is_empty() {
            modes.push("sound");
        }
        self.perform(json!({
            "method": "set",
            "msg_alarm": {"chn1_msg_alarm_info": {
                "alarm_type": "0", "enabled": on_off(on), "light_type": "0", "alarm_mode": modes
            }}
        }))?;
        Ok(())
    }
    pub fn manual_alarm(&mut self, start: bool) -> Result<()> {
        let action = if start { "start" } else { "stop" };
        self.perform(json!({"method": "do", "msg_alarm": {"manual_msg_alarm": {"action": action}}}))?;
        Ok(())
    }

    // ---- Audio -----------------------------------------------------------

    pub fn audio(&mut self) -> Result<Value> {
        self.execute("getAudioConfig", json!({"method": "get", "audio_config": {"name": ["speaker", "microphone"]}}))
    }
    pub fn set_speaker_volume(&mut self, vol: u8) -> Result<()> {
        self.execute("setSpeakerVolume", json!({"method": "set", "audio_config": {"speaker": {"volume": vol.min(100)}}}))?;
        Ok(())
    }
    pub fn set_microphone_volume(&mut self, vol: u8) -> Result<()> {
        self.execute(
            "setMicrophoneVolume",
            json!({"method": "set", "audio_config": {"microphone": {"volume": vol.min(100)}}}),
        )?;
        Ok(())
    }

    // ---- System ----------------------------------------------------------

    pub fn reboot(&mut self) -> Result<()> {
        self.execute("rebootDevice", json!({"system": {"reboot": "null"}}))?;
        Ok(())
    }
}

/// Lesbare Texte für häufige Fehlercodes.
pub fn error_text(code: i64) -> String {
    match code {
        -40401 => "Sitzung abgelaufen / ungültiger stok".into(),
        -40210 => "Funktion nicht unterstützt".into(),
        -40106 => "Parameter ungültig".into(),
        -64303 => "Patrouille aktiv – Aktion nicht möglich".into(),
        -64304 => "Maximale Anzahl Presets erreicht".into(),
        -64324 => "Privatsphäre-Modus aktiv".into(),
        -71103 => "Motor nicht bereit / Endanschlag".into(),
        -40209 => "Login-Methode nicht unterstützt".into(),
        -40211 => "Neues Login-Verfahren (TPAP) erforderlich".into(),
        -1 => "Allgemeiner Fehler".into(),
        _ => format!("Fehlercode {code}"),
    }
}
