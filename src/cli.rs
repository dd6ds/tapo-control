//! Kommandozeilen-Modus (auch ohne grafische Oberfläche nutzbar).

use crate::discovery;
use crate::i18n::{t, tf};
use crate::tapo::{Camera, Direction, NightVision};
use anyhow::{anyhow, Result};
use clap::{Parser, Subcommand, ValueEnum};
use std::time::Duration;

#[derive(Parser, Debug)]
#[command(name = "tapo-control", version, about = "TP-Link Tapo C510W / C630 – lokale Steuerung")]
pub struct Args {
    /// Sprache / Language / Langue (de, en, fr)
    #[arg(long, global = true)]
    pub lang: Option<String>,

    /// IP-Adresse der Kamera
    #[arg(long, short = 'H', global = true)]
    pub host: Option<String>,

    /// Tapo-Cloud-Passwort (alternativ Umgebungsvariable TAPO_PASSWORD)
    #[arg(long, short = 'p', global = true, env = "TAPO_PASSWORD", hide_env_values = true)]
    pub password: Option<String>,

    /// Benutzername (Standard: admin)
    #[arg(long, short = 'u', global = true, default_value = "admin")]
    pub user: String,

    /// HTTPS-Port der Kamera
    #[arg(long, global = true, default_value_t = 443)]
    pub port: u16,

    #[command(subcommand)]
    pub command: Option<Cmd>,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
pub enum OnOff {
    On,
    Off,
}
impl OnOff {
    fn b(self) -> bool {
        matches!(self, OnOff::On)
    }
}

#[derive(Clone, Copy, Debug, ValueEnum, PartialEq)]
pub enum DiscoverMethod {
    /// TP-Link-Discovery per UDP 20002/20004
    Tdp,
    /// ONVIF WS-Discovery (Multicast)
    Onvif,
    /// Gründlich: Unicast an alle Adressen + TCP-Scan (Ports 2020 + 443)
    Scan,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
pub enum Dir {
    Up,
    Down,
    Left,
    Right,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
pub enum Nv {
    Auto,
    On,
    Off,
}

#[derive(Subcommand, Debug)]
pub enum Cmd {
    /// Grafische Oberfläche starten (Standard)
    Gui,
    /// Kameras im Netz suchen
    Discover {
        #[arg(long, default_value_t = 3)]
        timeout: u64,
        /// Auch andere Tapo-/Kasa-Geräte anzeigen
        #[arg(long)]
        all: bool,
        #[arg(long)]
        json: bool,
        /// Nur bestimmte Suchverfahren (mehrfach möglich): tdp, onvif, scan.
        /// Ohne Angabe: erst tdp+onvif, bei leerem Ergebnis zusätzlich scan.
        #[arg(long = "method", value_enum)]
        methods: Vec<DiscoverMethod>,
    },
    /// Geräteinformationen und Status
    Info,
    /// Kamera schwenken/neigen
    Move {
        dir: Dir,
        #[arg(default_value_t = 10)]
        step: i32,
    },
    /// Relative Bewegung mit x/y
    MoveXy {
        #[arg(allow_hyphen_values = true)]
        x: i32,
        #[arg(allow_hyphen_values = true)]
        y: i32,
    },
    /// Motor kalibrieren
    Calibrate,
    /// Presets anzeigen
    Presets,
    /// Preset anfahren
    Goto { id: String },
    /// Aktuelle Position als Preset speichern
    SavePreset { name: String },
    /// Preset löschen
    DeletePreset { id: String },
    /// Privatsphäre-Modus
    Privacy { state: OnOff },
    /// Status-LED
    Led { state: OnOff },
    /// Bewegungserkennung
    Motion { state: OnOff },
    /// Personenerkennung
    Person { state: OnOff },
    /// Automatische Verfolgung
    Track { state: OnOff },
    /// Bild um 180° drehen
    Flip { state: OnOff },
    /// Nachtsicht
    NightVision { mode: Nv },
    /// Spotlight dauerhaft an/aus (C510W)
    Light { state: OnOff },
    /// Sirene/Alarm manuell auslösen bzw. stoppen
    Siren { state: OnOff },
    /// Lautsprecher-Lautstärke 0-100
    Volume { value: u8 },
    /// Kamera neu starten
    Reboot,
    /// RTSP-URL für VLC/ffplay ausgeben (Kamerakonto aus der App)
    RtspUrl {
        #[arg(long)]
        rtsp_user: String,
        #[arg(long, env = "TAPO_RTSP_PASSWORD", hide_env_values = true)]
        rtsp_password: String,
        #[arg(long)]
        hd: bool,
    },
    /// Beliebige JSON-Anfrage (für Experimente), z.B. '{"method":"getDeviceInfo","params":{"device_info":{"name":["basic_info"]}}}'
    Raw { json: String },
}

fn connect(a: &Args) -> Result<Camera> {
    let host = a.host.clone().ok_or_else(|| anyhow!(t("cli.need_host")))?;
    let pw = a.password.clone().ok_or_else(|| anyhow!(t("cli.need_password")))?;
    eprintln!("{}", tf("status.connecting", &[("host", &host)]));
    let cam = Camera::connect_with(&host, a.port, &a.user, &pw)?;
    eprintln!("{}", tf("status.connected_via", &[("proto", cam.protocol_name())]));
    Ok(cam)
}

fn yes_no(b: bool) -> String {
    if b {
        t("common.on")
    } else {
        t("common.off")
    }
}

pub fn run(a: Args) -> Result<()> {
    let cmd = a.command.as_ref().expect("Befehl");
    match cmd {
        Cmd::Gui => unreachable!(),
        Cmd::Discover { timeout, all, json, methods } => {
            eprintln!("{}", t("discover.searching"));
            let dur = Duration::from_secs(*timeout);
            let found = if methods.is_empty() {
                discovery::discover(dur, !all)
            } else {
                let m = discovery::Methods {
                    tdp: methods.contains(&DiscoverMethod::Tdp),
                    onvif: methods.contains(&DiscoverMethod::Onvif),
                    scan: methods.contains(&DiscoverMethod::Scan),
                };
                discovery::discover_with(dur, !all, m)
            };
            if *json {
                println!("{}", serde_json::to_string_pretty(&found)?);
            } else if found.is_empty() {
                println!("{}", t("discover.none"));
            } else {
                let found_any_unsupported = found.iter().any(|d| d.untested());
                for d in found {
                    let sup = if d.untested() { " *" } else { "" };
                    println!(
                        "{:<16} {:<18} {:<28} {:<10} {}{}",
                        d.ip,
                        if d.mac.is_empty() { "–" } else { &d.mac },
                        d.label(),
                        if d.firmware.is_empty() { "–" } else { &d.firmware },
                        d.sources.join("+"),
                        sup
                    );
                }
                if found_any_unsupported {
                    println!("\n* = {}", t("discover.untested"));
                }
            }
            return Ok(());
        }
        Cmd::RtspUrl { rtsp_user, rtsp_password, hd } => {
            let host = a.host.clone().ok_or_else(|| anyhow!(t("cli.need_host")))?;
            println!("{}", crate::tapo::rtsp_url(&host, rtsp_user, rtsp_password, *hd));
            return Ok(());
        }
        _ => {}
    }

    let mut cam = connect(&a)?;
    match cmd {
        Cmd::Info => {
            let i = cam.device_info()?;
            println!("{:<22} {}", t("info.model"), i.model);
            println!("{:<22} {}", t("info.name"), i.alias);
            println!("{:<22} {}", t("info.firmware"), i.firmware);
            println!("{:<22} {}", t("info.hardware"), i.hardware);
            println!("{:<22} {}", t("info.mac"), i.mac);
            println!("{:<22} {}", t("info.protocol"), cam.protocol_name());
            let show = |label: &str, r: Result<bool>| match r {
                Ok(b) => println!("{:<22} {}", t(label), yes_no(b)),
                Err(_) => println!("{:<22} –", t(label)),
            };
            show("ctl.privacy", cam.privacy());
            show("ctl.led", cam.led());
            show("ctl.motion", cam.motion_detection().map(|m| m.0));
            show("ctl.person", cam.person_detection());
            show("ctl.autotrack", cam.auto_track());
            show("ctl.flip", cam.flip());
            match cam.night_vision() {
                Ok(n) => println!("{:<22} {}", t("ctl.nightvision"), t(&format!("nv.{}", n.as_str()))),
                Err(_) => println!("{:<22} –", t("ctl.nightvision")),
            }
            if let Ok(sd) = cam.sd_card() {
                println!("{:<22} {}", t("info.sdcard"), sd);
            }
        }
        Cmd::Move { dir, step } => {
            let d = match dir {
                Dir::Up => Direction::Up,
                Dir::Down => Direction::Down,
                Dir::Left => Direction::Left,
                Dir::Right => Direction::Right,
            };
            cam.move_dir(d, *step)?;
        }
        Cmd::MoveXy { x, y } => cam.move_motor(*x, *y)?,
        Cmd::Calibrate => cam.calibrate()?,
        Cmd::Presets => {
            for (id, name) in cam.presets()? {
                println!("{id:>4}  {name}");
            }
        }
        Cmd::Goto { id } => cam.goto_preset(id)?,
        Cmd::SavePreset { name } => cam.save_preset(name)?,
        Cmd::DeletePreset { id } => cam.delete_preset(id)?,
        Cmd::Privacy { state } => cam.set_privacy(state.b())?,
        Cmd::Led { state } => cam.set_led(state.b())?,
        Cmd::Motion { state } => cam.set_motion_detection(state.b(), None)?,
        Cmd::Person { state } => cam.set_person_detection(state.b())?,
        Cmd::Track { state } => cam.set_auto_track(state.b())?,
        Cmd::Flip { state } => cam.set_flip(state.b())?,
        Cmd::NightVision { mode } => cam.set_night_vision(match mode {
            Nv::Auto => NightVision::Auto,
            Nv::On => NightVision::On,
            Nv::Off => NightVision::Off,
        })?,
        Cmd::Light { state } => cam.set_whitelight(state.b())?,
        Cmd::Siren { state } => cam.manual_alarm(state.b())?,
        Cmd::Volume { value } => cam.set_speaker_volume(*value)?,
        Cmd::Reboot => cam.reboot()?,
        Cmd::Raw { json } => {
            let v: serde_json::Value = serde_json::from_str(json)?;
            println!("{}", serde_json::to_string_pretty(&cam.perform(v)?)?);
        }
        Cmd::Gui | Cmd::Discover { .. } | Cmd::RtspUrl { .. } => unreachable!(),
    }
    if !matches!(cmd, Cmd::Info | Cmd::Presets | Cmd::Raw { .. }) {
        println!("{}", t("status.ok"));
    }
    Ok(())
}
