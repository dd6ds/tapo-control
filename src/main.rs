//! tapo-control – lokale Steuerung von TP-Link Tapo Kameras (C510W, C630)
//! für Linux, Windows, macOS und FreeBSD.

#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]
#![cfg_attr(not(feature = "gui"), allow(dead_code, unused_imports))]

mod cli;
mod config;
mod discovery;
mod i18n;
mod tapo;

#[cfg(feature = "gui")]
mod gui;
#[cfg(feature = "gui")]
mod stream;

use clap::Parser;

fn main() {
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("warn")).init();
    let args = cli::Args::parse();
    let cfg = config::Config::load();
    if let Some(l) = args.lang.as_ref().or(cfg.language.as_ref()) {
        i18n::set_language(l);
    }

    let wants_gui = matches!(args.command, None | Some(cli::Cmd::Gui));
    if wants_gui {
        #[cfg(feature = "gui")]
        {
            if let Err(e) = gui::run(cfg) {
                eprintln!("{e:#}");
                std::process::exit(1);
            }
            return;
        }
        #[cfg(not(feature = "gui"))]
        {
            eprintln!("{}", i18n::t("cli.no_gui"));
            std::process::exit(2);
        }
    }
    // Release-Builds unter Windows haben kein Konsolenfenster → an die
    // aufrufende Konsole anhängen, damit CLI-Ausgaben sichtbar sind.
    #[cfg(windows)]
    unsafe {
        windows_sys::Win32::System::Console::AttachConsole(windows_sys::Win32::System::Console::ATTACH_PARENT_PROCESS);
    }
    if let Err(e) = cli::run(args) {
        eprintln!("{}: {e:#}", i18n::t("common.error"));
        std::process::exit(1);
    }
}
