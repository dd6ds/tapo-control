//! Build-Skript: bettet unter Windows Icon, Versionsinformationen und ein
//! Manifest in die EXE ein.
//!
//! Hintergrund: EXE-Dateien ohne Versionsinfo/Manifest wirken auf
//! Virenscanner-Heuristiken (z. B. McAfee Real Protect) verdächtiger, und
//! Windows zeigt sonst weder Hersteller noch Beschreibung an.
//!
//! Beim Cross-Kompilieren von Linux/macOS aus wird ein `windres` benötigt:
//! `x86_64-w64-mingw32-windres` (Paket binutils-mingw-w64 bzw.
//! mingw64-binutils) oder `llvm-windres` (Paket llvm). Fehlt beides, wird
//! die EXE trotzdem gebaut – nur ohne diese Ressourcen (mit Warnung).

use std::env;
use std::path::{Path, PathBuf};

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=assets/icon.ico");
    println!("cargo:rerun-if-changed=assets/app.manifest");
    println!("cargo:rerun-if-env-changed=TAPO_WINDRES");
    println!("cargo:rerun-if-env-changed=TAPO_AR");
    if env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
        windows_resources();
    }
}

/// Programm im PATH suchen.
fn which(name: &str) -> Option<String> {
    let path = env::var_os("PATH")?;
    for dir in env::split_paths(&path) {
        for cand in [PathBuf::from(name), PathBuf::from(format!("{name}.exe"))] {
            let p = dir.join(&cand);
            if p.is_file() {
                return Some(p.to_string_lossy().into_owned());
            }
        }
    }
    None
}

fn first_tool(env_var: &str, candidates: &[String]) -> Option<String> {
    if let Ok(v) = env::var(env_var) {
        return Some(v);
    }
    candidates.iter().find_map(|c| which(c))
}

/// Mögliche Namen eines LLVM-Werkzeugs (auch versioniert, z. B. llvm-windres-18).
fn llvm_names(tool: &str) -> Vec<String> {
    let mut v = vec![format!("llvm-{tool}")];
    for ver in (14..=22).rev() {
        v.push(format!("llvm-{tool}-{ver}"));
    }
    v
}

fn windows_resources() {
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap());
    let abs = |p: &str| -> String { manifest_dir.join(Path::new(p)).to_string_lossy().into_owned() };

    let target = env::var("TARGET").unwrap_or_default();
    let host = env::var("HOST").unwrap_or_default();
    let target_env = env::var("CARGO_CFG_TARGET_ENV").unwrap_or_default();

    let mut res = winresource::WindowsResource::new();

    // GNU-Ziel (MinGW/zig): passenden windres + ar suchen
    if target_env == "gnu" || target_env == "gnullvm" {
        let prefix = if target.starts_with("x86_64") {
            "x86_64-w64-mingw32-"
        } else if target.starts_with("aarch64") {
            "aarch64-w64-mingw32-"
        } else {
            "i686-w64-mingw32-"
        };
        let native_windows = host.contains("windows");
        let mut windres_c = vec![format!("{prefix}windres")];
        windres_c.extend(llvm_names("windres"));
        let mut ar_c = vec![format!("{prefix}ar")];
        ar_c.extend(llvm_names("ar"));
        if native_windows {
            windres_c.push("windres".into());
            ar_c.push("ar".into());
        }
        let (Some(windres), Some(ar)) = (first_tool("TAPO_WINDRES", &windres_c), first_tool("TAPO_AR", &ar_c)) else {
            println!(
                "cargo:warning=Kein windres gefunden – EXE ohne Icon/Versionsinfo. \
                 Installieren: binutils-mingw-w64 (Debian/Ubuntu), mingw64-binutils (Fedora) oder llvm."
            );
            return;
        };
        res.set_windres_path(&windres);
        res.set_ar_path(&ar);
    }

    let version = env::var("CARGO_PKG_VERSION").unwrap_or_else(|_| "0.0.0".into());
    res.set_icon(&abs("assets/icon.ico"))
        .set_manifest_file(&abs("assets/app.manifest"))
        .set("ProductName", "Tapo Control")
        .set("FileDescription", "Tapo Control - lokale Steuerung fuer TP-Link Tapo Kameras")
        .set("CompanyName", "DD6DS")
        .set("LegalCopyright", "(c) 2026 Dennis Schneck (DD6DS), MIT-Lizenz")
        .set("OriginalFilename", "tapo-control.exe")
        .set("InternalName", "tapo-control")
        .set("Comments", "Open Source: lokale Steuerung von Tapo C510W/C630 ohne Cloud")
        .set("ProductVersion", &version)
        .set("FileVersion", &version);

    if let Err(e) = res.compile() {
        println!("cargo:warning=Windows-Ressourcen konnten nicht eingebettet werden: {e}");
    }
}
