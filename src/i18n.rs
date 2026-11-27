//! Einfache Mehrsprachigkeit: Übersetzungen liegen als TOML in `locales/`
//! und werden ins Programm eingebettet. Neue Sprache = neue Datei + Eintrag
//! in `LOCALES`.

use std::collections::HashMap;
use std::sync::{OnceLock, RwLock};

/// (Code, Anzeigename, Inhalt)
pub const LOCALES: &[(&str, &str, &str)] = &[
    ("de", "Deutsch", include_str!("../locales/de.toml")),
    ("en", "English", include_str!("../locales/en.toml")),
    ("fr", "Français", include_str!("../locales/fr.toml")),
];

const FALLBACK: &str = "en";

struct State {
    lang: String,
    tables: HashMap<String, HashMap<String, String>>,
}

fn flatten(prefix: &str, v: &toml::Value, out: &mut HashMap<String, String>) {
    match v {
        toml::Value::Table(t) => {
            for (k, v) in t {
                let key = if prefix.is_empty() { k.clone() } else { format!("{prefix}.{k}") };
                flatten(&key, v, out);
            }
        }
        toml::Value::String(s) => {
            out.insert(prefix.to_string(), s.clone());
        }
        other => {
            out.insert(prefix.to_string(), other.to_string());
        }
    }
}

pub fn parse_locale(src: &str) -> HashMap<String, String> {
    let mut m = HashMap::new();
    match src.parse::<toml::Value>() {
        Ok(v) => flatten("", &v, &mut m),
        Err(e) => eprintln!("Übersetzungsdatei fehlerhaft: {e}"),
    }
    m
}

fn state() -> &'static RwLock<State> {
    static S: OnceLock<RwLock<State>> = OnceLock::new();
    S.get_or_init(|| {
        let tables = LOCALES.iter().map(|(c, _, src)| (c.to_string(), parse_locale(src))).collect();
        RwLock::new(State { lang: detect_system_language(), tables })
    })
}

/// Systemsprache ermitteln (z. B. "de-DE" → "de"); Fallback Englisch.
pub fn detect_system_language() -> String {
    let loc = sys_locale::get_locale().unwrap_or_default().to_lowercase();
    let code = loc.split(['-', '_', '.']).next().unwrap_or("");
    if LOCALES.iter().any(|(c, _, _)| *c == code) {
        code.to_string()
    } else {
        FALLBACK.to_string()
    }
}

pub fn set_language(code: &str) {
    if LOCALES.iter().any(|(c, _, _)| *c == code) {
        state().write().unwrap().lang = code.to_string();
    }
}

pub fn language() -> String {
    state().read().unwrap().lang.clone()
}

/// Übersetzt einen Schlüssel (mit Fallback auf Englisch und dann den Schlüssel selbst).
pub fn t(key: &str) -> String {
    let s = state().read().unwrap();
    s.tables
        .get(&s.lang)
        .and_then(|t| t.get(key))
        .or_else(|| s.tables.get(FALLBACK).and_then(|t| t.get(key)))
        .cloned()
        .unwrap_or_else(|| key.to_string())
}

/// Übersetzt und ersetzt Platzhalter `{name}`.
pub fn tf(key: &str, args: &[(&str, &str)]) -> String {
    let mut s = t(key);
    for (k, v) in args {
        s = s.replace(&format!("{{{k}}}"), v);
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_locales_have_same_keys() {
        let base = parse_locale(LOCALES[0].2);
        assert!(base.len() > 50);
        for (code, _, src) in LOCALES {
            let m = parse_locale(src);
            for k in base.keys() {
                assert!(m.contains_key(k), "Sprache {code}: Schlüssel {k} fehlt");
            }
            for k in m.keys() {
                assert!(base.contains_key(k), "Sprache {code}: Schlüssel {k} fehlt in de");
            }
        }
    }

    #[test]
    fn all_used_keys_exist() {
        // Alle t("…")/tf("…")-Aufrufe im Quelltext müssen übersetzt sein.
        let de = parse_locale(LOCALES[0].2);
        let mut missing = vec![];
        for entry in walk(std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src")) {
            let src = std::fs::read_to_string(&entry).unwrap();
            for pat in ["t(\"", "tf(\""] {
                for (i, _) in src.match_indices(pat) {
                    let prev = src[..i].chars().last().unwrap_or(' ');
                    if prev.is_alphanumeric() || prev == '_' {
                        continue;
                    }
                    let key = src[i + pat.len()..].split('"').next().unwrap();
                    if key.contains('.') && !key.contains(' ') && !de.contains_key(key) {
                        missing.push(format!("{}: {key}", entry.display()));
                    }
                }
            }
        }
        assert!(missing.is_empty(), "Fehlende Übersetzungen:\n{}", missing.join("\n"));
    }

    fn walk(p: std::path::PathBuf) -> Vec<std::path::PathBuf> {
        let mut v = vec![];
        for e in std::fs::read_dir(p).unwrap().flatten() {
            let path = e.path();
            if path.is_dir() {
                v.extend(walk(path));
            } else if path.extension().map(|x| x == "rs").unwrap_or(false) {
                v.push(path);
            }
        }
        v
    }
}
