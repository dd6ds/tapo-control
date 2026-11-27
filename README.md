# Tapo Control

Mehrsprachiges Programm (Deutsch, Englisch, Französisch) zur **lokalen Steuerung von TP-Link Tapo Kameras**, ähnlich der Tapo-App, ohne Cloud. Entwickelt für die **Tapo C510W** und **Tapo C630**.

Läuft unter **Linux, Windows, macOS und FreeBSD**, jeweils für **amd64 und arm64**.

## Funktionen

| | |
|---|---|
| 🔍 Automatische Suche | Findet Kameras im Netz und bietet sie zum Verbinden an: TP-Link-Discovery (UDP 20002/20004, Broadcast **und** Unicast ans ganze Subnetz), ONVIF WS-Discovery und ein TCP-Scan (Ports 2020 + 443, bestätigt per Tapo-API). Funktioniert dadurch auch hinter firewalld/ufw. Zeigt den DNS-Namen (z. B. `c510w.home`) |
| 📺 Livebild | RTSP, H.264 wird intern dekodiert (SD/HD umschaltbar). Bei H.265 oder für Ton: „Extern öffnen“ (z. B. VLC) |
| 🕹 Schwenken & Neigen | Pfeil-Buttons, Pfeiltasten der Tastatur, einstellbare Schrittweite, Motor kalibrieren |
| 📍 Positionen | Gespeicherte Positionen anfahren, neue speichern, löschen |
| ⚙ Einstellungen | Privatsphäre-Modus, Bewegungserkennung (+ Empfindlichkeit), Personenerkennung, Bewegungsverfolgung, Alarm bei Erkennung, Status-LED, Bild drehen, Nachtsicht (Auto/Ein/Aus), Spotlight, Sirene, Lautstärke |
| ℹ Info | Modell, Firmware, Hardware, MAC, SD-Karte, Neustart |
| 💻 Kommandozeile | Alle Funktionen auch per CLI (Skripte, Cron, Home-Automation) |

Beide Anmeldeverfahren der Kameras werden unterstützt und automatisch erkannt:

* **ältere Firmware:** `encrypt_type 3`-Login mit AES-128-CBC (`securePassthrough`)
* **neuere Firmware** (z. B. C510W ab 1.3.x): **TPAP**, also SPAKE2+ (P-256) mit AES-128-CCM

## Zugangsdaten

1. **Tapo-Passwort**, das Passwort Ihres TP-Link-/Tapo-Kontos (wie beim Login in der App). Benutzer ist intern immer `admin`. Damit wird die Kamera gesteuert.
2. **Kamerakonto** (optional, für das Livebild): In der Tapo-App unter *Kamera › Einstellungen › Erweiterte Einstellungen › Kamerakonto* anlegen.

Gespeicherte Passwörter liegen in der Konfigurationsdatei (nur für den eigenen Benutzer lesbar):

* Linux/FreeBSD: `~/.config/tapo-control/config.json`
* macOS: `~/Library/Application Support/de.dd6ds.tapo-control/config.json`
* Windows: `%APPDATA%\dd6ds\tapo-control\config\config.json`

Im Verbinden-Dialog lässt sich das Speichern der Passwörter abschalten.

> ⚠ Die Kameras sperren die Anmeldung nach mehreren Fehlversuchen vorübergehend. Das Programm meldet die Restzeit.

## Grafische Oberfläche

```
tapo-control            # startet die Oberfläche, Sprache = Systemsprache
tapo-control --lang fr  # Sprache erzwingen (de, en, fr), auch im Menü oben rechts umschaltbar
```

## Kommandozeile

```bash
export TAPO_PASSWORD='MeinTapoPasswort'

tapo-control discover                       # Kameras suchen (--json, --all, --timeout 5)
tapo-control discover --method scan         # nur ein Verfahren: tdp, onvif, scan (Fehlersuche)
RUST_LOG=tapo_control=debug tapo-control discover   # zeigt, welche Antworten ankommen
tapo-control -H 192.168.1.50 info           # Status
tapo-control -H 192.168.1.50 move left 15   # schwenken (up/down/left/right, Schrittweite)
tapo-control -H 192.168.1.50 move-xy -- -10 5
tapo-control -H 192.168.1.50 presets
tapo-control -H 192.168.1.50 goto 2
tapo-control -H 192.168.1.50 save-preset "Einfahrt"
tapo-control -H 192.168.1.50 privacy on
tapo-control -H 192.168.1.50 night-vision auto
tapo-control -H 192.168.1.50 siren on
tapo-control -H 192.168.1.50 reboot
tapo-control -H 192.168.1.50 rtsp-url --rtsp-user kamera --hd   # für VLC/ffplay
tapo-control -H 192.168.1.50 raw '{"method":"multipleRequest","params":{"requests":[{"method":"getDeviceInfo","params":{"device_info":{"name":["basic_info"]}}}]}}'
tapo-control --help
```

## Selbst kompilieren

Voraussetzung: [Rust](https://rustup.rs) (stable) und ein C/C++-Compiler. OpenSSL und OpenH264 werden automatisch mitkompiliert (dafür wird Perl benötigt; unter Windows z. B. Strawberry Perl).

```bash
cargo build --release
# Ergebnis: target/release/tapo-control
```

| System | Hinweise |
|---|---|
| Linux | `build-essential` (bzw. `gcc g++ make perl`). Zur Laufzeit X11 oder Wayland mit OpenGL |
| Windows | Visual Studio Build Tools (C++), Strawberry Perl |
| macOS | Xcode Command Line Tools. Universal: `--target x86_64-apple-darwin` bzw. `aarch64-apple-darwin` |
| FreeBSD | `pkg install rust pkgconf`, dann `cargo build --release --no-default-features --features gui` (nutzt OpenSSL aus dem Basissystem) |
| ohne GUI | `cargo build --release --no-default-features --features vendored-openssl` → reines CLI-Programm, z. B. für Server/Raspberry Pi |

### Alle Plattformen mit `build.sh`

```bash
./build.sh --setup        # einmalig: rustup-Ziele, cargo-zigbuild, zig (ggf. cross)
./build.sh                # alles bauen, was auf diesem Rechner geht → dist/
./build.sh linux windows-amd64           # Auswahl (auch: macos, freebsd, amd64, arm64)
FREEBSD_SSH=user@bsd-host ./build.sh freebsd   # FreeBSD auf einem FreeBSD-Rechner bauen
./build.sh --github       # was lokal nicht geht, aus GitHub Actions holen
./build.sh --dry-run      # nur anzeigen, welches Ziel wie gebaut würde
```

| Ziel | unter Linux | unter macOS |
|---|---|---|
| linux-amd64 / -arm64 | ✔ cargo-zigbuild (glibc ≥ 2.28) | ✔ cargo-zigbuild |
| windows-amd64 | ✔ cargo-zigbuild (GNU-Toolchain) | ✔ cargo-zigbuild |
| windows-arm64 | nur `--github` (OpenSSL nicht cross-kompilierbar) | nur `--github` |
| macos-amd64 / -arm64 | mit `SDKROOT=…/MacOSX.sdk` | ✔ nativ |
| freebsd-amd64 | `cross` + Docker/Podman oder `FREEBSD_SSH` | `FREEBSD_SSH` |
| freebsd-arm64 | `FREEBSD_SSH` (Tier-3-Ziel) oder `--github` | `FREEBSD_SSH` oder `--github` |

Ergebnis: `dist/tapo-control-<ziel>.tar.gz` (Windows: `.zip`, falls `zip` installiert ist) und `dist/SHA256SUMS`.

### Automatische Builds (GitHub Actions)

`.github/workflows/build.yml` baut alle 8 Kombinationen (Linux, Windows, macOS, FreeBSD × amd64, arm64). Bei einem Tag `v*` entsteht automatisch ein Release mit allen Paketen. FreeBSD wird in einer VM gebaut, arm64 dabei emuliert, das kann gut eine Stunde dauern.

## Windows: Intelligente App-Steuerung und Virenscanner

Windows 11 blockiert mit der **Intelligenten App-Steuerung** (Smart App Control) jede EXE, die **nicht signiert** ist und die Microsoft noch nicht kennt. Virenscanner wie McAfee schlagen bei neuen, unsignierten Programmen ebenfalls gern an. Das liegt nicht am Programmcode: Eine selbst gebaute EXE ist für Windows zunächst „unbekannt“.

**Was das Programm selbst dagegen tut**

* Die EXE enthält Versionsinformationen (Produkt, Hersteller, Beschreibung), ein Icon und ein Manifest (`asInvoker`, also keine Admin-Rechte). Programme ohne diese Angaben wirken auf Scanner-Heuristiken verdächtiger.
* Die Kamerasuche ist zweistufig: Zuerst nur Broadcast/Multicast. Unicast an alle Adressen und Port-Scan laufen **nur**, wenn dabei nichts gefunden wurde. Verhaltensanalysen sehen so normalerweise keinen „Netzwerk-Scan“.
* Empfehlung: die Windows-Version aus **GitHub Actions** (MSVC-Toolchain) verwenden. Lokal mit zig/MinGW gebaute EXEs werden erfahrungsgemäß häufiger fälschlich erkannt.

**Die eigentliche Lösung: signieren**

Die Intelligente App-Steuerung lässt eine EXE zu, wenn sie mit einem Zertifikat einer CA aus dem *Microsoft Trusted Root Program* signiert ist. Ein selbst erstelltes Zertifikat genügt **nicht**. Für Privatpersonen in Deutschland in Frage kommt z. B. das *Certum Open Source Code Signing*-Zertifikat (für Open-Source-Projekte, auf natürliche Personen ausgestellt). Microsofts Azure Artifact Signing (früher Trusted Signing) steht Einzelentwicklern derzeit nur in den USA und Kanada zur Verfügung.

Mit Zertifikat signieren:

```bash
# lokal (osslsigncode), PFX-Datei:
SIGN_PFX=zert.pfx SIGN_PASS='…' ./build.sh windows-amd64
# lokal, Token/Cloud-Signatur per PKCS#11 (z. B. Certum SimplySign):
SIGN_PKCS11_MODULE=/pfad/zur/pkcs11.so SIGN_CERT=zert.pem SIGN_KEY='pkcs11:…' SIGN_PASS=PIN ./build.sh windows-amd64
```

In GitHub Actions signiert der Workflow automatisch, sobald die Repository-Secrets `WINDOWS_PFX_BASE64` (`base64 -w0 zert.pfx`) und `WINDOWS_PFX_PASSWORD` gesetzt sind.

**Bis dahin auf dem eigenen Rechner**

* *Intelligente App-Steuerung:* Einzelne Programme lassen sich nicht freigeben, nur die Funktion als Ganzes abschalten (Windows-Sicherheit › App- & Browsersteuerung › Intelligente App-Steuerung). Nach aktuellen Windows-Updates lässt sie sich später ohne Neuinstallation wieder einschalten.
* *McAfee:* Datei aus der Quarantäne wiederherstellen und als Ausnahme eintragen. Fehlalarme kann man McAfee melden.

## Neue Sprache hinzufügen

1. `locales/de.toml` nach z. B. `locales/it.toml` kopieren und übersetzen
2. In `src/i18n.rs` in `LOCALES` eintragen: `("it", "Italiano", include_str!("../locales/it.toml"))`
3. `cargo test` prüft, dass alle Schlüssel vorhanden sind

## Tests

```bash
cargo test   # Krypto (SPAKE2+, SHA-256-crypt), Discovery, Übersetzungen
```

`tests/mock_camera.py` ist eine Test-Kamera, die beide Login-Verfahren und die Discovery nachbildet, `tests/mock_rtsp.py` ein minimaler RTSP-Server fürs Livebild. Siehe Kommentare in den Dateien.

## Projektstruktur

```
src/
  main.rs          Einstieg, GUI oder CLI
  gui.rs           Oberfläche (egui)
  cli.rs           Kommandozeile (clap)
  stream.rs        Livebild: RTSP (retina) + H.264 (OpenH264)
  discovery.rs     Kamerasuche (TDP + ONVIF)
  i18n.rs          Mehrsprachigkeit
  config.rs        gespeicherte Kameras
  tapo/
    http.rs        HTTPS-Client (OpenSSL, alte Kamera-Cipher)
    transport.rs   Login: encrypt_type 3 / TPAP (SPAKE2+)
    crypto.rs      SPAKE2+, SHA-256-crypt, Hashes
    camera.rs      Kamera-API (PTZ, Presets, Schalter …)
locales/           de.toml, en.toml, fr.toml
assets/            Icon, Windows-Manifest
build.rs           bettet unter Windows Icon/Versionsinfo/Manifest ein
```

## Danksagung

Das Protokoll ist nicht offiziell dokumentiert. Die Implementierung orientiert sich an [pytapo](https://github.com/JurajNyiri/pytapo), [python-kasa](https://github.com/python-kasa/python-kasa) und [tapo-v4-protocol](https://github.com/freeKC/tapo-v4-protocol).

Nicht mit TP-Link verbunden. „Tapo“ und „TP-Link“ sind Marken der TP-Link Corporation Limited.

## Lizenz

MIT
