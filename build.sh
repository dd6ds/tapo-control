#!/usr/bin/env bash
# =============================================================================
#  build.sh – baut tapo-control für Linux, Windows, macOS und FreeBSD
#             (jeweils amd64 und arm64) und legt Pakete in ./dist ab.
#
#  Wie gebaut wird:
#    linux-amd64/arm64    lokal, cargo-zigbuild (glibc >= 2.28, läuft auf
#                         Debian 10+, Ubuntu 20.04+, RHEL/Rocky 8+)
#    windows-amd64        lokal, cargo-zigbuild (x86_64-pc-windows-gnu)
#    macos-amd64/arm64    auf macOS nativ; unter Linux mit cargo-zigbuild,
#                         wenn ein macOS-SDK in $SDKROOT liegt
#    freebsd-amd64        lokal mit `cross` (Docker/Podman) oder per SSH
#    freebsd-arm64        per SSH auf einem FreeBSD-Rechner (Tier-3-Ziel,
#                         kein Cross-Build mit vorgebauter std möglich)
#    windows-arm64        per GitHub Actions (OpenSSL lässt sich für
#                         aarch64-windows nicht von Linux/macOS aus bauen)
#
#  Was lokal nicht geht, kann mit --github aus GitHub Actions geholt
#  werden (Repository muss gepusht sein, `gh` angemeldet).
# =============================================================================
set -uo pipefail

APP=tapo-control
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DIST="$ROOT/dist"
ALL_TARGETS=(linux-amd64 linux-arm64 windows-amd64 windows-arm64 macos-amd64 macos-arm64 freebsd-amd64 freebsd-arm64)
GLIBC="${GLIBC:-2.28}"
GITHUB=0
SETUP=0
DRY=0
JOBS_ARG=()
# bash-3-kompatibel (macOS): Ergebnisse in Variablen RES_<ziel>/WHY_<ziel>
setv() { printf -v "$1_${2//-/_}" '%s' "$3"; }
getv() { local n="$1_${2//-/_}"; echo "${!n:-}"; }

# ---------------------------------------------------------------- Ausgabe
if [[ -t 1 ]]; then
  B=$'\e[1m'; R=$'\e[31m'; G=$'\e[32m'; Y=$'\e[33m'; C=$'\e[36m'; N=$'\e[0m'
else
  B=; R=; G=; Y=; C=; N=
fi
info()  { echo "${C}==>${N} ${B}$*${N}"; }
warn()  { echo "${Y}WARNUNG:${N} $*" >&2; }
fail()  { echo "${R}FEHLER:${N} $*" >&2; }
have()  { command -v "$1" >/dev/null 2>&1; }

usage() {
  cat <<EOF
${B}Verwendung:${N} ./build.sh [Optionen] [Ziel ...]

${B}Ziele:${N} all (Standard), ${ALL_TARGETS[*]}
       sowie Gruppen: linux, windows, macos, freebsd, amd64, arm64

${B}Optionen:${N}
  --setup        fehlende Werkzeuge installieren (rustup-Ziele, cargo-zigbuild, zig, cross)
  --github       was lokal nicht baubar ist, aus GitHub Actions holen
                 (startet den Workflow "build.yml" und lädt die Pakete herunter)
  --glibc VER    minimale glibc-Version für Linux (Standard: $GLIBC)
  --jobs N       parallele Compiler-Jobs
  --dry-run      nur anzeigen, was wie gebaut würde
  --clean        dist/ und target/ leeren
  -h, --help     diese Hilfe

${B}Umgebungsvariablen:${N}
  SDKROOT=/pfad/MacOSX.sdk            macOS-Build unter Linux (SDK aus Xcode)
  FREEBSD_SSH=user@host               FreeBSD-Rechner für freebsd-amd64/-arm64
  FREEBSD_AMD64_SSH / FREEBSD_ARM64_SSH   getrennte Rechner je Architektur
                                      (dort: pkg install rust pkgconf rsync)

${B}Windows-EXE signieren${N} (gegen Intelligente App-Steuerung/Virenscanner,
  braucht ein Code-Signing-Zertifikat einer vertrauenswürdigen CA; mit osslsigncode):
  SIGN_PFX=zert.pfx SIGN_PASS=…       Zertifikat als PFX/PKCS#12-Datei
  SIGN_PKCS11_MODULE=/pfad/lib.so     oder Hardware-Token / Cloud-HSM per PKCS#11
    SIGN_CERT=zert.pem SIGN_KEY='pkcs11:…' SIGN_PASS=PIN
  SIGN_TS=http://time.certum.pl       Zeitstempel-Server (Standard)
  SIGN_URL=https://…                  Projekt-URL in der Signatur (optional)

${B}Beispiele:${N}
  ./build.sh --setup                  # einmalig Werkzeuge installieren
  ./build.sh                          # alles, was lokal geht
  ./build.sh linux windows-amd64      # nur diese
  FREEBSD_SSH=dennis@bsd ./build.sh freebsd
  ./build.sh --github                 # Rest aus GitHub Actions
EOF
}

# ---------------------------------------------------------------- Argumente
REQ=()
while [[ $# -gt 0 ]]; do
  case "$1" in
    --setup) SETUP=1 ;;
    --github) GITHUB=1 ;;
    --glibc) GLIBC="$2"; shift ;;
    --jobs|-j) JOBS_ARG=(-j "$2"); shift ;;
    --dry-run|-n) DRY=1 ;;
    --clean) rm -rf "$DIST" "$ROOT/target"; info "dist/ und target/ gelöscht"; exit 0 ;;
    -h|--help) usage; exit 0 ;;
    all) REQ+=("${ALL_TARGETS[@]}") ;;
    linux|windows|macos|freebsd) for t in "${ALL_TARGETS[@]}"; do [[ $t == "$1"-* ]] && REQ+=("$t"); done ;;
    amd64|arm64) for t in "${ALL_TARGETS[@]}"; do [[ $t == *-"$1" ]] && REQ+=("$t"); done ;;
    *-amd64|*-arm64)
      if [[ " ${ALL_TARGETS[*]} " == *" $1 "* ]]; then REQ+=("$1"); else fail "Unbekanntes Ziel: $1"; exit 2; fi ;;
    *) fail "Unbekannte Option: $1"; usage; exit 2 ;;
  esac
  shift
done
[[ ${#REQ[@]} -eq 0 ]] && REQ=("${ALL_TARGETS[@]}")
# Duplikate entfernen, Reihenfolge behalten
TARGETS=()
for t in "${REQ[@]}"; do [[ " ${TARGETS[*]-} " == *" $t "* ]] || TARGETS+=("$t"); done

HOST_OS="$(uname -s)"; HOST_ARCH="$(uname -m)"
case "$HOST_ARCH" in x86_64|amd64) HOST_ARCH=amd64 ;; aarch64|arm64) HOST_ARCH=arm64 ;; esac

triple() {
  case "$1" in
    linux-amd64)   echo x86_64-unknown-linux-gnu ;;
    linux-arm64)   echo aarch64-unknown-linux-gnu ;;
    windows-amd64) echo x86_64-pc-windows-gnu ;;
    windows-arm64) echo aarch64-pc-windows-msvc ;;
    macos-amd64)   echo x86_64-apple-darwin ;;
    macos-arm64)   echo aarch64-apple-darwin ;;
    freebsd-amd64) echo x86_64-unknown-freebsd ;;
    freebsd-arm64) echo aarch64-unknown-freebsd ;;
  esac
}

# zig finden: systemweit oder per `pip install ziglang`
have_zig() { have zig || python3 -c "import ziglang" >/dev/null 2>&1; }

ssh_for() {
  local t="$1" v
  v="FREEBSD_$(echo "${t#freebsd-}" | tr '[:lower:]' '[:upper:]')_SSH"
  echo "${!v:-${FREEBSD_SSH:-}}"
}

# Welche Methode für welches Ziel? Gibt "methode" oder "skip:Grund" aus.
method_for() {
  local t="$1"
  case "$t" in
    linux-*|windows-amd64)
      echo zigbuild ;;
    macos-*)
      if [[ "$HOST_OS" == Darwin ]]; then echo native
      elif [[ -n "${SDKROOT:-}" && -d "${SDKROOT:-}" ]]; then echo zigbuild
      else echo "skip:kein macOS-SDK (SDKROOT setzen) – oder auf einem Mac bauen"; fi ;;
    freebsd-*)
      if [[ -n "$(ssh_for "$t")" ]]; then echo ssh
      elif [[ "$HOST_OS" == FreeBSD && "$t" == freebsd-$HOST_ARCH ]]; then echo native
      elif [[ "$t" == freebsd-amd64 ]] && have cross && { have docker || have podman; }; then echo cross
      elif [[ "$t" == freebsd-amd64 ]]; then echo "skip:braucht 'cross' + Docker/Podman oder FREEBSD_SSH"
      else echo "skip:braucht einen FreeBSD-Rechner (FREEBSD_SSH=user@host)"; fi ;;
    windows-arm64)
      if [[ "$HOST_OS" == MINGW* || "$HOST_OS" == MSYS* ]]; then echo native
      else echo "skip:nur auf Windows oder per GitHub Actions baubar"; fi ;;
  esac
}

# ---------------------------------------------------------------- Setup
do_setup() {
  info "Werkzeuge einrichten"
  have cargo || { fail "Rust fehlt – bitte zuerst https://rustup.rs installieren"; exit 1; }
  local triples=()
  for t in "${TARGETS[@]}"; do
    case "$(method_for "$t")" in zigbuild|native|cross) triples+=("$(triple "$t")") ;; esac
  done
  if [[ ${#triples[@]} -gt 0 ]] && have rustup; then
    rustup target add "${triples[@]}" || warn "rustup target add fehlgeschlagen"
  fi
  if ! have cargo-zigbuild; then
    info "cargo-zigbuild installieren"
    cargo install --locked cargo-zigbuild || pip3 install --user cargo-zigbuild || warn "cargo-zigbuild nicht installiert"
  fi
  if ! have_zig; then
    info "zig installieren (pip ziglang)"
    pip3 install --user ziglang 2>/dev/null || pip3 install --user --break-system-packages ziglang || warn "zig bitte manuell installieren (https://ziglang.org)"
  fi
  if [[ " ${TARGETS[*]} " == *" freebsd-amd64 "* ]] && ! have cross && { have docker || have podman; }; then
    info "cross installieren (für freebsd-amd64)"
    cargo install --locked cross || warn "cross nicht installiert"
  fi
  if [[ " ${TARGETS[*]} " == *" windows-"* ]]; then
    if ! have x86_64-w64-mingw32-windres && ! have llvm-windres && ! compgen -c llvm-windres- >/dev/null; then
      warn "kein windres: Windows-EXE ohne Icon/Versionsinfo. Installieren: binutils-mingw-w64 (Debian/Ubuntu), mingw64-binutils (Fedora) oder llvm"
    fi
    if [[ -n "${SIGN_PFX:-}${SIGN_PKCS11_MODULE:-}" ]] && ! have osslsigncode; then
      warn "osslsigncode fehlt (Paket osslsigncode) – zum Signieren der Windows-EXE nötig"
    fi
  fi
  have perl || warn "perl fehlt (wird zum Mitkompilieren von OpenSSL benötigt)"
  have make || warn "make fehlt (wird zum Mitkompilieren von OpenSSL benötigt)"
  info "Setup fertig"
}

# ---------------------------------------------------------------- Signieren (Windows)
# Gibt 0 zurück, wenn signiert wurde; 1 = nicht signiert (kein Zertifikat); 2 = Fehler
sign_windows() {
  local exe="$1"
  [[ -z "${SIGN_PFX:-}${SIGN_PKCS11_MODULE:-}" ]] && return 1
  have osslsigncode || { fail "osslsigncode fehlt – EXE bleibt unsigniert"; return 2; }
  local out="$exe.signed" args=(sign -h sha256 -n "Tapo Control")
  [[ -n "${SIGN_URL:-}" ]] && args+=(-i "$SIGN_URL")
  args+=(-ts "${SIGN_TS:-http://time.certum.pl}")
  if [[ -n "${SIGN_PFX:-}" ]]; then
    args+=(-pkcs12 "$SIGN_PFX")
  else
    args+=(-pkcs11module "$SIGN_PKCS11_MODULE" -certs "${SIGN_CERT:?SIGN_CERT fehlt}" -key "${SIGN_KEY:?SIGN_KEY fehlt}")
  fi
  # Passwort/PIN über Datei statt Kommandozeile (nicht in der Prozessliste sichtbar)
  local passfile=""
  if [[ -n "${SIGN_PASS:-}" ]]; then
    passfile="$(mktemp)"; chmod 600 "$passfile"; printf '%s' "$SIGN_PASS" > "$passfile"
    args+=(-readpass "$passfile")
  fi
  info "Signiere $(basename "$exe")"
  local rc=0
  osslsigncode "${args[@]}" -in "$exe" -out "$out" || rc=$?
  [[ -n "$passfile" ]] && rm -f "$passfile"
  if [[ $rc -ne 0 ]]; then rm -f "$out"; fail "Signieren fehlgeschlagen"; return 2; fi
  mv -f "$out" "$exe"
  osslsigncode verify -in "$exe" 2>&1 | grep -E "Signer|Subject:|Timestamp|Signature verification" | head -6 || true
  return 0
}

# ---------------------------------------------------------------- Paketieren
package() {
  local t="$1" bin="$2" ext=""
  [[ $t == windows-* ]] && ext=".exe"
  local stage; stage="$(mktemp -d)"
  cp "$bin" "$stage/$APP$ext"
  cp "$ROOT/README.md" "$ROOT/LICENSE" "$stage/"
  mkdir -p "$DIST"
  if [[ $t == windows-* ]] && have zip; then
    (cd "$stage" && zip -qr "$DIST/$APP-$t.zip" .)
    echo "$DIST/$APP-$t.zip"
  else
    tar -C "$stage" -czf "$DIST/$APP-$t.tar.gz" .
    echo "$DIST/$APP-$t.tar.gz"
  fi
  rm -rf "$stage"
}

ensure_target() {
  local tr="$1"
  have rustup || return 0
  rustup target list --installed 2>/dev/null | grep -qx "$tr" && return 0
  info "Rust-Standardbibliothek für $tr installieren"
  rustup target add "$tr"
}

# ---------------------------------------------------------------- Build-Methoden
build_zigbuild() {
  local t="$1" tr; tr="$(triple "$t")"
  have cargo-zigbuild || { setv WHY "$t" "cargo-zigbuild fehlt (./build.sh --setup)"; return 1; }
  have_zig || { setv WHY "$t" "zig fehlt (./build.sh --setup)"; return 1; }
  ensure_target "$tr" || { setv WHY "$t" "rustup target add $tr fehlgeschlagen"; return 1; }
  local spec="$tr"
  [[ $t == linux-* ]] && spec="$tr.$GLIBC"
  (cd "$ROOT" && cargo zigbuild --release --target "$spec" ${JOBS_ARG[@]+"${JOBS_ARG[@]}"}) || { setv WHY "$t" "Compilerfehler (siehe oben)"; return 1; }
  BIN="$ROOT/target/$tr/release/$APP"
  if [[ $t == windows-* ]]; then BIN+=".exe"; fi
  return 0
}

build_native() {
  local t="$1" tr feats=(); tr="$(triple "$t")"
  [[ $t == freebsd-* ]] && feats=(--no-default-features --features gui)
  ensure_target "$tr" || { setv WHY "$t" "rustup target add $tr fehlgeschlagen"; return 1; }
  (cd "$ROOT" && cargo build --release --target "$tr" ${feats[@]+"${feats[@]}"} ${JOBS_ARG[@]+"${JOBS_ARG[@]}"}) || { setv WHY "$t" "Compilerfehler (siehe oben)"; return 1; }
  BIN="$ROOT/target/$tr/release/$APP"
  if [[ $t == windows-* ]]; then BIN+=".exe"; fi
  return 0
}

build_cross() {
  local t="$1" tr; tr="$(triple "$t")"
  (cd "$ROOT" && cross build --release --target "$tr" ${JOBS_ARG[@]+"${JOBS_ARG[@]}"}) || { setv WHY "$t" "cross-Build fehlgeschlagen"; return 1; }
  BIN="$ROOT/target/$tr/release/$APP"
  return 0
}

build_ssh() {
  local t="$1" host dir; host="$(ssh_for "$t")"; dir="${REMOTE_DIR:-$APP-build}"
  info "Quellcode nach $host:$dir übertragen"
  if have rsync && ssh "$host" command -v rsync >/dev/null 2>&1; then
    rsync -az --delete --exclude target --exclude dist --exclude .git "$ROOT/" "$host:$dir/" || { setv WHY "$t" "Übertragung fehlgeschlagen"; return 1; }
  else
    ssh "$host" "mkdir -p '$dir'" && tar -C "$ROOT" --exclude=./target --exclude=./dist --exclude=./.git -cf - . | ssh "$host" "tar -C '$dir' -xf -" \
      || { setv WHY "$t" "Übertragung fehlgeschlagen"; return 1; }
  fi
  local rarch; rarch="$(ssh "$host" uname -m)"
  case "$t:$rarch" in freebsd-amd64:amd64|freebsd-amd64:x86_64|freebsd-arm64:arm64|freebsd-arm64:aarch64) ;;
    *) setv WHY "$t" "$host hat Architektur $rarch, passt nicht zu $t"; return 1 ;; esac
  info "Auf $host bauen (OpenSSL aus dem FreeBSD-Basissystem)"
  ssh "$host" "cd '$dir' && cargo build --release --no-default-features --features gui" || { setv WHY "$t" "Build auf $host fehlgeschlagen"; return 1; }
  mkdir -p "$ROOT/target/remote/$t"
  scp -q "$host:$dir/target/release/$APP" "$ROOT/target/remote/$t/$APP" || { setv WHY "$t" "Herunterladen fehlgeschlagen"; return 1; }
  BIN="$ROOT/target/remote/$t/$APP"
  return 0
}

# ---------------------------------------------------------------- GitHub Actions
fetch_github() {
  local targets=("$@")
  have gh || { warn "gh (GitHub CLI) fehlt – https://cli.github.com"; return 1; }
  local branch; branch="$(git -C "$ROOT" rev-parse --abbrev-ref HEAD 2>/dev/null || echo main)"
  info "Starte GitHub-Workflow build.yml auf Branch $branch"
  gh workflow run build.yml --ref "$branch" || return 1
  sleep 5
  local id
  id="$(gh run list --workflow build.yml --branch "$branch" --limit 1 --json databaseId -q '.[0].databaseId')" || return 1
  info "Warte auf Lauf $id (kann wegen FreeBSD-arm64 über eine Stunde dauern) …"
  gh run watch "$id" --interval 60 >/dev/null || warn "Workflow nicht vollständig erfolgreich – lade, was da ist"
  mkdir -p "$DIST"
  for t in "${targets[@]}"; do
    if gh run download "$id" -n "$APP-$t" -D "$DIST" 2>/dev/null; then
      setv RES "$t" github
    else
      setv WHY "$t" "$(getv WHY "$t") / GitHub-Artefakt nicht verfügbar"
    fi
  done
}

# ---------------------------------------------------------------- Hauptablauf
[[ $SETUP -eq 1 ]] && do_setup

info "Host: $HOST_OS/$HOST_ARCH – Ziele: ${TARGETS[*]}"
printf '%-15s %s\n' "Ziel" "Methode"
for t in "${TARGETS[@]}"; do
  m="$(method_for "$t")"
  printf '  %-13s %s\n' "$t" "${m/skip:/übersprungen – }"
done
[[ $DRY -eq 1 ]] && exit 0

mkdir -p "$DIST"
GH_TODO=()
UNSIGNED=0
for t in "${TARGETS[@]}"; do
  m="$(method_for "$t")"
  if [[ $m == skip:* ]]; then
    setv RES "$t" skip; setv WHY "$t" "${m#skip:}"; GH_TODO+=("$t"); continue
  fi
  echo; info "[$t] Build mit $m"
  BIN=""
  if "build_$m" "$t" && [[ -f "$BIN" ]]; then
    note=""
    if [[ $t == windows-* ]]; then
      sign_windows "$BIN"; case $? in
        0) note=" (signiert)" ;;
        1) note=" (UNSIGNIERT – wird von der Intelligenten App-Steuerung blockiert)"; UNSIGNED=1 ;;
        *) note=" (Signieren fehlgeschlagen – unsigniert)"; UNSIGNED=1 ;;
      esac
    fi
    pkg="$(package "$t" "$BIN")"
    setv RES "$t" ok; setv WHY "$t" "$(basename "$pkg")$note"
  else
    setv RES "$t" fail; GH_TODO+=("$t")
    fail "[$t] $(getv WHY "$t")"
  fi
done

if [[ $GITHUB -eq 1 && ${#GH_TODO[@]} -gt 0 ]]; then
  echo; fetch_github "${GH_TODO[@]}"
fi

# Prüfsummen
if compgen -G "$DIST/$APP-*" >/dev/null; then
  (cd "$DIST" && { have sha256sum && sha256sum $APP-* || shasum -a 256 $APP-*; } > SHA256SUMS 2>/dev/null)
fi

echo; info "Ergebnis (Pakete in $DIST)"
ok=0
for t in "${TARGETS[@]}"; do
  case "$(getv RES "$t")" in
    ok)     printf "  ${G}✔${N} %-14s %s\n" "$t" "$(getv WHY "$t")"; ok=$((ok+1)) ;;
    github) printf "  ${G}✔${N} %-14s aus GitHub Actions\n" "$t"; ok=$((ok+1)) ;;
    skip)   printf "  ${Y}–${N} %-14s %s\n" "$t" "$(getv WHY "$t")" ;;
    *)      printf "  ${R}✘${N} %-14s %s\n" "$t" "$(getv WHY "$t")" ;;
  esac
done
if [[ $GITHUB -eq 0 && ${#GH_TODO[@]} -gt 0 ]]; then
  echo "  Tipp: ${B}./build.sh --github${N} holt die fehlenden Ziele aus GitHub Actions."
fi
if [[ $UNSIGNED -eq 1 ]]; then
  echo "  Hinweis: Windows-EXE ist unsigniert. Siehe README, Abschnitt Windows: Intelligente App-Steuerung."
fi
[[ $ok -eq ${#TARGETS[@]} ]]
