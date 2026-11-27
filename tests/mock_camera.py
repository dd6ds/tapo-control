#!/usr/bin/env python3
"""Mock-Tapo-Kamera für Integrationstests.

Implementiert die Geräteseite beider Login-Verfahren:
  --mode legacy : encrypt_type 3 + AES-CBC securePassthrough (mit Tapo_tag-Prüfung)
  --mode tpap   : SPAKE2+ (pake_register/pake_share) + AES-128-CCM
Die Kurvenarithmetik stammt aus pytapo (transport/tpap/spake2p.py), ist also
unabhängig von der Rust-Implementierung.

Zusätzlich: TDP-Discovery-Antwort auf UDP (--udp-port).
"""
import argparse, base64, hashlib, hmac, json, os, socket, ssl, struct, sys, threading
from http.server import BaseHTTPRequestHandler, HTTPServer

sys.path.insert(0, os.environ.get("PYTAPO_TPAP_DIR", "."))
import spake2p as sp  # noqa: E402
from Crypto.Cipher import AES  # noqa: E402
from Crypto.Util.Padding import pad, unpad  # noqa: E402

ap = argparse.ArgumentParser()
ap.add_argument("--mode", choices=["legacy", "tpap", "tpap-hidden"], default="legacy")
ap.add_argument("--port", type=int, default=8443)
ap.add_argument("--bind", default="127.0.0.1")
ap.add_argument("--udp-ip", default="127.0.0.1")
ap.add_argument("--udp-port", type=int, default=0)
ap.add_argument("--password", default="CloudPass123!")
ap.add_argument("--hash", choices=["md5", "sha256"], default="sha256")
ap.add_argument("--cert", required=True)
ap.add_argument("--key", required=True)
args = ap.parse_args()

PW = args.password
MD5_UP = hashlib.md5(PW.encode()).hexdigest().upper()
SHA_UP = hashlib.sha256(PW.encode()).hexdigest().upper()
HASHED = SHA_UP if args.hash == "sha256" else MD5_UP

STATE = {
    "lens_mask": "off", "led": "on", "motion": "on", "sens": "50", "person": "off",
    "track": "off", "flip": "off", "inf_type": "auto",
    "presets": {"1": "Tür", "2": "Garten"}, "alarm": "off", "volume": 50,
    "moves": [], "log": [],
}
SESS = {}


def handle_method(req):
    m = req.get("method"); p = req.get("params", {}) or {}
    STATE["log"].append(m)
    ok = lambda r=None: {"method": m, "result": r or {}, "error_code": 0}
    if m == "getDeviceInfo":
        return ok({"device_info": {"basic_info": {"device_model": "C510W", "device_alias": "Einfahrt",
                   "sw_version": "1.3.4 Build 250101", "hw_version": "2.0", "mac": "AA-BB-CC-DD-EE-01",
                   "device_type": "SMART.IPCAMERA"}}})
    if m == "getLensMaskConfig":
        return ok({"lens_mask": {"lens_mask_info": {"enabled": STATE["lens_mask"]}}})
    if m == "setLensMaskConfig":
        STATE["lens_mask"] = p["lens_mask"]["lens_mask_info"]["enabled"]; return ok()
    if m == "getLedStatus":
        return ok({"led": {"config": {"enabled": STATE["led"]}}})
    if m == "setLedStatus":
        STATE["led"] = p["led"]["config"]["enabled"]; return ok()
    if m == "getDetectionConfig":
        return ok({"motion_detection": {"motion_det": {"enabled": STATE["motion"], "digital_sensitivity": STATE["sens"]}}})
    if m == "setDetectionConfig":
        md = p["motion_detection"]["motion_det"]; STATE["motion"] = md["enabled"]
        STATE["sens"] = md.get("digital_sensitivity", STATE["sens"]); return ok()
    if m == "getPersonDetectionConfig":
        return ok({"people_detection": {"detection": {"enabled": STATE["person"]}}})
    if m == "setPersonDetectionConfig":
        STATE["person"] = p["people_detection"]["detection"]["enabled"]; return ok()
    if m == "getTargetTrackConfig":
        return ok({"target_track": {"target_track_info": {"enabled": STATE["track"]}}})
    if m == "setTargetTrackConfig":
        STATE["track"] = p["target_track"]["target_track_info"]["enabled"]; return ok()
    if m == "getLdc":
        return ok({"image": {"switch": {"flip_type": STATE["flip"]}}})
    if m == "setLdc":
        sw = p["image"]["switch"]
        if "flip_type" in sw: STATE["flip"] = sw["flip_type"]
        return ok()
    if m == "getNightVisionModeConfig":
        return {"method": m, "error_code": -40210}
    if m == "getLightFrequencyInfo":
        return ok({"image": {"common": {"inf_type": STATE["inf_type"]}}})
    if m == "setDayNightModeConfig":
        STATE["inf_type"] = p["image"]["common"]["inf_type"]; return ok()
    if m == "getPresetConfig":
        ids = list(STATE["presets"].keys())
        return ok({"preset": {"preset": {"id": ids, "name": [STATE["presets"][i] for i in ids]}}})
    if m == "addMotorPostion":
        nid = str(max([int(i) for i in STATE["presets"]] + [0]) + 1)
        STATE["presets"][nid] = p["preset"]["set_preset"]["name"]; return ok()
    if m == "deletePreset":
        for i in p["preset"]["remove_preset"]["id"]: STATE["presets"].pop(i, None)
        return ok()
    if m == "motorMoveToPreset":
        STATE["moves"].append(("preset", p["preset"]["goto_preset"]["id"])); return ok()
    if m == "motorMove":
        mv = p["motor"]["move"]; STATE["moves"].append((mv["x_coord"], mv["y_coord"])); return ok()
    if m == "manualCalibrate":
        return ok()
    if m == "getSdCardStatus":
        return ok({"harddisk_manage": {"hd_info": [{"hd_info_1": {"status": "normal", "total_space": "59.5GB", "free_space": "12.1GB"}}]}})
    if m == "getLastAlarmInfo":
        return ok({"msg_alarm": {"chn1_msg_alarm_info": {"enabled": STATE["alarm"], "alarm_mode": ["sound", "light"]}}})
    if m == "setSpeakerVolume":
        STATE["volume"] = p["audio_config"]["speaker"]["volume"]; return ok()
    if m == "rebootDevice":
        return ok()
    if m == "set" and "msg_alarm" in req:
        STATE["alarm"] = req["msg_alarm"]["chn1_msg_alarm_info"]["enabled"]; return ok()
    if m == "do" and "msg_alarm" in req:
        return ok()
    return {"method": m, "error_code": -40210}


def multiple(req):
    if req.get("method") == "multipleRequest":
        return {"result": {"responses": [handle_method(r) for r in req["params"]["requests"]]}, "error_code": 0}
    r = handle_method(req)
    return {"error_code": r.get("error_code", 0), **({"result": r["result"]} if "result" in r else {})}


# ---------------- TPAP Geräteseite ----------------
SALT = os.urandom(16)
ITER = 1000
PREFIX = "$5$TapoSalt$"


def tpap_register(params):
    s = {}
    # Kamera erwartet SHA256-Passcode (2. Kandidat) → testet auch den Retry-Pfad
    passcode = sp.sha256_hex_upper(PW)
    cred = sp.sha256_crypt(passcode, PREFIX)
    dk = hashlib.pbkdf2_hmac("sha256", cred.encode(), SALT, ITER, 80)
    w0 = int.from_bytes(dk[:40], "big") % sp.N
    w1 = int.from_bytes(dk[40:], "big") % sp.N
    y = int.from_bytes(os.urandom(32), "big") % (sp.N - 1) + 1
    Y = sp.pt_add(sp.pt_mul(y, sp.G_POINT), sp.pt_mul(w0, sp.N_POINT))
    dev_random = os.urandom(32)
    s.update(w0=w0, w1=w1, y=y, Y=Y, dev_random=dev_random,
             user_random=base64.b64decode(params["user_random"]))
    SESS["pake"] = s
    expected_user = sp.md5_hex("admin")
    if params.get("username") != expected_user:
        return {"error_code": -40411}
    return {"error_code": 0, "result": {
        "dev_salt": base64.b64encode(SALT).decode(), "dev_share": base64.b64encode(sp.encode_point(Y)).decode(),
        "dev_random": base64.b64encode(dev_random).decode(), "iterations": ITER, "cipher_suites": 1,
        "encryption": "aes_128_ccm",
        "extra_crypt": {"type": "password_shadow", "params": {"passwd_id": 5, "passwd_prefix": PREFIX}}}}


def tpap_share(params):
    s = SESS["pake"]
    X = sp.decode_point(base64.b64decode(params["user_share"]))
    Xb, Yb = sp.encode_point(X), sp.encode_point(s["Y"])
    Z = sp.pt_mul(s["y"], sp.pt_add(X, sp.pt_neg(sp.pt_mul(s["w0"], sp.M_POINT))))
    V = sp.pt_mul(s["y"], sp.pt_mul(s["w1"], sp.G_POINT))
    context = hashlib.sha256(sp.CONTEXT_TAG + s["user_random"] + s["dev_random"]).digest()
    tr = sp._len_prefixed(context, b"", b"", sp.encode_point(sp.M_POINT), sp.encode_point(sp.N_POINT),
                          Xb, Yb, sp.encode_point(Z), sp.encode_point(V), s["w0"].to_bytes(32, "big"))
    ke = hashlib.sha256(tr).digest()
    conf = sp.hkdf_sha256(ke, None, b"ConfirmationKeys", 64)
    if not hmac.compare_digest(hmac.new(conf[:32], Yb, hashlib.sha256).digest(),
                               base64.b64decode(params["user_confirm"])):
        STATE["log"].append("pake_share_rejected")
        return {"error_code": -40401}
    shared = sp.hkdf_sha256(ke, None, b"SharedKey", 32)
    key = sp.hkdf_sha256(shared, b"tp-kdf-salt-aes128-key", b"tp-kdf-info-aes128-key", 32)[:16]
    nonce = sp.hkdf_sha256(shared, b"tp-kdf-salt-aes128-iv", b"tp-kdf-info-aes128-iv", 32)[:12]
    SESS.update(key=key, nonce=nonce, stok="tpapstok123", seq=100)
    return {"error_code": 0, "result": {"dev_confirm": base64.b64encode(
        hmac.new(conf[32:], Xb, hashlib.sha256).digest()).decode(), "stok": "tpapstok123", "start_seq": 100,
        "expired": 3600}}


def ccm_nonce(seq):
    return SESS["nonce"][:8] + struct.pack(">I", seq)


# ---------------- Legacy Geräteseite ----------------
def legacy_login(params):
    if args.mode != "legacy":
        return {"error_code": -40211}
    if "digest_passwd" in params:
        cn, nonce = params["cnonce"], SESS["nonce"]
        exp = hashlib.sha256((HASHED + cn + nonce).encode()).hexdigest().upper() + cn + nonce
        if params["digest_passwd"] != exp:
            return {"error_code": -40401, "result": {"data": {"code": -40401, "sec_left": 0}}}
        def tok(t):
            hk = hashlib.sha256((cn + HASHED + nonce).encode()).hexdigest().upper()
            return hashlib.sha256((t + cn + nonce + hk).encode()).digest()[:16]
        SESS.update(lsk=tok("lsk"), ivb=tok("ivb"), seq=42, cnonce=cn, stok="legacystok")
        return {"error_code": 0, "result": {"stok": "legacystok", "user_group": "root", "start_seq": 42}}
    cn = params["cnonce"]
    nonce = os.urandom(8).hex().upper()
    SESS["nonce"] = nonce
    confirm = hashlib.sha256((cn + HASHED + nonce).encode()).hexdigest().upper() + nonce + cn
    return {"error_code": -40413, "result": {"data": {"code": -40401, "encrypt_type": ["3"], "key": "x",
                                                        "nonce": nonce, "device_confirm": confirm}}}


class H(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):
        pass

    def reply(self, body, ctype="application/json"):
        if isinstance(body, dict):
            body = json.dumps(body).encode()
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        if self.path == "/":
            req = json.loads(raw)
            p = req.get("params", {})
            sub = p.get("sub_method")
            if sub == "discover":
                if args.mode == "tpap":
                    return self.reply({"error_code": 0, "result": {"tpap": {"pake": [2], "user_hash_type": 0}}})
                if args.mode == "tpap-hidden":
                    return self.reply({"error_code": -40209})
                return self.reply({"error_code": -40413, "result": {"data": {"encrypt_type": ["3"]}}})
            if sub == "pake_register":
                return self.reply(tpap_register(p))
            if sub == "pake_share":
                return self.reply(tpap_share(p))
            return self.reply(legacy_login(p))
        if self.path.startswith("/stok="):
            stok = self.path[len("/stok="):].split("/")[0]
            if stok != SESS.get("stok"):
                return self.reply({"error_code": -40401})
            if args.mode.startswith("tpap"):
                seq = struct.unpack(">I", raw[:4])[0]
                c = AES.new(SESS["key"], AES.MODE_CCM, nonce=ccm_nonce(seq), mac_len=16)
                try:
                    plain = c.decrypt_and_verify(raw[4:-16], raw[-16:])
                except ValueError:
                    return self.reply({"error_code": -40401})
                resp = json.dumps(multiple(json.loads(plain))).encode()
                c = AES.new(SESS["key"], AES.MODE_CCM, nonce=ccm_nonce(seq), mac_len=16)
                ct, tag = c.encrypt_and_digest(resp)
                return self.reply(struct.pack(">I", seq) + ct + tag, "application/octet-stream")
            # legacy
            seq = int(self.headers["Seq"])
            tag = hashlib.sha256((hashlib.sha256((HASHED + SESS["cnonce"]).encode()).hexdigest().upper()
                                  + raw.decode() + str(seq)).encode()).hexdigest().upper()
            if seq != SESS["seq"] or tag != self.headers["Tapo_tag"]:
                STATE["log"].append(f"bad_tag seq={seq} exp={SESS['seq']}")
                return self.reply({"error_code": -1})
            SESS["seq"] += 1
            outer = json.loads(raw)
            enc = base64.b64decode(outer["params"]["request"])
            inner = json.loads(unpad(AES.new(SESS["lsk"], AES.MODE_CBC, SESS["ivb"]).decrypt(enc), 16))
            resp = json.dumps(multiple(inner)).encode()
            ct = AES.new(SESS["lsk"], AES.MODE_CBC, SESS["ivb"]).encrypt(pad(resp, 16))
            return self.reply({"seq": seq, "result": {"response": base64.b64encode(ct).decode()}})
        if self.path == "/__state":
            return self.reply({k: v for k, v in STATE.items()})
        self.reply({"error_code": -1})

    def do_GET(self):
        if self.path == "/__state":
            return self.reply({k: v for k, v in STATE.items()})
        self.reply({"error_code": -1})


def udp_responder(port):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("0.0.0.0", port))
    while True:
        data, addr = s.recvfrom(4096)
        if len(data) < 16 or data[0] != 2:
            continue
        body = json.dumps({"result": {"device_id": "abc", "device_type": "SMART.IPCAMERA",
                           "device_model": "C510W(EU)", "ip": args.udp_ip, "mac": "AA-BB-CC-DD-EE-02",
                           "firmware_version": "1.0.5"}, "error_code": 0}).encode()
        s.sendto(b"\x02\x00\x00\x01" + b"\x00" * 12 + body, addr)


if args.udp_port:
    threading.Thread(target=udp_responder, args=(args.udp_port,), daemon=True).start()
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain(args.cert, args.key)
srv = HTTPServer((args.bind, args.port), H)
srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
print("ready", flush=True)
srv.serve_forever()
