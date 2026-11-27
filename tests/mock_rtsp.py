#!/usr/bin/env python3
"""Minimaler RTSP-Server (TCP-interleaved, H.264, Basic-Auth) für Tests des Livebilds.
Erzeuge zuvor eine Datei, z. B.:
  ffmpeg -f lavfi -i testsrc=size=640x360:rate=15 -t 10 -c:v libx264 -profile:v baseline \
         -bf 0 -g 15 -x264-params slices=1 -f h264 test.h264
"""
import argparse, base64, socket, struct, threading, time

ap = argparse.ArgumentParser()
ap.add_argument("--file", required=True)
ap.add_argument("--port", type=int, default=554)
ap.add_argument("--user", default="kamera")
ap.add_argument("--password", default="Live!Pass")
ap.add_argument("--fps", type=float, default=15)
args = ap.parse_args()

data = open(args.file, "rb").read()


def split_nals(b):
    out, i, n = [], 0, len(b)
    starts = []
    while i < n - 3:
        if b[i] == 0 and b[i + 1] == 0 and (b[i + 2] == 1 or (b[i + 2] == 0 and i + 3 < n and b[i + 3] == 1)):
            sc = 3 if b[i + 2] == 1 else 4
            starts.append((i, i + sc))
            i += sc
        else:
            i += 1
    for k, (s, d) in enumerate(starts):
        e = starts[k + 1][0] if k + 1 < len(starts) else n
        out.append(b[d:e])
    return out


nals = split_nals(data)
sps = next(x for x in nals if x[0] & 0x1F == 7)
pps = next(x for x in nals if x[0] & 0x1F == 8)
# Zu Frames gruppieren: alles bis einschließlich einer VCL-NAL (1/5)
frames, cur = [], []
for x in nals:
    t = x[0] & 0x1F
    if t in (9,):
        continue
    cur.append(x)
    if t in (1, 5):
        frames.append(cur)
        cur = []
print(f"{len(frames)} Frames", flush=True)
AUTH = "Basic " + base64.b64encode(f"{args.user}:{args.password}".encode()).decode()


def rtp_packets(frame, seq, ts):
    pkts = []
    for ni, nal in enumerate(frame):
        last_nal = ni == len(frame) - 1
        if len(nal) <= 1400:
            pkts.append((nal, last_nal))
        else:
            hdr, payload = nal[0], nal[1:]
            fu_ind = (hdr & 0xE0) | 28
            typ = hdr & 0x1F
            pos = 0
            while pos < len(payload):
                chunk = payload[pos:pos + 1398]
                start = pos == 0
                end = pos + len(chunk) >= len(payload)
                fu_hdr = (0x80 if start else 0) | (0x40 if end else 0) | typ
                pkts.append((bytes([fu_ind, fu_hdr]) + chunk, last_nal and end))
                pos += len(chunk)
    out = []
    for payload, marker in pkts:
        h = struct.pack(">BBHII", 0x80, (0x80 if marker else 0) | 96, seq & 0xFFFF, ts & 0xFFFFFFFF, 0x12345678)
        out.append(h + payload)
        seq += 1
    return out, seq


def client(conn, addr):
    session = "4F3A2B1C"
    playing = threading.Event()
    stop = threading.Event()

    def streamer():
        playing.wait()
        seq, ts, i = 1000, 90000, 0
        try:
            while not stop.is_set():
                pk, seq = rtp_packets(frames[i % len(frames)], seq, ts)
                for p in pk:
                    conn.sendall(b"$\x00" + struct.pack(">H", len(p)) + p)
                i += 1
                ts += int(90000 / args.fps)
                time.sleep(1 / args.fps)
        except OSError:
            pass

    threading.Thread(target=streamer, daemon=True).start()
    buf = b""
    try:
        while True:
            d = conn.recv(65536)
            if not d:
                break
            buf += d
            while b"\r\n\r\n" in buf:
                # Interleaved-Daten vom Client (RTCP) überspringen
                while buf[:1] == b"$" and len(buf) >= 4:
                    ln = struct.unpack(">H", buf[2:4])[0]
                    if len(buf) < 4 + ln:
                        break
                    buf = buf[4 + ln:]
                if b"\r\n\r\n" not in buf:
                    break
                head, buf = buf.split(b"\r\n\r\n", 1)
                lines = head.decode(errors="replace").split("\r\n")
                method, url, _ = lines[0].split(" ", 2)
                hdr = {l.split(":", 1)[0].strip().lower(): l.split(":", 1)[1].strip() for l in lines[1:] if ":" in l}
                cseq = hdr.get("cseq", "0")
                def reply(code, text, extra="", body=b""):
                    r = f"RTSP/1.0 {code} {text}\r\nCSeq: {cseq}\r\n{extra}"
                    if body:
                        r += f"Content-Length: {len(body)}\r\n"
                    conn.sendall(r.encode() + b"\r\n" + body)
                if method == "OPTIONS":
                    reply(200, "OK", "Public: OPTIONS, DESCRIBE, SETUP, PLAY, TEARDOWN\r\n")
                    continue
                if hdr.get("authorization") != AUTH:
                    print("401 für", method, flush=True)
                    reply(401, "Unauthorized", 'WWW-Authenticate: Basic realm="TP-LINK IP-Camera"\r\n')
                    continue
                if method == "DESCRIBE":
                    base = url.rstrip("/") + "/"
                    sdp = ("v=0\r\no=- 0 0 IN IP4 127.0.0.1\r\ns=Session streamed by TP-LINK RTSP Server\r\n"
                           "t=0 0\r\nm=video 0 RTP/AVP 96\r\nc=IN IP4 0.0.0.0\r\n"
                           "a=rtpmap:96 H264/90000\r\n"
                           f"a=fmtp:96 packetization-mode=1;profile-level-id={sps[1:4].hex()};"
                           f"sprop-parameter-sets={base64.b64encode(sps).decode()},{base64.b64encode(pps).decode()}\r\n"
                           "a=control:track1\r\n").encode()
                    reply(200, "OK", f"Content-Base: {base}\r\nContent-Type: application/sdp\r\n", sdp)
                elif method == "SETUP":
                    reply(200, "OK", f"Transport: RTP/AVP/TCP;unicast;interleaved=0-1;ssrc=12345678\r\nSession: {session};timeout=60\r\n")
                elif method == "PLAY":
                    reply(200, "OK", f"Session: {session}\r\nRange: npt=0.000-\r\n")
                    print("PLAY von", addr, flush=True)
                    playing.set()
                elif method in ("TEARDOWN", "GET_PARAMETER", "SET_PARAMETER"):
                    reply(200, "OK", f"Session: {session}\r\n")
                    if method == "TEARDOWN":
                        stop.set()
                else:
                    reply(501, "Not Implemented")
    finally:
        stop.set()
        conn.close()


s = socket.socket()
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("127.0.0.1", args.port))
s.listen(5)
print("rtsp ready", flush=True)
while True:
    c, a = s.accept()
    threading.Thread(target=client, args=(c, a), daemon=True).start()
