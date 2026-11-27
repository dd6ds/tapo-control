//! Livebild per RTSP (retina) mit H.264-Software-Dekodierung (OpenH264).
//! H.265-Streams werden erkannt; dafür wird ein externer Player empfohlen.

use futures::StreamExt;
use retina::client::{PlayOptions, Session, SessionOptions, SetupOptions, TcpTransportOptions, Transport};
use retina::codec::{CodecItem, FrameFormat};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

pub struct Frame {
    pub width: usize,
    pub height: usize,
    pub rgba: Vec<u8>,
    pub seq: u64,
}

#[derive(Clone, Debug, PartialEq)]
pub enum StreamState {
    Connecting,
    Playing { codec: String, width: usize, height: usize },
    Unsupported(String),
    Error(String),
    Stopped,
}

pub struct LiveStream {
    pub frame: Arc<Mutex<Option<Frame>>>,
    pub state: Arc<Mutex<StreamState>>,
    stop: Arc<AtomicBool>,
}

impl LiveStream {
    pub fn start(url: String, user: String, password: String, repaint: impl Fn() + Send + 'static) -> Self {
        let frame = Arc::new(Mutex::new(None));
        let state = Arc::new(Mutex::new(StreamState::Connecting));
        let stop = Arc::new(AtomicBool::new(false));
        let (f, s, st) = (frame.clone(), state.clone(), stop.clone());
        std::thread::spawn(move || {
            let rt = match tokio::runtime::Builder::new_current_thread().enable_all().build() {
                Ok(rt) => rt,
                Err(e) => {
                    *s.lock().unwrap() = StreamState::Error(e.to_string());
                    return;
                }
            };
            let res = rt.block_on(run(url, user, password, f, s.clone(), st, &repaint));
            let mut g = s.lock().unwrap();
            match res {
                Err(e) => *g = StreamState::Error(e),
                Ok(()) => {
                    if !matches!(*g, StreamState::Unsupported(_)) {
                        *g = StreamState::Stopped
                    }
                }
            }
            drop(g);
            repaint();
        });
        Self { frame, state, stop }
    }

    pub fn stop(&self) {
        self.stop.store(true, Ordering::SeqCst);
    }

    pub fn state(&self) -> StreamState {
        self.state.lock().unwrap().clone()
    }
}

impl Drop for LiveStream {
    fn drop(&mut self) {
        self.stop();
    }
}

async fn run(
    url: String,
    user: String,
    password: String,
    frame: Arc<Mutex<Option<Frame>>>,
    state: Arc<Mutex<StreamState>>,
    stop: Arc<AtomicBool>,
    repaint: &(dyn Fn() + Send),
) -> Result<(), String> {
    let url = url::Url::parse(&url).map_err(|e| e.to_string())?;
    let creds = if user.is_empty() {
        None
    } else {
        Some(retina::client::Credentials { username: user, password })
    };
    let opts = SessionOptions::default().creds(creds).user_agent("tapo-control".into());
    let mut session = tokio::time::timeout(Duration::from_secs(10), Session::describe(url, opts))
        .await
        .map_err(|_| "Zeitüberschreitung (RTSP DESCRIBE)".to_string())?
        .map_err(|e| e.to_string())?;

    let Some(vi) = session.streams().iter().position(|s| s.media() == "video") else {
        return Err("Kein Videostream gefunden".into());
    };
    let codec = session.streams()[vi].encoding_name().to_lowercase();
    if codec != "h264" {
        *state.lock().unwrap() = StreamState::Unsupported(codec.to_uppercase());
        repaint();
        return Ok(());
    }
    session
        .setup(
            vi,
            SetupOptions::default()
                .transport(Transport::Tcp(TcpTransportOptions::default()))
                .frame_format(FrameFormat::SIMPLE),
        )
        .await
        .map_err(|e| e.to_string())?;
    let mut demux = session
        .play(PlayOptions::default().initial_seq(retina::client::InitialSequenceNumberPolicy::IgnoreSuspiciousValues))
        .await
        .map_err(|e| e.to_string())?
        .demuxed()
        .map_err(|e| e.to_string())?;

    let mut decoder = openh264::decoder::Decoder::new().map_err(|e| e.to_string())?;
    let mut seq = 0u64;
    let mut buf: Vec<u8> = vec![];
    while !stop.load(Ordering::SeqCst) {
        let item = match tokio::time::timeout(Duration::from_millis(500), demux.next()).await {
            Err(_) => continue, // Timeout → Stop-Flag prüfen
            Ok(None) => break,
            Ok(Some(Err(e))) => return Err(e.to_string()),
            Ok(Some(Ok(i))) => i,
        };
        let CodecItem::VideoFrame(vf) = item else { continue };
        match decoder.decode(vf.data()) {
            Ok(Some(yuv)) => {
                use openh264::formats::YUVSource;
                let (w, h) = yuv.dimensions();
                buf.resize(w * h * 4, 0);
                yuv.write_rgba8(&mut buf);
                seq += 1;
                *frame.lock().unwrap() = Some(Frame { width: w, height: h, rgba: std::mem::take(&mut buf), seq });
                let mut st = state.lock().unwrap();
                if !matches!(*st, StreamState::Playing { .. }) {
                    *st = StreamState::Playing { codec: "H.264".into(), width: w, height: h };
                }
                drop(st);
                repaint();
            }
            Ok(None) => {}
            Err(e) => log::debug!("Dekodierfehler: {e}"),
        }
    }
    Ok(())
}
