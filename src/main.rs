//! FleetShell test device server.
//!
//! Generates a random bacteria-themed name on start (e.g. "Lollygagging Listeria").
//! The name appears in the self-signed TLS certificate CN and in the web UI.
//!
//! Ports
//! -----
//!   8080  HTTP  - main web UI  (/, /data, /live, /ws, /status, /sse, /sse-live)
//!   8443  HTTPS - main web UI  (/, /data, /live, /ws, /status, /sse, /sse-live)
//!   4080  HTTP  - JSON API     (/api/data)
//!   4443  HTTPS - JSON API     (/api/data)
//!
//! /live demonstrates WebSocket over the terminated-HTTPS tunnel: a server-push
//! JSON stream at 1 Hz drives a scrolling bar chart and a live clock.
//!
//! /sse-live does the same over Server-Sent Events (GET /sse) and measures
//! per-event delivery delay to expose hops that buffer streaming responses.
//! /sse supports mode=sse|ndjson|plain plus interval_ms, heartbeat_s, pad,
//! count, stall_after_s and retry_ms query parameters.

use std::net::SocketAddr;
use std::os::fd::AsRawFd as _;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::{
	Extension, Json, Router,
	extract::{
		State,
		ws::{Message, WebSocket, WebSocketUpgrade},
	},
	response::{Html, IntoResponse},
	routing::{get, post},
};
use hyper::body::Incoming;
use hyper_util::rt::TokioIo;
use rcgen::CertificateParams;
use rustls::{
	ServerConfig,
	pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer},
};
use serde::{Deserialize, Serialize};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;
use tower::ServiceExt as _;
use tower_http::cors::CorsLayer;
use tracing::{error, info};

// -- Name generation -----------------------------------------------------------

const ADJECTIVES: &[&str] = &[
	"Sauntering",      "Wandering",     "Gallivanting",  "Meandering",
	"Lollygagging",    "Sashaying",     "Moseying",      "Traipsing",
	"Cavorting",       "Frolicking",    "Prancing",      "Skulking",
	"Tiptoeing",       "Slithering",    "Ambling",       "Prowling",
	"Discombobulated", "Flabbergasted", "Bewildered",    "Cantankerous",
	"Belligerent",     "Obstinate",     "Intrepid",      "Tenacious",
	"Befuddled",       "Bamboozled",    "Bedraggled",    "Beleaguered",
	"Perturbed",       "Exasperated",   "Nonplussed",    "Confounded",
];

const NOUNS: &[&str] = &[
	"Salmonella",    "Listeria",      "Shigella",       "Brucella",
	"Campylobacter", "Yersinia",      "Klebsiella",     "Helicobacter",
	"Streptococcus", "Staphylococcus","Pneumococcus",   "Meningococcus",
	"Treponema",     "Borrelia",      "Rickettsia",     "Legionella",
	"Pseudomonas",   "Acinetobacter", "Enterococcus",   "Clostridium",
	"Vibrio",        "Bacillus",      "Bordetella",     "Haemophilus",
	"Francisella",   "Pasteurella",   "Mycobacterium",  "Chlamydia",
	"Neisseria",     "Fusobacterium", "Bacteroides",    "Prevotella",
];

fn pick_name() -> String {
	use std::io::Read as _;

	let mut buf = [0u8; 8];
	if let Ok(mut f) = std::fs::File::open("/dev/urandom") {
		let _ = f.read_exact(&mut buf);
	}
	let s  = u64::from_le_bytes(buf);
	let s2 = s.wrapping_mul(0x9e3779b97f4a7c15).rotate_right(32);

	let adj  = ADJECTIVES[s  as usize % ADJECTIVES.len()];
	let noun = NOUNS     [s2 as usize % NOUNS.len()];
	format!("{adj} {noun}")
}

// -- Hostname ------------------------------------------------------------------

fn get_hostname() -> String {
	std::env::var("HOSTNAME")
		.or_else(|_| std::fs::read_to_string("/etc/hostname").map(|s| s.trim().to_string()))
		.unwrap_or_else(|_| "localhost".to_string())
}

// -- TLS -----------------------------------------------------------------------

fn generate_tls_acceptor(server_name: &str) -> Result<TlsAcceptor, Box<dyn std::error::Error>> {
	let hostname = get_hostname();

	let mut params = CertificateParams::new(vec![
		"localhost".to_string(),
		"127.0.0.1".to_string(),
		hostname.clone(),
	])?;
	params.distinguished_name.push(rcgen::DnType::CommonName,       server_name);
	params.distinguished_name.push(rcgen::DnType::OrganizationName, server_name);

	let key_pair = rcgen::KeyPair::generate()?;
	let cert     = params.self_signed(&key_pair)?;

	let cert_der = CertificateDer::from(cert.der().to_vec());
	let key_der  = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_pair.serialize_der()));

	let server_cfg = ServerConfig::builder()
		.with_no_client_auth()
		.with_single_cert(vec![cert_der], key_der)?;

	info!(cn = server_name, hostname, "self-signed TLS certificate generated");
	Ok(TlsAcceptor::from(Arc::new(server_cfg)))
}

// -- Shared accept loops -------------------------------------------------------
//
// Both functions use `serve_connection_with_upgrades` so that the HTTP/1.1
// Upgrade mechanism works - required for the WebSocket endpoint on /ws.

async fn serve_http(listener: TcpListener, app: Router) {
	loop {
		let (tcp, addr) = match listener.accept().await {
			Ok(pair) => pair,
			Err(e)   => { error!("accept: {e}"); continue; }
		};
		let svc = app.clone();
		tokio::spawn(async move {
			let local = tcp.local_addr().ok();
			let (mtu, mss) = socket_mtu_mss(tcp.as_raw_fd());
			let conn  = ConnInfo { peer: addr, local, mtu, mss };
			let io        = TokioIo::new(tcp);
			let hyper_svc = hyper::service::service_fn(move |mut req: hyper::Request<Incoming>| {
				let svc = svc.clone();
				req.extensions_mut().insert(conn);
				async move { svc.oneshot(req.map(axum::body::Body::new)).await }
			});
			if let Err(e) = hyper::server::conn::http1::Builder::new()
				.serve_connection(io, hyper_svc)
				.with_upgrades()
				.await
			{
				let s = e.to_string();
				if !s.contains("connection reset")
					&& !s.contains("broken pipe")
					&& !s.contains("unexpected EOF")
				{
					error!(%addr, "HTTP connection: {e}");
				}
			}
		});
	}
}

async fn serve_tls(listener: TcpListener, acceptor: TlsAcceptor, app: Router) {
	loop {
		let (tcp, addr) = match listener.accept().await {
			Ok(pair) => pair,
			Err(e)   => { error!("accept: {e}"); continue; }
		};
		let acceptor = acceptor.clone();
		let svc      = app.clone();
		tokio::spawn(async move {
			let local = tcp.local_addr().ok();
			let (mtu, mss) = socket_mtu_mss(tcp.as_raw_fd());
			let conn  = ConnInfo { peer: addr, local, mtu, mss };
			let tls = match acceptor.accept(tcp).await {
				Ok(t)  => t,
				Err(e) => { error!(%addr, "TLS handshake: {e}"); return; }
			};
			let io        = TokioIo::new(tls);
			let hyper_svc = hyper::service::service_fn(move |mut req: hyper::Request<Incoming>| {
				let svc = svc.clone();
				req.extensions_mut().insert(conn);
				async move { svc.oneshot(req.map(axum::body::Body::new)).await }
			});
			if let Err(e) = hyper::server::conn::http1::Builder::new()
				.serve_connection(io, hyper_svc)
				.with_upgrades()
				.await
			{
				let s = e.to_string();
				if !s.contains("connection reset")
					&& !s.contains("broken pipe")
					&& !s.contains("unexpected EOF")
				{
					error!(%addr, "connection: {e}");
				}
			}
		});
	}
}

// -- Per-connection info -------------------------------------------------------
//
// Captured from the accepted TCP socket and injected into each request's
// extensions. `local` is the address the connection actually landed on; this
// matters when the host has extra (dummy) interfaces, so we report the IP the
// client connected to rather than a generic host address.

#[derive(Clone, Copy)]
struct ConnInfo {
	peer:  SocketAddr,
	local: Option<SocketAddr>,
	/// Path MTU of the connection in bytes, if the kernel can report it.
	mtu:   Option<u32>,
	/// TCP maximum segment size of the connection in bytes, if available.
	mss:   Option<u32>,
}

/// Reads an integer socket option via getsockopt. Returns None on error or a
/// non-positive value (the kernel reports 0 when the value is not yet known).
fn get_sockopt_u32(fd: std::os::fd::RawFd, level: libc::c_int, optname: libc::c_int) -> Option<u32> {
	let mut val: libc::c_int = 0;
	let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
	// SAFETY: fd is a valid, open socket for the lifetime of this call; val and
	// len point to correctly-sized, writable storage matching the c_int option.
	let rc = unsafe {
		libc::getsockopt(
			fd,
			level,
			optname,
			&mut val as *mut libc::c_int as *mut libc::c_void,
			&mut len,
		)
	};
	if rc == 0 && val > 0 { Some(val as u32) } else { None }
}

/// Captures per-connection MTU and MSS from an accepted TCP socket's fd.
/// MTU comes from IP_MTU (or IPV6_MTU for v6 peers); MSS from TCP_MAXSEG.
fn socket_mtu_mss(fd: std::os::fd::RawFd) -> (Option<u32>, Option<u32>) {
	let mss = get_sockopt_u32(fd, libc::IPPROTO_TCP, libc::TCP_MAXSEG);
	let mtu = get_sockopt_u32(fd, libc::IPPROTO_IP, libc::IP_MTU)
		.or_else(|| get_sockopt_u32(fd, libc::IPPROTO_IPV6, libc::IPV6_MTU));
	(mtu, mss)
}

// -- Main-server state & handlers ----------------------------------------------

#[derive(Clone)]
struct MainState {
	/// Pre-rendered home page HTML.
	html:       Arc<String>,
	/// Pre-rendered /data page HTML.
	data_html:  Arc<String>,
	/// Pre-rendered /live page HTML.
	live_html:  Arc<String>,
	/// Pre-rendered /sse-live page HTML.
	sse_live_html: Arc<String>,
	/// Virtual display name (e.g. "Lollygagging Listeria").
	name:       Arc<String>,
	/// System hostname.
	hostname:   Arc<String>,
	/// Server start time - used to compute uptime for the WS stream.
	start_time: std::time::Instant,
	/// Number of currently-connected WebSocket clients.
	ws_clients: Arc<AtomicU64>,
	/// Number of currently-connected /sse clients.
	sse_clients: Arc<AtomicU64>,
}

async fn index_handler(
	State(s):  State<MainState>,
	conn:      Option<Extension<ConnInfo>>,
) -> Html<String> {
	let conn_str = match conn {
		Some(Extension(ci)) => match ci.local {
			Some(local) => format!(
				"Connection from {} to {}",
				ci.peer.ip(),
				local.ip(),
			),
			None => format!("Connection from {}", ci.peer.ip()),
		},
		None => "Connection details unavailable".to_string(),
	};
	Html((*s.html).replace("{CONN_INFO}", &conn_str))
}

async fn data_handler(State(s): State<MainState>) -> Html<String> {
	Html((*s.data_html).clone())
}

async fn live_handler(State(s): State<MainState>) -> Html<String> {
	Html((*s.live_html).clone())
}

// -- /status handler -------------------------------------------------------------

/// System uptime in whole seconds, read from /proc/uptime (Linux).
fn read_system_uptime() -> Option<u64> {
	let content = std::fs::read_to_string("/proc/uptime").ok()?;
	content
		.split_whitespace()
		.next()?
		.parse::<f64>()
		.ok()
		.map(|secs| secs as u64)
}

#[derive(Serialize)]
struct StatusResp {
	timestamp:    u64,
	server_ip:    Option<String>,
	requestor_ip: Option<String>,
	hostname:     String,
	displayname:  String,
	uptime:       Option<u64>,
	mtu:          Option<u32>,
	mss:          Option<u32>,
}

async fn status_handler(
	State(s): State<MainState>,
	conn:     Option<Extension<ConnInfo>>,
) -> Json<StatusResp> {
	let timestamp = SystemTime::now()
		.duration_since(UNIX_EPOCH)
		.unwrap_or_default()
		.as_secs();

	let (server_ip, requestor_ip, mtu, mss) = match conn {
		Some(Extension(ci)) => (
			ci.local.map(|l| l.ip().to_string()),
			Some(ci.peer.ip().to_string()),
			ci.mtu,
			ci.mss,
		),
		None => (None, None, None, None),
	};

	Json(StatusResp {
		timestamp,
		server_ip,
		requestor_ip,
		hostname:    (*s.hostname).clone(),
		displayname: (*s.name).clone(),
		uptime:      read_system_uptime(),
		mtu,
		mss,
	})
}

// -- WebSocket handler ---------------------------------------------------------

/// HTTP upgrade entry-point for `GET /ws`.
async fn ws_handler(
	ws:             WebSocketUpgrade,
	State(state):   State<MainState>,
) -> impl IntoResponse {
	ws.on_upgrade(move |socket| handle_ws(socket, state))
}

/// Drives a single WebSocket connection.
///
/// Pushes a JSON stats message every second:
/// ```json
/// { "unix_ms": 1705316245000, "uptime_secs": 42, "ws_clients": 2 }
/// ```
/// Terminates cleanly on close frame or send error.
async fn handle_ws(mut socket: WebSocket, state: MainState) {
	let n = state.ws_clients.fetch_add(1, Ordering::Relaxed) + 1;
	info!(clients = n, "WebSocket client connected");

	let mut ticker = tokio::time::interval(Duration::from_secs(1));

	loop {
		tokio::select! {
			_ = ticker.tick() => {
				let uptime_secs = state.start_time.elapsed().as_secs();
				let ws_clients  = state.ws_clients.load(Ordering::Relaxed);
				let unix_ms     = SystemTime::now()
					.duration_since(UNIX_EPOCH)
					.unwrap_or_default()
					.as_millis() as u64;

				let payload = serde_json::json!({
					"unix_ms":     unix_ms,
					"uptime_secs": uptime_secs,
					"ws_clients":  ws_clients,
				});

				if socket.send(Message::Text(payload.to_string().into())).await.is_err() {
					break;
				}
			}
			msg = socket.recv() => {
				match msg {
					Some(Ok(Message::Close(_))) | None => break,
					_ => {} // ignore ping / pong / text from client
				}
			}
		}
	}

	let n = state.ws_clients.fetch_sub(1, Ordering::Relaxed) - 1;
	info!(clients = n, "WebSocket client disconnected");
}

// -- SSE stream ---------------------------------------------------------------
//
// GET /sse streams events at a configurable rate without ever completing the
// response (unless `count` is set). It exists to reproduce problems with
// gateways/proxies that buffer a response until it is complete instead of
// forwarding bytes as they arrive.
//
// The body is generated by hand (not with axum::response::Sse) so that the
// same event sequence can be emitted in three wire formats:
//
//   mode=sse     Content-Type: text/event-stream   (default, like Sirius)
//   mode=ndjson  Content-Type: application/x-ndjson
//   mode=plain   no Content-Type header, SSE-formatted text
//
// Comparing the modes shows whether a gateway decides to stream based on the
// content type or streams every never-ending response.
//
// Every data event carries `server_unix_ms`, which lets the client compute the
// delivery delay per event. A buffering hop shows up as growing delays or as
// bursts of events arriving at the same moment.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum StreamMode {
	Sse,
	Ndjson,
	Plain,
}

impl StreamMode {
	fn parse(s: Option<&str>) -> Option<Self> {
		match s.unwrap_or("sse") {
			"sse"    => Some(Self::Sse),
			"ndjson" => Some(Self::Ndjson),
			"plain"  => Some(Self::Plain),
			_        => None,
		}
	}

	fn as_str(self) -> &'static str {
		match self {
			Self::Sse    => "sse",
			Self::Ndjson => "ndjson",
			Self::Plain  => "plain",
		}
	}
}

/// Query parameters accepted by `GET /sse`. All are optional.
#[derive(Deserialize, Debug)]
struct SseParams {
	/// Wire format: sse (default), ndjson, plain.
	mode:          Option<String>,
	/// Milliseconds between data events (default 1000, minimum 10).
	interval_ms:   Option<u64>,
	/// Seconds between heartbeat messages (default 5, 0 disables them).
	heartbeat_s:   Option<u64>,
	/// Extra padding bytes added to every data event (default 0, max 1 MiB).
	pad:           Option<usize>,
	/// Finish the response after this many data events (default 0 = endless).
	count:         Option<u64>,
	/// Stop sending anything after this many seconds, but keep the connection open.
	stall_after_s: Option<u64>,
	/// Emit an SSE `retry:` field with this value at stream start.
	retry_ms:      Option<u64>,
}

/// Validated stream configuration derived from [`SseParams`].
#[derive(Clone, Copy, Debug)]
struct SseConfig {
	mode:        StreamMode,
	interval:    Duration,
	heartbeat:   Option<Duration>,
	pad:         usize,
	count:       u64,
	stall_after: Option<Duration>,
	retry_ms:    Option<u64>,
}

const SSE_MAX_PAD: usize = 1024 * 1024;

impl SseConfig {
	fn from_params(p: &SseParams) -> Result<Self, String> {
		let mode = StreamMode::parse(p.mode.as_deref())
			.ok_or_else(|| format!("invalid mode {:?}, expected sse, ndjson or plain", p.mode.as_deref().unwrap_or("")))?;
		let pad = p.pad.unwrap_or(0);
		if pad > SSE_MAX_PAD {
			return Err(format!("pad must be at most {SSE_MAX_PAD}"));
		}
		Ok(Self {
			mode,
			interval:    Duration::from_millis(p.interval_ms.unwrap_or(1000).max(10)),
			heartbeat:   match p.heartbeat_s.unwrap_or(5) {
				0 => None,
				s => Some(Duration::from_secs(s)),
			},
			pad,
			count:       p.count.unwrap_or(0),
			stall_after: p.stall_after_s.filter(|s| *s > 0).map(Duration::from_secs),
			retry_ms:    p.retry_ms,
		})
	}
}

fn unix_ms_now() -> u64 {
	SystemTime::now()
		.duration_since(UNIX_EPOCH)
		.unwrap_or_default()
		.as_millis() as u64
}

/// Per-connection stream state. Dropping it (client gone or stream finished)
/// decrements the client counter and logs a summary line.
struct SseStream {
	cfg:          SseConfig,
	ticker:       tokio::time::Interval,
	heartbeat:    Option<tokio::time::Interval>,
	stall_at:     Option<tokio::time::Instant>,
	opened:       std::time::Instant,
	server_start: std::time::Instant,
	clients:      Arc<AtomicU64>,
	peer:         String,
	/// Sequence number of the next data event.
	seq:          u64,
	/// Number of data events sent on this connection.
	sent:         u64,
	/// Number of body bytes produced on this connection.
	bytes:        u64,
	/// Pending `retry:` preamble, emitted once as the first chunk.
	retry_once:   Option<u64>,
	finished:     bool,
}

enum SseTick {
	Data,
	Heartbeat,
	Stall,
}

async fn tick_opt(iv: &mut Option<tokio::time::Interval>) {
	match iv {
		Some(i) => { i.tick().await; }
		None    => std::future::pending::<()>().await,
	}
}

async fn sleep_opt(deadline: Option<tokio::time::Instant>) {
	match deadline {
		Some(d) => tokio::time::sleep_until(d).await,
		None    => std::future::pending::<()>().await,
	}
}

impl SseStream {
	/// Produces the next body chunk, or None when the response is complete.
	async fn next_chunk(&mut self) -> Option<axum::body::Bytes> {
		if self.finished {
			return None;
		}
		if let Some(ms) = self.retry_once.take() {
			if self.cfg.mode != StreamMode::Ndjson {
				return Some(self.emit(format!("retry: {ms}\n\n")));
			}
		}

		let tick = tokio::select! {
			_ = self.ticker.tick()             => SseTick::Data,
			_ = tick_opt(&mut self.heartbeat)  => SseTick::Heartbeat,
			_ = sleep_opt(self.stall_at)       => SseTick::Stall,
		};

		match tick {
			SseTick::Stall => {
				info!(peer = %self.peer, sent = self.sent, "SSE stream stalling on purpose (connection kept open)");
				// Never produce another chunk; the connection stays open until
				// the client or an intermediate hop gives up.
				std::future::pending::<()>().await;
				None
			}
			SseTick::Heartbeat => {
				let chunk = match self.cfg.mode {
					StreamMode::Ndjson => format!(
						"{}\n",
						serde_json::json!({ "heartbeat": true, "server_unix_ms": unix_ms_now() }),
					),
					StreamMode::Sse | StreamMode::Plain => "data: heartbeat\n\n".to_string(),
				};
				Some(self.emit(chunk))
			}
			SseTick::Data => {
				if self.cfg.count > 0 && self.sent >= self.cfg.count {
					self.finished = true;
					let end = serde_json::json!({ "end": true, "sent": self.sent, "server_unix_ms": unix_ms_now() });
					return Some(self.emit(self.frame(None, &end)));
				}
				let mut payload = serde_json::json!({
					"seq":            self.seq,
					"server_unix_ms": unix_ms_now(),
					"uptime_secs":    self.server_start.elapsed().as_secs(),
					"sse_clients":    self.clients.load(Ordering::Relaxed),
					"mode":           self.cfg.mode.as_str(),
				});
				if self.cfg.pad > 0 {
					payload["pad"] = serde_json::Value::String(".".repeat(self.cfg.pad));
				}
				let chunk = self.frame(Some(self.seq), &payload);
				self.seq  += 1;
				self.sent += 1;
				Some(self.emit(chunk))
			}
		}
	}

	/// Formats one data event in the configured wire format.
	fn frame(&self, id: Option<u64>, payload: &serde_json::Value) -> String {
		match self.cfg.mode {
			StreamMode::Ndjson => format!("{payload}\n"),
			StreamMode::Sse | StreamMode::Plain => match id {
				Some(id) => format!("id: {id}\ndata: {payload}\n\n"),
				None     => format!("data: {payload}\n\n"),
			},
		}
	}

	fn emit(&mut self, chunk: String) -> axum::body::Bytes {
		self.bytes += chunk.len() as u64;
		axum::body::Bytes::from(chunk)
	}
}

impl Drop for SseStream {
	fn drop(&mut self) {
		let n = self.clients.fetch_sub(1, Ordering::Relaxed).saturating_sub(1);
		info!(
			peer     = %self.peer,
			mode     = self.cfg.mode.as_str(),
			sent     = self.sent,
			bytes    = self.bytes,
			secs     = self.opened.elapsed().as_secs_f32(),
			finished = self.finished,
			clients  = n,
			"SSE client disconnected",
		);
	}
}

/// `GET /sse` - see the section comment above for the query parameters.
async fn sse_handler(
	State(state):        State<MainState>,
	conn:                Option<Extension<ConnInfo>>,
	headers:             axum::http::HeaderMap,
	axum::extract::Query(params): axum::extract::Query<SseParams>,
) -> axum::response::Response {
	use axum::http::{StatusCode, header};

	let cfg = match SseConfig::from_params(&params) {
		Ok(c)  => c,
		Err(e) => return (StatusCode::BAD_REQUEST, e).into_response(),
	};

	let peer = conn
		.map(|Extension(ci)| ci.peer.to_string())
		.unwrap_or_else(|| "unknown".to_string());

	// Resume after Last-Event-ID (sent automatically by EventSource on reconnect).
	let last_id = headers
		.get("last-event-id")
		.and_then(|v| v.to_str().ok())
		.and_then(|v| v.trim().parse::<u64>().ok());
	let first_seq = last_id.map_or(0, |id| id + 1);

	let n = state.sse_clients.fetch_add(1, Ordering::Relaxed) + 1;
	info!(peer, ?cfg, last_event_id = ?last_id, clients = n, "SSE client connected");

	let now = tokio::time::Instant::now();
	let mut ticker = tokio::time::interval(cfg.interval);
	ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
	let heartbeat = cfg.heartbeat.map(|p| {
		let mut iv = tokio::time::interval_at(now + p, p);
		iv.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
		iv
	});

	let stream_state = SseStream {
		cfg,
		ticker,
		heartbeat,
		stall_at:     cfg.stall_after.map(|d| now + d),
		opened:       std::time::Instant::now(),
		server_start: state.start_time,
		clients:      state.sse_clients.clone(),
		peer,
		seq:          first_seq,
		sent:         0,
		bytes:        0,
		retry_once:   cfg.retry_ms,
		finished:     false,
	};

	let body_stream = futures_util::stream::unfold(stream_state, |mut st| async move {
		let chunk = st.next_chunk().await?;
		Some((Ok::<_, std::convert::Infallible>(chunk), st))
	});

	let mut builder = axum::http::Response::builder()
		.status(StatusCode::OK)
		.header(header::CACHE_CONTROL, "no-cache");
	builder = match cfg.mode {
		StreamMode::Sse    => builder.header(header::CONTENT_TYPE, "text/event-stream"),
		StreamMode::Ndjson => builder.header(header::CONTENT_TYPE, "application/x-ndjson"),
		// Deliberately no Content-Type at all.
		StreamMode::Plain  => builder,
	};

	builder
		.body(axum::body::Body::from_stream(body_stream))
		.unwrap_or_else(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response())
}

async fn sse_live_handler(State(s): State<MainState>) -> Html<String> {
	Html((*s.sse_live_html).clone())
}

// -- Service-key check ---------------------------------------------------------

#[derive(Deserialize)]
struct CheckReq { servicekey: String }

#[derive(Serialize)]
struct CheckResp { ok: bool }

const SECRET_KEY: &str = "i-love-healthineers-so-much";

async fn check_handler(Json(body): Json<CheckReq>) -> Json<CheckResp> {
	Json(CheckResp { ok: body.servicekey == SECRET_KEY })
}

fn build_main_router(state: MainState) -> Router {
	Router::new()
		.route("/",      get(index_handler))
		.route("/data",  get(data_handler))
		.route("/live",  get(live_handler))
		.route("/status", get(status_handler))
		.route("/ws",    get(ws_handler))
		.route("/sse",   get(sse_handler))
		.route("/sse-live", get(sse_live_handler))
		.route("/check", post(check_handler))
		.with_state(state)
}

// -- API-server state & handlers -----------------------------------------------

#[derive(Clone)]
struct ApiState {
	port: u16,
}

async fn api_data_handler(State(s): State<ApiState>) -> Json<serde_json::Value> {
	Json(serde_json::json!({
		"message": format!("this is retrieved from port {}", s.port)
	}))
}

fn build_api_router(port: u16) -> Router {
	Router::new()
		.route("/api/data", get(api_data_handler))
		.layer(CorsLayer::permissive())
		.with_state(ApiState { port })
}

// -- HTML: home page -----------------------------------------------------------

const HTML_TEMPLATE: &str = r##"<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>{NAME}</title>
  <style>
    *, *::before, *::after { box-sizing: border-box; margin: 0; padding: 0; }
    :root {
      --bg:     #282828; --bg1:    #3c3836; --bg2:    #504945; --bg3:    #665c54;
      --fg:     #ebdbb2; --fg2:    #d5c4a1; --gray:   #928374;
      --red:    #fb4934; --green:  #b8bb26; --yellow: #fabd2f;
      --blue:   #83a598; --blue-d: #458588; --aqua:   #8ec07c;
    }
    body {
      background: var(--bg); color: var(--fg);
      font-family: 'Segoe UI', system-ui, sans-serif;
      min-height: 100vh; display: flex; align-items: center;
      justify-content: center; padding: 2rem;
    }
    .container {
      width: 100%; max-width: 560px;
      display: flex; flex-direction: column; align-items: center; gap: 2.5rem;
    }
    nav { align-self: stretch; display: flex; justify-content: flex-end; gap: 0.5rem; }
    nav a {
      color: var(--aqua); font-size: 0.9rem; font-weight: 600;
      text-decoration: none; letter-spacing: 0.06em;
      padding: 0.4rem 0.8rem; border: 1px solid var(--bg2);
      border-radius: 6px; transition: background 0.15s, color 0.15s;
    }
    nav a:hover { background: var(--bg1); color: var(--blue); }
    .brand { text-align: center; }
    .brand h1 {
      font-size: 2.9rem; font-weight: 700; letter-spacing: 0.03em;
      color: var(--yellow); line-height: 1.15;
      text-shadow: 0 2px 16px rgba(250,189,47,0.20);
    }
    .brand .subtitle {
      margin-top: 0.45rem; font-size: 0.82rem; color: var(--gray);
      letter-spacing: 0.12em; text-transform: uppercase;
    }
    .brand .conn-info {
      margin-top: 0.9rem; font-size: 1.25rem; font-weight: 600;
      color: var(--fg2); letter-spacing: 0.02em; line-height: 1.3;
    }
    .card {
      background: var(--bg1); border: 1px solid var(--bg2); border-radius: 12px;
      padding: 2rem 2.5rem; width: 100%;
      display: flex; flex-direction: column; gap: 1.1rem;
    }
    .field { display: flex; flex-direction: column; gap: 0.45rem; }
    label {
      font-size: 0.78rem; font-weight: 600; color: var(--fg2);
      letter-spacing: 0.10em; text-transform: uppercase;
    }
    input[type="text"] {
      width: 100%; padding: 0.85rem 1.1rem; font-size: 1.2rem;
      background: var(--bg); color: var(--fg);
      border: 2px solid var(--bg3); border-radius: 8px;
      outline: none; font-family: inherit;
      transition: border-color 0.18s, box-shadow 0.18s;
    }
    input[type="text"]::placeholder { color: var(--gray); }
    input[type="text"]:focus {
      border-color: var(--blue); box-shadow: 0 0 0 3px rgba(131,165,152,0.18);
    }
    button {
      padding: 0.85rem 1rem; font-size: 1.05rem; font-weight: 700;
      background: var(--blue-d); color: var(--fg);
      border: none; border-radius: 8px; cursor: pointer;
      letter-spacing: 0.05em; font-family: inherit;
      transition: background 0.15s, transform 0.08s;
    }
    button:hover  { background: var(--blue); }
    button:active { transform: scale(0.97); }
    .result { display: none; flex-direction: column; align-items: center; gap: 1.1rem; }
    .result.visible {
      display: flex;
      animation: pop-in 0.38s cubic-bezier(0.34,1.56,0.64,1) both;
    }
    @keyframes pop-in {
      from { opacity: 0; transform: scale(0.55); }
      to   { opacity: 1; transform: scale(1);    }
    }
    .circle {
      width: 168px; height: 168px; border-radius: 50%;
      display: flex; align-items: center; justify-content: center;
      box-shadow: 0 6px 36px rgba(0,0,0,0.45);
    }
    .circle.ok  { background: var(--green); }
    .circle.err { background: var(--red);   }
    .circle svg {
      width: 84px; height: 84px; stroke: #282828; stroke-width: 3;
      stroke-linecap: round; stroke-linejoin: round; fill: none;
    }
    .result-label { font-size: 1.35rem; font-weight: 700; letter-spacing: 0.06em; text-transform: uppercase; }
    .result-label.ok  { color: var(--green); }
    .result-label.err { color: var(--red);   }
  </style>
</head>
<body>
  <div class="container">
    <nav>
      <a href="/data">API Data →</a>
      <a href="/live">Live WS →</a>
      <a href="/sse-live">Live SSE →</a>
    </nav>
    <div class="brand">
      <h1>{NAME}</h1>
      <div class="subtitle">Test Device Portal running on {HOSTNAME}</div>
      <div class="conn-info">{CONN_INFO}</div>
    </div>
    <div class="card">
      <div class="field">
        <label for="sk">Servicekey</label>
        <input type="text" id="sk" placeholder="Enter service key…"
               autocomplete="off" spellcheck="false">
      </div>
      <button onclick="checkKey()">Submit</button>
    </div>
    <div class="result" id="result">
      <div class="circle" id="circle">
        <svg id="icon" viewBox="0 0 24 24"></svg>
      </div>
      <div class="result-label" id="msg"></div>
    </div>
  </div>
  <script>
    async function checkKey() {
      const val = document.getElementById('sk').value.trim();
      let data;
      try {
        const res = await fetch('/check', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ servicekey: val }),
        });
        data = await res.json();
      } catch (e) { console.error('fetch failed', e); return; }

      const resultEl = document.getElementById('result');
      const circleEl = document.getElementById('circle');
      const iconEl   = document.getElementById('icon');
      const msgEl    = document.getElementById('msg');
      resultEl.classList.remove('visible');
      void resultEl.offsetWidth;
      if (data.ok) {
        circleEl.className = 'circle ok';
        iconEl.innerHTML   = '<polyline points="20 6 9 17 4 12"/>';
        msgEl.className    = 'result-label ok';
        msgEl.textContent  = 'Access Granted';
      } else {
        circleEl.className = 'circle err';
        iconEl.innerHTML   = '<line x1="18" y1="6" x2="6" y2="18"/>'
                           + '<line x1="6"  y1="6" x2="18" y2="18"/>';
        msgEl.className    = 'result-label err';
        msgEl.textContent  = 'Access Denied';
      }
      resultEl.classList.add('visible');
    }
    document.getElementById('sk').addEventListener('keydown', e => {
      if (e.key === 'Enter') checkKey();
    });
  </script>
</body>
</html>
"##;

// -- HTML: /data page ----------------------------------------------------------

const DATA_HTML_TEMPLATE: &str = r##"<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>API Data - {NAME}</title>
  <style>
    *, *::before, *::after { box-sizing: border-box; margin: 0; padding: 0; }
    :root {
      --bg:     #282828; --bg1:    #3c3836; --bg2:    #504945; --bg3:    #665c54;
      --fg:     #ebdbb2; --fg2:    #d5c4a1; --gray:   #928374;
      --red:    #fb4934; --green:  #b8bb26; --yellow: #fabd2f;
      --blue:   #83a598; --blue-d: #458588; --aqua:   #8ec07c; --orange: #fe8019;
    }
    body {
      background: var(--bg); color: var(--fg);
      font-family: 'Segoe UI', system-ui, sans-serif;
      min-height: 100vh; display: flex; align-items: center;
      justify-content: center; padding: 2rem;
    }
    .container {
      width: 100%; max-width: 620px;
      display: flex; flex-direction: column; align-items: center; gap: 2.5rem;
    }
    nav { align-self: stretch; display: flex; gap: 0.5rem; }
    nav a {
      color: var(--aqua); font-size: 0.9rem; font-weight: 600;
      text-decoration: none; letter-spacing: 0.06em;
      padding: 0.4rem 0.8rem; border: 1px solid var(--bg2);
      border-radius: 6px; transition: background 0.15s, color 0.15s;
    }
    nav a:hover { background: var(--bg1); color: var(--blue); }
    .brand { text-align: center; }
    .brand h1 {
      font-size: 2.4rem; font-weight: 700; color: var(--yellow);
      letter-spacing: 0.03em; line-height: 1.15;
    }
    .brand .subtitle {
      margin-top: 0.4rem; font-size: 0.82rem; color: var(--gray);
      letter-spacing: 0.12em; text-transform: uppercase;
    }
    .msg-card {
      background: var(--bg1); border: 1px solid var(--bg2);
      border-radius: 12px; padding: 2.5rem 2.5rem;
      width: 100%; display: flex; flex-direction: column;
      align-items: center; gap: 1.4rem;
    }
    .msg-label {
      font-size: 0.78rem; font-weight: 600; color: var(--fg2);
      letter-spacing: 0.12em; text-transform: uppercase; align-self: flex-start;
    }
    .msg-box {
      width: 100%; background: var(--bg); border: 2px solid var(--bg3);
      border-radius: 8px; padding: 1.8rem 1.6rem;
      min-height: 7rem;
      display: flex; align-items: center; justify-content: center;
      transition: border-color 0.25s;
    }
    .msg-box.ok   { border-color: var(--aqua); }
    .msg-box.err  { border-color: var(--red);  }
    .msg-text {
      font-size: 1.45rem; font-weight: 600; color: var(--aqua);
      text-align: center; line-height: 1.4;
      opacity: 0; transform: translateY(8px);
      transition: opacity 0.3s, transform 0.3s;
    }
    .msg-text.visible { opacity: 1; transform: translateY(0); }
    .status {
      font-size: 0.85rem; color: var(--gray); font-family: monospace;
      align-self: flex-start; min-height: 1.2em;
    }
    .status.ok   { color: var(--green); }
    .status.err  { color: var(--red);   }
    .cert-hint {
      background: var(--bg); border: 1px solid var(--orange);
      border-radius: 8px; padding: 1rem 1.2rem;
      width: 100%; display: none; flex-direction: column; gap: 0.8rem;
    }
    .cert-hint p { font-size: 0.88rem; color: var(--fg2); line-height: 1.5; }
    .cert-hint a {
      color: var(--orange); font-size: 0.88rem; font-weight: 600;
      word-break: break-all;
    }
    .cert-hint .hint-row {
      display: flex; gap: 0.8rem; align-items: center; flex-wrap: wrap;
    }
    .btn {
      padding: 0.7rem 1.4rem; font-size: 0.95rem; font-weight: 700;
      background: var(--blue-d); color: var(--fg);
      border: none; border-radius: 8px; cursor: pointer;
      font-family: inherit; letter-spacing: 0.04em;
      transition: background 0.15s, transform 0.08s;
    }
    .btn:hover  { background: var(--blue); }
    .btn:active { transform: scale(0.97); }
    .port-row {
      display: flex; gap: 0.6rem; flex-wrap: wrap; justify-content: center;
    }
    .port-badge {
      font-size: 0.8rem; font-weight: 600; letter-spacing: 0.06em;
      padding: 0.25rem 0.7rem; border-radius: 4px; font-family: monospace;
      background: var(--bg2); color: var(--fg2);
    }
    .port-badge.active { background: var(--blue-d); color: var(--fg); }
  </style>
</head>
<body>
  <div class="container">
    <nav>
      <a href="/">← {NAME}</a>
      <a href="/live">Live WS →</a>
      <a href="/sse-live">Live SSE →</a>
    </nav>

    <div class="brand">
      <h1>API Data Demo</h1>
      <div class="subtitle">Multi-port tunnel demonstration</div>
    </div>

    <div class="msg-card">
      <div class="msg-label">Response from API port</div>

      <div class="port-row">
        <span class="port-badge" id="badge-http">HTTP :4080</span>
        <span class="port-badge" id="badge-https">HTTPS :4443</span>
      </div>

      <div class="msg-box" id="msg-box">
        <div class="msg-text" id="msg-text">-</div>
      </div>

      <div class="status" id="status">Initialising…</div>

      <div class="cert-hint" id="cert-hint">
        <p>The fetch failed - likely because the API's self-signed certificate is
           not yet trusted in your browser. Open the API endpoint in a new tab,
           accept the certificate warning, then come back and retry.</p>
        <div class="hint-row">
          <a id="cert-link" href="#" target="_blank" rel="noopener">Open API endpoint ↗</a>
          <button class="btn" onclick="fetchData()">Retry</button>
        </div>
      </div>

      <button class="btn" onclick="fetchData()">↺ Refresh</button>
    </div>
  </div>
  <script>
    const apiPort = location.protocol === 'https:' ? 4443 : 4080;
    const apiUrl  = `${location.protocol}//${location.hostname}:${apiPort}/api/data`;

    document.getElementById(apiPort === 4443 ? 'badge-https' : 'badge-http')
            .classList.add('active');

    async function fetchData() {
      const msgBox   = document.getElementById('msg-box');
      const msgText  = document.getElementById('msg-text');
      const statusEl = document.getElementById('status');
      const certHint = document.getElementById('cert-hint');

      msgText.classList.remove('visible');
      msgBox.className  = 'msg-box';
      statusEl.className = 'status';
      statusEl.textContent = `Fetching from ${apiUrl} …`;
      certHint.style.display = 'none';

      try {
        const res  = await fetch(apiUrl);
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        const data = await res.json();

        msgText.textContent = data.message;
        msgText.classList.add('visible');
        msgBox.classList.add('ok');
        statusEl.className   = 'status ok';
        statusEl.textContent = `✓  ${apiUrl}`;

      } catch (err) {
        msgText.textContent = '(no response)';
        msgBox.classList.add('err');
        statusEl.className   = 'status err';
        statusEl.textContent = `✗  ${err.message || 'fetch failed'} - ${apiUrl}`;
        document.getElementById('cert-link').href = apiUrl;
        certHint.style.display = 'flex';
      }
    }

    fetchData();
  </script>
</body>
</html>
"##;

// -- HTML: /live page ----------------------------------------------------------
//
// Connects to GET /ws via WebSocket (ws:// or wss:// based on current protocol).
// Server pushes { unix_ms, uptime_secs, ws_clients } at 1 Hz.
// The page renders:
//   - Live server clock  (UTC)
//   - Uptime / WS clients / received-message counters
//   - Scrolling bar chart (40 bars, sine-wave phase, shifts left on each tick)

const LIVE_HTML_TEMPLATE: &str = r##"<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>Live WS - {NAME}</title>
  <style>
    *, *::before, *::after { box-sizing: border-box; margin: 0; padding: 0; }
    :root {
      --bg:     #282828; --bg1:    #3c3836; --bg2:    #504945; --bg3:    #665c54;
      --fg:     #ebdbb2; --fg2:    #d5c4a1; --gray:   #928374;
      --red:    #fb4934; --bright-red: #fb4934;
      --green:  #b8bb26; --bright-green: #b8bb26;
      --yellow: #fabd2f;
      --blue:   #83a598; --blue-d: #458588; --aqua:   #8ec07c;
    }
    body {
      background: var(--bg); color: var(--fg);
      font-family: 'Segoe UI', system-ui, sans-serif;
      min-height: 100vh; display: flex; align-items: center;
      justify-content: center; padding: 2rem;
    }
    .container {
      width: 100%; max-width: 600px;
      display: flex; flex-direction: column; align-items: center; gap: 2rem;
    }
    nav { align-self: stretch; display: flex; gap: 0.5rem; }
    nav a {
      color: var(--aqua); font-size: 0.9rem; font-weight: 600;
      text-decoration: none; letter-spacing: 0.06em;
      padding: 0.4rem 0.8rem; border: 1px solid var(--bg2);
      border-radius: 6px; transition: background 0.15s, color 0.15s;
    }
    nav a:hover { background: var(--bg1); color: var(--blue); }

    /* -- Status pill -------------------------------------------------------- */
    .status-pill {
      display: inline-flex; align-items: center; gap: 8px;
      padding: 6px 18px; border-radius: 20px;
      font-size: 0.82rem; font-weight: 700;
      letter-spacing: 0.12em; text-transform: uppercase;
      border: 1px solid var(--bg3); background: var(--bg1); color: var(--gray);
      transition: border-color 0.3s, color 0.3s;
    }
    .status-pill.connected    { border-color: var(--green); color: var(--bright-green); }
    .status-pill.disconnected { border-color: var(--red);   color: var(--bright-red);   }
    .dot {
      width: 8px; height: 8px; border-radius: 50%;
      background: currentColor; flex-shrink: 0;
    }
    .status-pill.connected .dot {
      animation: pulse-dot 1.5s ease-in-out infinite;
    }
    @keyframes pulse-dot {
      0%, 100% { box-shadow: 0 0 0 0   rgba(184,187,38, 0.6); }
      50%       { box-shadow: 0 0 0 5px rgba(184,187,38, 0);   }
    }

    /* -- Clock -------------------------------------------------------------- */
    .clock-block { text-align: center; }
    .clock {
      font-size: 3.6rem; font-weight: 700; font-family: monospace;
      color: var(--yellow); letter-spacing: 0.04em; line-height: 1.1;
    }
    .date-line {
      margin-top: 0.4rem; font-size: 0.88rem;
      color: var(--gray); letter-spacing: 0.06em;
    }

    /* -- Stats row ---------------------------------------------------------- */
    .stats-row {
      display: grid; grid-template-columns: 1fr 1fr 1fr;
      gap: 14px; width: 100%;
    }
    .stat-card {
      background: var(--bg1); border: 1px solid var(--bg2);
      border-radius: 10px; padding: 1.1rem 0.8rem;
      text-align: center; display: flex; flex-direction: column; gap: 0.5rem;
    }
    .stat-label {
      font-size: 0.7rem; font-weight: 600; color: var(--fg2);
      text-transform: uppercase; letter-spacing: 0.1em;
    }
    .stat-value {
      font-size: 1.75rem; font-weight: 700;
      font-family: monospace; color: var(--aqua);
    }

    /* -- Bar chart ---------------------------------------------------------- */
    .pulse-card {
      background: var(--bg1); border: 1px solid var(--bg2);
      border-radius: 10px; padding: 1.2rem 1.4rem;
      width: 100%; display: flex; flex-direction: column; gap: 0.9rem;
    }
    .pulse-label {
      font-size: 0.7rem; font-weight: 600; color: var(--fg2);
      text-transform: uppercase; letter-spacing: 0.1em;
    }
    .bars {
      display: flex; align-items: flex-end; gap: 3px; height: 80px;
    }
    .bar {
      flex: 1; min-width: 0; min-height: 3px; border-radius: 2px 2px 0 0;
      background: linear-gradient(to top, var(--blue-d), var(--aqua));
      transition: height 0.45s ease;
    }
  </style>
</head>
<body>
  <div class="container">
    <nav>
      <a href="/">← {NAME}</a>
      <a href="/data">API Data →</a>
      <a href="/sse-live">Live SSE →</a>
    </nav>

    <div class="status-pill" id="pill">
      <span class="dot"></span>
      <span id="pill-text">Connecting…</span>
    </div>

    <div class="clock-block">
      <div class="clock"    id="clock">--:--:-- UTC</div>
      <div class="date-line" id="date">---</div>
    </div>

    <div class="stats-row">
      <div class="stat-card">
        <div class="stat-label">Uptime</div>
        <div class="stat-value" id="uptime">-</div>
      </div>
      <div class="stat-card">
        <div class="stat-label">WS Clients</div>
        <div class="stat-value" id="ws-clients">-</div>
      </div>
      <div class="stat-card">
        <div class="stat-label">Messages</div>
        <div class="stat-value" id="msg-count">0</div>
      </div>
    </div>

    <div class="pulse-card">
      <div class="pulse-label">Server Pulse - 1 message per second via WebSocket</div>
      <div class="bars" id="bars"></div>
    </div>
  </div>

  <script>
    const NBARS = 40;
    let msgCount  = 0;
    let ws        = null;

    // -- Bar chart ------------------------------------------------------------
    // Compute bar height (px) for a given counter value.
    // Sine wave over the message count creates a smooth scrolling wave.
    function barHeight(n) {
      return Math.round(4 + 72 * (0.5 + 0.5 * Math.sin(n * 0.4)));
    }

    // Seed initial bar values using phase offsets so the chart looks full
    // right from the start.
    const barEls = [];
    const barsDiv = document.getElementById('bars');
    for (let i = 0; i < NBARS; i++) {
      const el = document.createElement('div');
      el.className = 'bar';
      el.style.height = barHeight(i) + 'px';
      barsDiv.appendChild(el);
      barEls.push(el);
    }

    function pushBar(tick) {
      // Shift left: copy next bar's height down, set new rightmost height.
      for (let i = 0; i < NBARS - 1; i++) {
        barEls[i].style.height = barEls[i + 1].style.height;
      }
      barEls[NBARS - 1].style.height = barHeight(tick) + 'px';
    }

    // -- Status pill ----------------------------------------------------------
    function setStatus(state) {
      const pill = document.getElementById('pill');
      const txt  = document.getElementById('pill-text');
      pill.className = 'status-pill ' + state;
      if      (state === 'connected')    txt.textContent = 'Live';
      else if (state === 'disconnected') txt.textContent = 'Disconnected - reconnecting…';
      else                               txt.textContent = 'Connecting…';
    }

    // -- Helpers --------------------------------------------------------------
    function fmtUptime(s) {
      const h = Math.floor(s / 3600);
      const m = Math.floor((s % 3600) / 60);
      const r = s % 60;
      if (h > 0) return h + 'h ' + m + 'm ' + r + 's';
      if (m > 0) return m + 'm ' + r + 's';
      return r + 's';
    }

    // -- WebSocket ------------------------------------------------------------
    function connect() {
      setStatus('connecting');
      const proto = location.protocol === 'https:' ? 'wss:' : 'ws:';
      ws = new WebSocket(proto + '//' + location.host + '/ws');

      ws.onopen = () => setStatus('connected');

      ws.onmessage = (e) => {
        const data = JSON.parse(e.data);
        msgCount++;

        // Clock
        const d = new Date(data.unix_ms);
        document.getElementById('clock').textContent =
          d.toLocaleTimeString('en-GB', { timeZone: 'UTC', hour12: false }) + ' UTC';
        document.getElementById('date').textContent =
          d.toLocaleDateString('en-GB', {
            timeZone: 'UTC', weekday: 'long',
            day: 'numeric', month: 'short', year: 'numeric'
          });

        // Stats
        document.getElementById('uptime').textContent    = fmtUptime(data.uptime_secs);
        document.getElementById('ws-clients').textContent = data.ws_clients;
        document.getElementById('msg-count').textContent  = msgCount;

        // Bars
        pushBar(msgCount);
      };

      ws.onclose = () => {
        setStatus('disconnected');
        setTimeout(connect, 2000);
      };
    }

    connect();
  </script>
</body>
</html>
"##;

// -- HTML: /sse-live page -----------------------------------------------------
//
// Consumes GET /sse. In mode=sse it uses EventSource (like the scg-ui Angular
// client); in mode=ndjson and mode=plain it uses fetch() with a streaming body
// reader, because EventSource only accepts text/event-stream.
//
// Per event it measures the delivery delay (client clock minus server_unix_ms)
// and the gap since the previous event. A hop that buffers the response shows
// growing delays and "bursts" (several events arriving within a few ms).
// The watchdog mirrors scg-ui: 15 s without data, then reconnect every 5 s,
// give up after 4 attempts.

const SSE_LIVE_HTML_TEMPLATE: &str = r##"<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>Live SSE - {NAME}</title>
  <style>
    *, *::before, *::after { box-sizing: border-box; margin: 0; padding: 0; }
    :root {
      --bg:     #282828; --bg1:    #3c3836; --bg2:    #504945; --bg3:    #665c54;
      --fg:     #ebdbb2; --fg2:    #d5c4a1; --gray:   #928374;
      --red:    #fb4934; --green:  #b8bb26; --yellow: #fabd2f; --orange: #fe8019;
      --blue:   #83a598; --blue-d: #458588; --aqua:   #8ec07c;
    }
    body {
      background: var(--bg); color: var(--fg);
      font-family: 'Segoe UI', system-ui, sans-serif;
      min-height: 100vh; display: flex; justify-content: center; padding: 2rem;
    }
    .container {
      width: 100%; max-width: 760px;
      display: flex; flex-direction: column; align-items: center; gap: 1.6rem;
    }
    nav { align-self: stretch; display: flex; gap: 0.5rem; }
    nav a {
      color: var(--aqua); font-size: 0.9rem; font-weight: 600;
      text-decoration: none; letter-spacing: 0.06em;
      padding: 0.4rem 0.8rem; border: 1px solid var(--bg2);
      border-radius: 6px; transition: background 0.15s, color 0.15s;
    }
    nav a:hover { background: var(--bg1); color: var(--blue); }

    .status-pill {
      display: inline-flex; align-items: center; gap: 8px;
      padding: 6px 18px; border-radius: 20px;
      font-size: 0.82rem; font-weight: 700;
      letter-spacing: 0.12em; text-transform: uppercase;
      border: 1px solid var(--bg3); background: var(--bg1); color: var(--gray);
      transition: border-color 0.3s, color 0.3s;
    }
    .status-pill.connected    { border-color: var(--green);  color: var(--green);  }
    .status-pill.disconnected { border-color: var(--red);    color: var(--red);    }
    .status-pill.stalled      { border-color: var(--orange); color: var(--orange); }
    .dot { width: 8px; height: 8px; border-radius: 50%; background: currentColor; flex-shrink: 0; }
    .status-pill.connected .dot { animation: pulse-dot 1.5s ease-in-out infinite; }
    @keyframes pulse-dot {
      0%, 100% { box-shadow: 0 0 0 0   rgba(184,187,38, 0.6); }
      50%      { box-shadow: 0 0 0 5px rgba(184,187,38, 0);   }
    }
    .watchdog-msg { min-height: 1.2em; font-size: 0.88rem; color: var(--orange); text-align: center; }

    .clock-block { text-align: center; }
    .clock {
      font-size: 3.2rem; font-weight: 700; font-family: monospace;
      color: var(--yellow); letter-spacing: 0.04em; line-height: 1.1;
    }
    .date-line { margin-top: 0.4rem; font-size: 0.88rem; color: var(--gray); letter-spacing: 0.06em; }

    .card {
      background: var(--bg1); border: 1px solid var(--bg2);
      border-radius: 10px; padding: 1.1rem 1.3rem; width: 100%;
      display: flex; flex-direction: column; gap: 0.8rem;
    }
    .card-label {
      font-size: 0.7rem; font-weight: 600; color: var(--fg2);
      text-transform: uppercase; letter-spacing: 0.1em;
    }
    .params { display: grid; grid-template-columns: repeat(4, 1fr); gap: 0.7rem; }
    .params label {
      display: flex; flex-direction: column; gap: 0.3rem;
      font-size: 0.7rem; color: var(--gray); letter-spacing: 0.06em; text-transform: uppercase;
    }
    .params input, .params select {
      padding: 0.45rem 0.6rem; font-size: 0.95rem; font-family: monospace;
      background: var(--bg); color: var(--fg);
      border: 1px solid var(--bg3); border-radius: 6px; outline: none; width: 100%;
    }
    .params input:focus, .params select:focus { border-color: var(--blue); }
    .actions { display: flex; gap: 0.6rem; align-items: center; flex-wrap: wrap; }
    .btn {
      padding: 0.55rem 1.1rem; font-size: 0.9rem; font-weight: 700;
      background: var(--blue-d); color: var(--fg);
      border: none; border-radius: 6px; cursor: pointer; font-family: inherit;
    }
    .btn:hover { background: var(--blue); }
    .btn.secondary { background: var(--bg2); }
    .btn.secondary:hover { background: var(--bg3); }
    .url { font-family: monospace; font-size: 0.8rem; color: var(--gray); word-break: break-all; }

    .stats-row { display: grid; grid-template-columns: repeat(4, 1fr); gap: 12px; width: 100%; }
    .stat-card {
      background: var(--bg1); border: 1px solid var(--bg2);
      border-radius: 10px; padding: 0.9rem 0.6rem;
      text-align: center; display: flex; flex-direction: column; gap: 0.4rem;
    }
    .stat-label { font-size: 0.66rem; font-weight: 600; color: var(--fg2); text-transform: uppercase; letter-spacing: 0.1em; }
    .stat-value { font-size: 1.45rem; font-weight: 700; font-family: monospace; color: var(--aqua); }
    .stat-value.warn { color: var(--orange); }
    .stat-value.bad  { color: var(--red); }

    .bars { display: flex; align-items: flex-end; gap: 3px; height: 80px; }
    .bar {
      flex: 1; min-width: 0; min-height: 3px; border-radius: 2px 2px 0 0;
      background: linear-gradient(to top, var(--blue-d), var(--aqua));
      transition: height 0.3s ease;
    }
    .bar.burst { background: var(--red); }
    .hint { font-size: 0.78rem; color: var(--gray); line-height: 1.4; }

    .log {
      font-family: monospace; font-size: 0.78rem; line-height: 1.45;
      background: var(--bg); border: 1px solid var(--bg2); border-radius: 6px;
      height: 260px; overflow-y: auto; padding: 0.5rem 0.7rem;
    }
    .log div { white-space: pre; }
    .log .ev    { color: var(--fg2); }
    .log .hb    { color: var(--gray); }
    .log .burst { color: var(--red); }
    .log .info  { color: var(--blue); }
    .log .warn  { color: var(--orange); }
    .log .err   { color: var(--red); font-weight: 700; }
  </style>
</head>
<body>
  <div class="container">
    <nav>
      <a href="/">&larr; {NAME}</a>
      <a href="/data">API Data &rarr;</a>
      <a href="/live">Live WS &rarr;</a>
    </nav>

    <div class="status-pill" id="pill">
      <span class="dot"></span>
      <span id="pill-text">Idle</span>
    </div>
    <div class="watchdog-msg" id="watchdog-msg"></div>

    <div class="clock-block">
      <div class="clock"     id="clock">--:--:-- UTC</div>
      <div class="date-line" id="date">server time from last event</div>
    </div>

    <div class="card">
      <div class="card-label">Stream parameters (GET /sse)</div>
      <div class="params">
        <label>mode
          <select id="p-mode">
            <option value="sse">sse (text/event-stream)</option>
            <option value="ndjson">ndjson (application/x-ndjson)</option>
            <option value="plain">plain (no Content-Type)</option>
          </select>
        </label>
        <label>interval_ms   <input id="p-interval_ms"   type="number" min="10" placeholder="1000"></label>
        <label>heartbeat_s   <input id="p-heartbeat_s"   type="number" min="0"  placeholder="5 (0=off)"></label>
        <label>pad (bytes)   <input id="p-pad"           type="number" min="0"  placeholder="0"></label>
        <label>count         <input id="p-count"         type="number" min="0"  placeholder="0 (endless)"></label>
        <label>stall_after_s <input id="p-stall_after_s" type="number" min="0"  placeholder="off"></label>
        <label>retry_ms      <input id="p-retry_ms"      type="number" min="0"  placeholder="browser default"></label>
        <label>watchdog
          <select id="p-watchdog">
            <option value="on">scg-ui (15s / 5s x4)</option>
            <option value="off">off</option>
          </select>
        </label>
      </div>
      <div class="actions">
        <button class="btn" onclick="applyAndConnect()">Connect</button>
        <button class="btn secondary" onclick="disconnect('manual disconnect')">Disconnect</button>
        <button class="btn secondary" onclick="clearLog()">Clear log</button>
      </div>
      <div class="url" id="url"></div>
    </div>

    <div class="stats-row">
      <div class="stat-card"><div class="stat-label">Messages</div>   <div class="stat-value" id="s-msgs">0</div></div>
      <div class="stat-card"><div class="stat-label">Heartbeats</div> <div class="stat-value" id="s-hb">0</div></div>
      <div class="stat-card"><div class="stat-label">Reconnects</div> <div class="stat-value" id="s-reconn">0</div></div>
      <div class="stat-card"><div class="stat-label">SSE Clients</div><div class="stat-value" id="s-clients">-</div></div>
      <div class="stat-card"><div class="stat-label">Delay (ms)</div> <div class="stat-value" id="s-delay">-</div></div>
      <div class="stat-card"><div class="stat-label">Drift (ms)</div> <div class="stat-value" id="s-drift">-</div></div>
      <div class="stat-card"><div class="stat-label">Max gap (ms)</div><div class="stat-value" id="s-maxgap">-</div></div>
      <div class="stat-card"><div class="stat-label">Bursts</div>     <div class="stat-value" id="s-bursts">0</div></div>
    </div>

    <div class="card">
      <div class="card-label">Arrival gap per event (expected: a flat line)</div>
      <div class="bars" id="bars"></div>
      <div class="hint">
        Bar height = time since the previous event relative to interval_ms. Red bars are events that
        arrived in a burst (less than 50 ms after the previous one although the interval is much longer),
        which is the signature of a hop buffering the response. Delay = client clock minus server
        timestamp (includes clock offset); Drift = delay change since the first event.
      </div>
    </div>

    <div class="card">
      <div class="card-label">Event log (newest first)</div>
      <div class="log" id="log"></div>
    </div>
  </div>

  <script>
    const PARAMS = ['mode', 'interval_ms', 'heartbeat_s', 'pad', 'count', 'stall_after_s', 'retry_ms', 'watchdog'];
    const NBARS = 50;
    const BURST_MS = 50;
    const LOG_MAX = 300;

    // scg-ui DataService watchdog values.
    const WD_TIMEOUT_MS = 15000;
    const WD_RETRY_MS   = 5000;
    const WD_MAX_RETRIES = 4;

    let es = null;            // EventSource (mode=sse)
    let abortCtl = null;      // AbortController (fetch modes)
    let connGen = 0;          // increments per connect; stale callbacks are ignored
    let everOpened = false;

    let msgs = 0, heartbeats = 0, reconnects = 0, bursts = 0;
    let firstDelay = null, lastArrival = null, maxGap = 0;
    let expectedInterval = 1000;

    let wdTimer = null, wdRetryTimer = null, wdRetries = 0;

    // -- Bars -----------------------------------------------------------------
    const barEls = [];
    const barsDiv = document.getElementById('bars');
    for (let i = 0; i < NBARS; i++) {
      const el = document.createElement('div');
      el.className = 'bar';
      el.style.height = '3px';
      barsDiv.appendChild(el);
      barEls.push(el);
    }
    function pushBar(gap, isBurst) {
      for (let i = 0; i < NBARS - 1; i++) {
        barEls[i].style.height = barEls[i + 1].style.height;
        barEls[i].className    = barEls[i + 1].className;
      }
      const ratio = gap === null ? 1 : Math.min(gap / expectedInterval, 3);
      barEls[NBARS - 1].style.height = Math.max(3, Math.round(ratio / 3 * 80)) + 'px';
      barEls[NBARS - 1].className = 'bar' + (isBurst ? ' burst' : '');
    }

    // -- Helpers ----------------------------------------------------------------
    const $ = (id) => document.getElementById(id);
    function ts() {
      const d = new Date();
      return d.toLocaleTimeString('en-GB', { hour12: false }) + '.' + String(d.getMilliseconds()).padStart(3, '0');
    }
    function log(cls, text) {
      const logEl = $('log');
      const row = document.createElement('div');
      row.className = cls;
      row.textContent = ts() + '  ' + text;
      logEl.insertBefore(row, logEl.firstChild);
      while (logEl.childNodes.length > LOG_MAX) logEl.removeChild(logEl.lastChild);
    }
    function clearLog() { $('log').innerHTML = ''; }
    function setStatus(state, text) {
      $('pill').className = 'status-pill ' + state;
      $('pill-text').textContent = text;
    }
    function setStat(id, value, cls) {
      const el = $(id);
      el.textContent = value;
      el.className = 'stat-value' + (cls ? ' ' + cls : '');
    }
    function readParams() {
      const p = {};
      for (const k of PARAMS) {
        const v = $('p-' + k).value.trim();
        if (v !== '') p[k] = v;
      }
      return p;
    }
    function buildUrl(p) {
      const q = new URLSearchParams();
      for (const k of PARAMS) if (k !== 'watchdog' && p[k] !== undefined) q.set(k, p[k]);
      const s = q.toString();
      return '/sse' + (s ? '?' + s : '');
    }

    // -- Watchdog (mirrors scg-ui DataService) ---------------------------------
    function watchdogEnabled() { return $('p-watchdog').value === 'on'; }
    function stopWatchdog() {
      clearTimeout(wdTimer);  wdTimer = null;
      clearInterval(wdRetryTimer); wdRetryTimer = null;
    }
    function resetWatchdog() {
      stopWatchdog();
      $('watchdog-msg').textContent = '';
      if (!watchdogEnabled()) return;
      wdTimer = setTimeout(() => {
        log('warn', 'watchdog: no SSE update received in the last 15 seconds, trying to reconnect');
        setStatus('stalled', 'No data - retrying');
        $('watchdog-msg').textContent = 'No response received from the device for over 15 seconds. Retrying connection...';
        watchdogRetry();
        wdRetryTimer = setInterval(() => {
          if (wdRetries >= WD_MAX_RETRIES) return;
          watchdogRetry();
        }, WD_RETRY_MS);
      }, WD_TIMEOUT_MS);
    }
    function watchdogRetry() {
      wdRetries++;
      if (wdRetries >= WD_MAX_RETRIES) {
        stopWatchdog();
        closeTransport();
        setStatus('disconnected', 'Gave up');
        $('watchdog-msg').textContent = 'Unable to reconnect to the device. Please check your connection to the Box.';
        log('err', `watchdog: giving up after ${WD_MAX_RETRIES} attempts`);
        return;
      }
      log('warn', `watchdog: reconnect attempt ${wdRetries}`);
      openTransport();
    }

    // -- Event handling ----------------------------------------------------------
    function onOpen(detail) {
      wdRetries = 0;
      if (everOpened) { reconnects++; setStat('s-reconn', reconnects, 'warn'); }
      everOpened = true;
      setStatus('connected', 'Live');
      log('info', 'open ' + detail);
      resetWatchdog();
    }

    function onHeartbeat() {
      heartbeats++;
      setStat('s-hb', heartbeats);
      log('hb', 'heartbeat');
      resetWatchdog();
    }

    function onPayload(obj, lastEventId) {
      const now = Date.now();
      resetWatchdog();

      if (obj.heartbeat) { onHeartbeat(); return; }
      if (obj.end) {
        log('info', `end marker: server sent ${obj.sent} events, stream complete`);
        stopWatchdog();
        closeTransport();
        setStatus('disconnected', 'Finished');
        return;
      }

      msgs++;
      const delay = now - obj.server_unix_ms;
      if (firstDelay === null) firstDelay = delay;
      const drift = delay - firstDelay;
      const gap = lastArrival === null ? null : now - lastArrival;
      lastArrival = now;
      if (gap !== null && gap > maxGap) maxGap = gap;
      const isBurst = gap !== null && gap < BURST_MS && expectedInterval >= 4 * BURST_MS;
      if (isBurst) bursts++;

      setStat('s-msgs', msgs);
      setStat('s-clients', obj.sse_clients);
      setStat('s-delay', delay, Math.abs(drift) > 500 ? 'warn' : '');
      setStat('s-drift', (drift > 0 ? '+' : '') + drift, Math.abs(drift) > 2000 ? 'bad' : Math.abs(drift) > 500 ? 'warn' : '');
      setStat('s-maxgap', maxGap, maxGap > 3 * expectedInterval ? 'warn' : '');
      setStat('s-bursts', bursts, bursts > 0 ? 'bad' : '');
      pushBar(gap, isBurst);

      const d = new Date(obj.server_unix_ms);
      $('clock').textContent = d.toLocaleTimeString('en-GB', { timeZone: 'UTC', hour12: false }) + ' UTC';
      $('date').textContent = d.toLocaleDateString('en-GB', {
        timeZone: 'UTC', weekday: 'long', day: 'numeric', month: 'short', year: 'numeric'
      }) + '  |  server uptime ' + obj.uptime_secs + 's';

      const idPart = lastEventId ? ` id=${lastEventId}` : '';
      const padPart = obj.pad ? ` pad=${obj.pad.length}` : '';
      log(isBurst ? 'burst' : 'ev',
          `seq=${obj.seq}${idPart} delay=${delay}ms drift=${drift}ms gap=${gap === null ? '-' : gap + 'ms'}${padPart}${isBurst ? '  BURST' : ''}`);
    }

    function onDataString(data, lastEventId) {
      if (data === 'heartbeat') { onHeartbeat(); return; }
      try {
        onPayload(JSON.parse(data), lastEventId);
      } catch (e) {
        log('err', 'unparseable data: ' + data.slice(0, 120));
      }
    }

    // -- Transports ------------------------------------------------------------------
    function closeTransport() {
      connGen++;
      if (es) { es.close(); es = null; }
      if (abortCtl) { abortCtl.abort(); abortCtl = null; }
    }

    function openTransport() {
      closeTransport();
      const gen = connGen;
      const p = readParams();
      const url = buildUrl(p);
      const mode = p.mode || 'sse';
      $('url').textContent = 'GET ' + location.origin + url;
      setStatus('', 'Connecting...');
      log('info', `connecting (${mode === 'sse' ? 'EventSource' : 'fetch stream'}) ${url}`);
      if (mode === 'sse') openEventSource(url, gen);
      else openFetch(url, mode, gen);
    }

    function openEventSource(url, gen) {
      es = new EventSource(url);
      es.onopen = () => { if (gen === connGen) onOpen('(EventSource)'); };
      es.onmessage = (e) => { if (gen === connGen) onDataString(e.data, e.lastEventId); };
      es.onerror = () => {
        if (gen !== connGen) return;
        const st = ['CONNECTING', 'OPEN', 'CLOSED'][es.readyState];
        log('err', `EventSource error, readyState=${st}` + (st === 'CONNECTING' ? ' (browser auto-reconnect)' : ''));
        setStatus('disconnected', st === 'CONNECTING' ? 'Reconnecting...' : 'Closed');
      };
    }

    async function openFetch(url, mode, gen) {
      abortCtl = new AbortController();
      let chunks = 0, bytes = 0;
      try {
        const res = await fetch(url, { signal: abortCtl.signal, cache: 'no-store' });
        if (gen !== connGen) return;
        if (!res.ok) throw new Error('HTTP ' + res.status + ' ' + (await res.text()));
        onOpen(`(fetch) HTTP ${res.status} content-type=${res.headers.get('content-type') || '(none)'}`);
        const reader = res.body.getReader();
        const dec = new TextDecoder();
        let buf = '';
        let lastId = '';
        let dataLines = [];
        for (;;) {
          const { value, done } = await reader.read();
          if (gen !== connGen) return;
          if (done) break;
          chunks++; bytes += value.length;
          buf += dec.decode(value, { stream: true });
          let i;
          while ((i = buf.indexOf('\n')) >= 0) {
            const line = buf.slice(0, i).replace(/\r$/, '');
            buf = buf.slice(i + 1);
            if (mode === 'ndjson') {
              if (line.trim() === '') continue;
              try { onPayload(JSON.parse(line), ''); }
              catch (e) { log('err', 'unparseable line: ' + line.slice(0, 120)); }
            } else {
              // Minimal SSE parser for mode=plain.
              if (line === '') {
                if (dataLines.length) onDataString(dataLines.join('\n'), lastId);
                dataLines = [];
              } else if (line.startsWith('data:')) {
                dataLines.push(line.slice(5).replace(/^ /, ''));
              } else if (line.startsWith('id:')) {
                lastId = line.slice(3).trim();
              }
            }
          }
        }
        log('info', `response body ended (${chunks} chunks, ${bytes} bytes received)`);
        if (!abortCtl || gen !== connGen) return;
        setStatus('disconnected', 'Ended');
      } catch (e) {
        if (gen !== connGen || e.name === 'AbortError') return;
        log('err', 'fetch stream error: ' + e.message + ` (${chunks} chunks, ${bytes} bytes received)`);
        setStatus('disconnected', 'Error');
      }
    }

    // -- Controls ------------------------------------------------------------------------
    function resetStats() {
      msgs = heartbeats = reconnects = bursts = 0;
      firstDelay = null; lastArrival = null; maxGap = 0; everOpened = false; wdRetries = 0;
      for (const [id, v] of [['s-msgs', 0], ['s-hb', 0], ['s-reconn', 0], ['s-clients', '-'],
                             ['s-delay', '-'], ['s-drift', '-'], ['s-maxgap', '-'], ['s-bursts', 0]]) setStat(id, v);
      for (const b of barEls) { b.style.height = '3px'; b.className = 'bar'; }
    }

    function applyAndConnect() {
      const p = readParams();
      expectedInterval = Math.max(10, parseInt(p.interval_ms || '1000', 10));
      const q = new URLSearchParams(p).toString();
      history.replaceState(null, '', location.pathname + (q ? '?' + q : ''));
      resetStats();
      $('watchdog-msg').textContent = '';
      openTransport();
    }

    function disconnect(reason) {
      stopWatchdog();
      closeTransport();
      setStatus('disconnected', 'Disconnected');
      log('info', reason);
    }

    // Prefill from the page URL so a test setup can be shared as a link.
    const initial = new URLSearchParams(location.search);
    for (const k of PARAMS) if (initial.has(k)) $('p-' + k).value = initial.get(k);
    applyAndConnect();
  </script>
</body>
</html>
"##;

// -- Main ----------------------------------------------------------------------

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
	// Default to info so connection logs (SSE/WS connect/disconnect) are visible;
	// RUST_LOG still overrides this.
	tracing_subscriber::fmt()
		.with_env_filter(
			tracing_subscriber::EnvFilter::try_from_default_env()
				.unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
		)
		.init();

	let name     = pick_name();
	let hostname = get_hostname();

	let tls = generate_tls_acceptor(&name)?;

	let main_state = MainState {
		html:       Arc::new(HTML_TEMPLATE      .replace("{NAME}", &name).replace("{HOSTNAME}", &hostname)),
		data_html:  Arc::new(DATA_HTML_TEMPLATE .replace("{NAME}", &name)),
		live_html:  Arc::new(LIVE_HTML_TEMPLATE .replace("{NAME}", &name)),
		sse_live_html: Arc::new(SSE_LIVE_HTML_TEMPLATE.replace("{NAME}", &name)),
		name:       Arc::new(name.clone()),
		hostname:   Arc::new(hostname.clone()),
		start_time: std::time::Instant::now(),
		ws_clients: Arc::new(AtomicU64::new(0)),
		sse_clients: Arc::new(AtomicU64::new(0)),
	};

	let main_router     = build_main_router(main_state);
	let api_http_router = build_api_router(4080);
	let api_tls_router  = build_api_router(4443);

	let l_8080 = TcpListener::bind("0.0.0.0:8080").await?;
	let l_8443 = TcpListener::bind("0.0.0.0:8443").await?;
	let l_4080 = TcpListener::bind("0.0.0.0:4080").await?;
	let l_4443 = TcpListener::bind("0.0.0.0:4443").await?;

	info!(name, hostname, "▶  main  HTTP  :8080  (/, /data, /live, /ws, /status, /sse, /sse-live)");
	info!(name, hostname, "▶  main  HTTPS :8443  (/, /data, /live, /ws, /status, /sse, /sse-live)");
	info!(name, hostname, "▶  api   HTTP  :4080  (/api/data)");
	info!(name, hostname, "▶  api   HTTPS :4443  (/api/data)");

	let t1 = tokio::spawn(serve_http(l_8080, main_router.clone()));
	let t2 = tokio::spawn(serve_tls (l_8443, tls.clone(), main_router));
	let t3 = tokio::spawn(serve_http(l_4080, api_http_router));
	let t4 = tokio::spawn(serve_tls (l_4443, tls,         api_tls_router));

	let _ = tokio::join!(t1, t2, t3, t4);
	Ok(())
}
