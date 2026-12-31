//! Protocol v1 server (`docs/protocol-v1.md`): loopback-only WebSocket,
//! bearer-authenticated upgrade, one APF client at a time.

use crate::consent_gate::ConsentGate;
use crate::handlers;
use crate::http::{constant_time_eq, AppState};
use crate::proto::v1::{self, Envelope, ErrorBody, ErrorCode, Message};
use futures_util::{SinkExt, StreamExt};
use std::collections::HashMap;
use std::net::{IpAddr, TcpListener};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use tokio::task::{JoinHandle, JoinSet};
use tokio_tungstenite::tungstenite::handshake::server::{ErrorResponse, Request, Response};
use tokio_tungstenite::tungstenite::http::{header, HeaderValue, StatusCode};
use tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode;
use tokio_tungstenite::tungstenite::protocol::{CloseFrame, WebSocketConfig};
use tokio_tungstenite::tungstenite::Message as Frame;

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const IDLE_TIMEOUT: Duration = Duration::from_secs(45);
const AUTH_COOLDOWN: Duration = Duration::from_secs(5);

pub struct Server {
    pub app: Arc<AppState>,
    pub gate: Arc<dyn ConsentGate>,
    busy: AtomicBool,
    cooldown: Mutex<HashMap<IpAddr, Instant>>,
    /// Outbound server-pushed events (`event.*`) for the ONE connected client.
    /// Set when a connection is accepted, cleared on close. Only one client is
    /// ever connected (the `busy` slot), so a single slot is enough.
    events: Mutex<Option<mpsc::UnboundedSender<Message>>>,
    /// The `device.subscribe` hotplug poller for the current connection, if
    /// any. Aborted on unsubscribe or disconnect so no poller outlives its
    /// client.
    subscription: Mutex<Option<JoinHandle<()>>>,
    /// Live Frida sessions (session_id → driver handle) for the current
    /// connection. Aborted + killed on detach and on disconnect, so no Frida
    /// session outlives its client.
    frida_sessions: Mutex<HashMap<String, crate::handlers::frida::SessionHandle>>,
}

impl Server {
    pub fn new(app: Arc<AppState>, gate: Arc<dyn ConsentGate>) -> Arc<Self> {
        Arc::new(Self {
            app,
            gate,
            busy: AtomicBool::new(false),
            cooldown: Mutex::default(),
            events: Mutex::default(),
            subscription: Mutex::default(),
            frida_sessions: Mutex::default(),
        })
    }

    /// Register a live Frida session, aborting any prior one under the same id.
    pub fn frida_insert(&self, id: String, handle: crate::handlers::frida::SessionHandle) {
        if let Some(old) = self
            .frida_sessions
            .lock()
            .expect("frida lock")
            .insert(id, handle)
        {
            old.abort();
        }
    }

    /// A command sender for a live session, or `None` if there is no such id.
    pub fn frida_cmd_tx(
        &self,
        id: &str,
    ) -> Option<mpsc::Sender<crate::handlers::frida::SessionCommand>> {
        self.frida_sessions
            .lock()
            .expect("frida lock")
            .get(id)
            .map(|h| h.cmd_tx())
    }

    /// Drop a session from the registry, aborting its task.
    pub fn frida_remove(&self, id: &str) {
        if let Some(h) = self.frida_sessions.lock().expect("frida lock").remove(id) {
            h.abort();
        }
    }

    fn clear_frida_sessions(&self) {
        let mut map = self.frida_sessions.lock().expect("frida lock");
        for (_, h) in map.drain() {
            h.abort();
        }
    }

    /// A handle for pushing `event.*` messages to the connected client, or
    /// `None` when nobody is connected. The sender is cloneable, so a
    /// background poller can hold its own copy.
    pub fn event_sender(&self) -> Option<mpsc::UnboundedSender<Message>> {
        self.events.lock().expect("events lock").clone()
    }

    fn set_event_sink(&self, tx: mpsc::UnboundedSender<Message>) {
        *self.events.lock().expect("events lock") = Some(tx);
    }

    fn clear_event_sink(&self) {
        *self.events.lock().expect("events lock") = None;
    }

    /// Install the hotplug poller, aborting any previous one (a re-subscribe
    /// replaces, never stacks).
    pub fn set_subscription(&self, handle: JoinHandle<()>) {
        if let Some(old) = self
            .subscription
            .lock()
            .expect("subscription lock")
            .replace(handle)
        {
            old.abort();
        }
    }

    /// Stop the hotplug poller if one is running.
    pub fn clear_subscription(&self) {
        if let Some(old) = self.subscription.lock().expect("subscription lock").take() {
            old.abort();
        }
    }

    /// `None` when the upgrade request is authorized, else the close reason.
    fn reject_reason(&self, peer: IpAddr, authorization: Option<&str>) -> Option<&'static str> {
        let mut cooldown = self.cooldown.lock().expect("cooldown lock");
        if cooldown
            .get(&peer)
            .is_some_and(|until| Instant::now() < *until)
        {
            return Some("rate_limited");
        }
        let Some(token) = authorization.and_then(|v| v.strip_prefix("Bearer ")) else {
            return Some("missing_bearer");
        };
        if constant_time_eq(token.as_bytes(), self.app.token().as_bytes()) {
            return None;
        }
        cooldown.insert(peer, Instant::now() + AUTH_COOLDOWN);
        Some("unauthorized")
    }
}

/// The port from `APF_BRIDGE_PORT`, or the v1 default. An unparsable value is
/// an error, never silently replaced.
pub fn port_from_env() -> Result<u16, String> {
    match std::env::var("APF_BRIDGE_PORT") {
        Err(std::env::VarError::NotPresent) => Ok(v1::DEFAULT_PORT),
        Err(e) => Err(format!("APF_BRIDGE_PORT: {e}")),
        Ok(s) => s
            .parse::<u16>()
            .ok()
            .filter(|p| *p != 0)
            .ok_or_else(|| format!("APF_BRIDGE_PORT is not a port: {s:?}")),
    }
}

/// Accept connections forever on an already-bound loopback listener.
pub async fn serve(listener: TcpListener, server: Arc<Server>) -> std::io::Result<()> {
    let listener = tokio::net::TcpListener::from_std(listener)?;
    loop {
        let (stream, peer) = listener.accept().await?;
        let server = server.clone();
        tokio::spawn(connection(server, stream, peer.ip()));
    }
}

/// Releases the single-client slot even if the connection task is dropped.
struct Slot(Arc<Server>);

impl Drop for Slot {
    fn drop(&mut self) {
        self.0.clear_subscription();
        self.0.clear_frida_sessions();
        self.0.clear_event_sink();
        self.0.gate.connection_closed();
        self.0.busy.store(false, Ordering::SeqCst);
    }
}

// The callback's `Err` type is fixed by tungstenite.
#[allow(clippy::result_large_err)]
async fn connection(server: Arc<Server>, stream: TcpStream, peer: IpAddr) {
    let mut rejected = None;
    let callback = |req: &Request, mut res: Response| -> Result<Response, ErrorResponse> {
        if req.uri().path() != v1::PATH {
            let mut not_found = ErrorResponse::new(Some("unknown protocol path".into()));
            *not_found.status_mut() = StatusCode::NOT_FOUND;
            return Err(not_found);
        }
        let offered = req
            .headers()
            .get(header::SEC_WEBSOCKET_PROTOCOL)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.split(',').any(|p| p.trim() == v1::SUBPROTOCOL));
        if offered {
            res.headers_mut().insert(
                header::SEC_WEBSOCKET_PROTOCOL,
                HeaderValue::from_static(v1::SUBPROTOCOL),
            );
        }
        let auth = req
            .headers()
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok());
        rejected = server.reject_reason(peer, auth);
        Ok(res)
    };
    let config = WebSocketConfig::default()
        .max_message_size(Some(v1::MAX_MESSAGE_BYTES))
        .max_frame_size(Some(v1::MAX_MESSAGE_BYTES));
    let accept = tokio_tungstenite::accept_hdr_async_with_config(stream, callback, Some(config));
    let Ok(Ok(mut socket)) = tokio::time::timeout(HANDSHAKE_TIMEOUT, accept).await else {
        return;
    };

    let refusal = match rejected {
        Some(reason) => Some((v1::CLOSE_UNAUTHORIZED, reason)),
        None if server.busy.swap(true, Ordering::SeqCst) => Some((v1::CLOSE_BUSY, "busy")),
        None => None,
    };
    if let Some((code, reason)) = refusal {
        let _ = socket
            .close(Some(CloseFrame {
                code: CloseCode::from(code),
                reason: reason.into(),
            }))
            .await;
        // Drain until the peer acknowledges, so the close code is delivered.
        let _ = tokio::time::timeout(HANDSHAKE_TIMEOUT, async {
            while let Some(Ok(_)) = socket.next().await {}
        })
        .await;
        return;
    }
    let _slot = Slot(server.clone());

    // Server-pushed events (`event.device.changed`, `event.frida.*`, …) flow
    // through this channel into the one sink below, interleaved with request
    // replies. Cleared when the slot drops, so a late push is simply dropped.
    let (event_tx, mut event_rx) = mpsc::unbounded_channel::<Message>();
    server.set_event_sink(event_tx);

    let (mut sink, mut source) = socket.split();
    // Requests run concurrently (a pending consent card must not block
    // `device.list`). Dropping the set on disconnect cancels them all.
    let mut tasks: JoinSet<String> = JoinSet::new();
    let idle = tokio::time::sleep(IDLE_TIMEOUT);
    tokio::pin!(idle);
    loop {
        tokio::select! {
            frame = source.next() => {
                let Some(Ok(frame)) = frame else { break };
                idle.as_mut().reset(tokio::time::Instant::now() + IDLE_TIMEOUT);
                match frame {
                    Frame::Text(text) => {
                        let server = server.clone();
                        tasks.spawn(async move { respond(server, text.as_str()).await });
                    }
                    Frame::Binary(_) => {
                        let e = ErrorBody::new(ErrorCode::BadRequest, "v1 is text frames only");
                        if sink.send(Frame::text(encode(None, Message::Error(e)))).await.is_err() {
                            break;
                        }
                    }
                    Frame::Close(_) => break,
                    // Ping: tungstenite queues the pong; flush it now.
                    _ => {
                        if sink.flush().await.is_err() {
                            break;
                        }
                    }
                }
            }
            Some(done) = tasks.join_next(), if !tasks.is_empty() => {
                // A panicked handler has no id to answer; drop the connection
                // so the client sees a failure instead of waiting forever.
                let Ok(text) = done else { break };
                if sink.send(Frame::text(text)).await.is_err() {
                    break;
                }
            }
            Some(event) = event_rx.recv() => {
                if sink.send(Frame::text(encode(None, event))).await.is_err() {
                    break;
                }
            }
            _ = &mut idle => break,
        }
    }
}

fn encode(id: Option<String>, message: Message) -> String {
    serde_json::to_string(&Envelope { id, message }).expect("v1 messages always serialize")
}

async fn respond(server: Arc<Server>, text: &str) -> String {
    let (id, request) = match v1::parse_request(text) {
        Ok(ok) => ok,
        Err((id, error)) => return encode(id, Message::Error(error)),
    };
    let reply = match handlers::handle(&server, request).await {
        Ok(reply) => reply,
        Err(error) => Message::Error(error),
    };
    let out = encode(Some(id.clone()), reply);
    if out.len() <= v1::MAX_MESSAGE_BYTES {
        return out;
    }
    let e = ErrorBody::new(
        ErrorCode::Internal,
        "result exceeds the 16 MiB message limit",
    );
    encode(Some(id), Message::Error(e))
}
