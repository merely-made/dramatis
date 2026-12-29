use std::collections::HashMap;
use std::io::Write;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc;
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use crate::contract::{ClientMessage, Fact, Operation, Outcome, ServerMessage, Session};
use crate::frame::{read_message, write_message};
use crate::peer::{Peer, ServerExpectation};
use crate::transport::{Connection, Connector, Duplex};

#[derive(Debug)]
pub enum ClientError {
    Connect(std::io::Error),
    WrongServer(Peer),
    Refused(String),
    Protocol(String),
}

impl std::fmt::Display for ClientError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Connect(error) => write!(f, "cannot reach the custodian: {error}"),
            Self::WrongServer(peer) => write!(f, "the custody endpoint is not the installed custodian ({})", peer.account()),
            Self::Refused(code) => write!(f, "the custodian refused admission: {code}"),
            Self::Protocol(reason) => write!(f, "custody protocol error: {reason}"),
        }
    }
}

impl std::error::Error for ClientError {}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Observed {
    pub alive: bool,
    pub instance: String,
    pub generation: u64,
    pub locked: bool,
    pub last: Option<Fact>,
}

struct Shared {
    writer: Mutex<Box<dyn Duplex>>,
    control: Box<dyn Duplex>,
    pending: Mutex<HashMap<u64, mpsc::Sender<Outcome>>>,
    observed: Mutex<Observed>,
    changed: Condvar,
    next: AtomicU64,
}

pub struct Client {
    shared: Arc<Shared>,
    session: Session,
    reader: Option<std::thread::JoinHandle<()>>,
}

impl Client {
    pub fn open(connector: &dyn Connector, expect: &ServerExpectation) -> Result<Self, ClientError> {
        #[cfg(windows)]
        crate::transport::admit_identification(&expect.windows_sids).map_err(ClientError::Connect)?;
        let connection = connector.connect().map_err(ClientError::Connect)?;
        Self::over(connection, expect)
    }

    pub fn over(connection: Connection, expect: &ServerExpectation) -> Result<Self, ClientError> {
        let Connection { mut stream, peer, .. } = connection;
        if !expect.admits(&peer) {
            stream.shutdown_both();
            return Err(ClientError::WrongServer(peer));
        }
        let control = stream.try_clone_duplex().map_err(ClientError::Connect)?;
        let nonce = correlation_nonce();
        let session = {
            let watchdog = Watchdog::arm(control.try_clone_duplex().map_err(ClientError::Connect)?, crate::limits::HANDSHAKE);
            write_message(&mut stream, &ClientMessage::Hello { version: crate::VERSION, nonce: nonce.clone() })
                .map_err(|e| ClientError::Protocol(e.to_string()))?;
            let reply: Option<ServerMessage> = read_message(&mut stream).map_err(|e| ClientError::Protocol(e.to_string()))?;
            watchdog.disarm();
            match reply {
                Some(ServerMessage::Opened(session)) if session.nonce == nonce && session.version == crate::VERSION => session,
                Some(ServerMessage::Opened(_)) => return Err(ClientError::Protocol("the session answered another hello".into())),
                Some(ServerMessage::Refused { code }) => return Err(ClientError::Refused(code)),
                Some(_) => return Err(ClientError::Protocol("unexpected first message".into())),
                None => return Err(ClientError::Protocol("the custodian closed during the handshake".into())),
            }
        };
        let mut reader_stream = stream.try_clone_duplex().map_err(ClientError::Connect)?;
        let shared = Arc::new(Shared {
            writer: Mutex::new(stream),
            control,
            pending: Mutex::new(HashMap::new()),
            observed: Mutex::new(Observed {
                alive: true,
                instance: session.instance.clone(),
                generation: session.generation,
                locked: session.locked,
                last: None,
            }),
            changed: Condvar::new(),
            next: AtomicU64::new(1),
        });
        let reader = {
            let shared = Arc::clone(&shared);
            std::thread::Builder::new()
                .name("custody-client".into())
                .spawn(move || read_loop(&shared, &mut *reader_stream))
                .map_err(ClientError::Connect)?
        };
        Ok(Self {
            shared,
            session,
            reader: Some(reader),
        })
    }

    pub fn session(&self) -> &Session {
        &self.session
    }

    pub fn observed(&self) -> Observed {
        lock(&self.shared.observed).clone()
    }

    pub fn call(&self, operation: Operation, deadline: Duration) -> Outcome {
        let generation = {
            let observed = lock(&self.shared.observed);
            if !observed.alive {
                return Outcome::unknown("custodian-lost");
            }
            observed.generation
        };
        self.call_at(operation, generation, deadline)
    }

    pub fn call_at(&self, operation: Operation, generation: u64, deadline: Duration) -> Outcome {
        let id = self.shared.next.fetch_add(1, Ordering::Relaxed);
        let (send, receive) = mpsc::channel();
        lock(&self.shared.pending).insert(id, send);
        let request = ClientMessage::Request {
            id,
            instance: self.session.instance.clone(),
            generation,
            operation,
        };
        if crate::item::send(&mut **lock(&self.shared.writer), &request).is_err() {
            lock(&self.shared.pending).remove(&id);
            return Outcome::unknown("custodian-lost");
        }
        match receive.recv_timeout(deadline) {
            Ok(outcome) => outcome,
            Err(mpsc::RecvTimeoutError::Timeout) => {
                lock(&self.shared.pending).remove(&id);
                Outcome::unknown("deadline")
            },
            Err(mpsc::RecvTimeoutError::Disconnected) => Outcome::unknown("custodian-lost"),
        }
    }

    pub fn wait_for_change(&self, seen: u64, timeout: Duration) -> Observed {
        let deadline = Instant::now() + timeout;
        let mut observed = lock(&self.shared.observed);
        while observed.alive && observed.generation <= seen {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                break;
            }
            observed = self
                .shared
                .changed
                .wait_timeout(observed, left)
                .unwrap_or_else(|e| e.into_inner())
                .0;
        }
        observed.clone()
    }

    pub fn send_raw(&self, body: &[u8]) -> std::io::Result<()> {
        let mut writer = lock(&self.shared.writer);
        writer.write_all(&(body.len() as u32).to_ne_bytes())?;
        writer.write_all(body)?;
        writer.flush()
    }

    pub fn close(&self) {
        self.shared.control.shutdown_both();
    }
}

impl Drop for Client {
    fn drop(&mut self) {
        self.close();
        if let Some(reader) = self.reader.take() {
            let _ = reader.join();
        }
    }
}

fn read_loop(shared: &Shared, stream: &mut dyn Duplex) {
    loop {
        let message: ServerMessage = match read_message(stream) {
            Ok(Some(message)) => message,
            _ => break,
        };
        match message {
            ServerMessage::Outcome { request, outcome, .. } => {
                if let Some(waiter) = lock(&shared.pending).remove(&request) {
                    let _ = waiter.send(outcome);
                }
            },
            ServerMessage::Fact(fact) => {
                let mut observed = lock(&shared.observed);
                if fact.instance == observed.instance && fact.generation > observed.generation {
                    observed.generation = fact.generation;
                    observed.locked = fact.locked;
                    observed.last = Some(fact);
                }
                drop(observed);
                shared.changed.notify_all();
            },
            ServerMessage::Opened(_) | ServerMessage::Refused { .. } => break,
        }
    }
    lock(&shared.observed).alive = false;
    for (_, waiter) in lock(&shared.pending).drain() {
        let _ = waiter.send(Outcome::unknown("custodian-lost"));
    }
    shared.changed.notify_all();
}

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|e| e.into_inner())
}

fn correlation_nonce() -> String {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    format!("{:x}-{:x}-{:x}", std::process::id(), nanos, COUNTER.fetch_add(1, Ordering::Relaxed))
}

pub struct Watchdog {
    disarm: Option<mpsc::Sender<()>>,
}

impl Watchdog {
    pub fn arm(stream: Box<dyn Duplex>, deadline: Duration) -> Self {
        let (send, receive) = mpsc::channel::<()>();
        std::thread::spawn(move || {
            if let Err(mpsc::RecvTimeoutError::Timeout) = receive.recv_timeout(deadline) {
                stream.shutdown_both();
            }
        });
        Self { disarm: Some(send) }
    }

    pub fn disarm(mut self) {
        if let Some(send) = self.disarm.take() {
            let _ = send.send(());
        }
    }
}

impl Drop for Watchdog {
    fn drop(&mut self) {
        if let Some(send) = self.disarm.take() {
            let _ = send.send(());
        }
    }
}
