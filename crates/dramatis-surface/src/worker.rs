use crate::state::{Reply, Request, declaration, execute_at};
use castellan_client::custody::{PairingCall, PairingMade};
use castellan_client::custody_client::{CustodyClient, CustodyClientError};
use ostiary::app_admission::AppId;
use std::sync::{Arc, mpsc};
use std::thread;
use std::time::Duration;
pub struct Worker {
    tx: Option<mpsc::Sender<Request>>,
    rx: mpsc::Receiver<(Reply, bool)>,
    join: Option<thread::JoinHandle<()>>,
}
impl Worker {
    pub fn spawn(endpoint: String, wake: Arc<dyn Fn() + Send + Sync>) -> Self {
        let (tx, requests) = mpsc::channel();
        let (replies, rx) = mpsc::channel();
        let join = thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("client runtime");
            let mut next = Request::Refresh;
            let mut owned_request = false;
            loop {
                let reply = runtime.block_on(execute_at(&endpoint, next));
                if replies.send((reply, owned_request)).is_err() {
                    break;
                }
                wake();
                next = match requests.recv_timeout(Duration::from_secs(3)) {
                    Ok(request) => {
                        owned_request = true;
                        request
                    },
                    Err(mpsc::RecvTimeoutError::Timeout) => {
                        owned_request = false;
                        Request::Refresh
                    },
                    Err(mpsc::RecvTimeoutError::Disconnected) => break,
                };
            }
        });
        Self {
            tx: Some(tx),
            rx,
            join: Some(join),
        }
    }
    pub fn send(&self, request: Request) {
        if let Some(tx) = &self.tx {
            let _ = tx.send(request);
        }
    }
    pub fn drain(&self) -> Vec<(Reply, bool)> {
        self.rx.try_iter().collect()
    }
}
impl Drop for Worker {
    fn drop(&mut self) {
        self.tx.take();
        self.join.take();
    }
}

async fn pair(
    client: &mut Option<CustodyClient>,
    endpoint: &str,
    call: PairingCall,
) -> Result<PairingMade, String> {
    let held = match client.take() {
        Some(held) => held,
        None => CustodyClient::open_declared_at(endpoint, AppId::new("dramatis"), declaration())
            .await
            .map_err(|error| error.to_string())?,
    };
    let held = client.insert(held);
    let made = held.pairing(call).await;
    // A refusal leaves the link good; anything else may not, so the next step opens a new one.
    if matches!(made, Err(ref error) if !matches!(error, CustodyClientError::Refused(_))) {
        *client = None;
    }
    made.map_err(|error| error.to_string())
}

/// Runs a join's custody steps on a thread of its own, in the order asked.
pub struct PairingWorker {
    tx: Option<mpsc::Sender<PairingCall>>,
    rx: mpsc::Receiver<Result<PairingMade, String>>,
    join: Option<thread::JoinHandle<()>>,
}
impl PairingWorker {
    pub fn spawn(endpoint: String, wake: Arc<dyn Fn() + Send + Sync>) -> Self {
        let (tx, calls) = mpsc::channel::<PairingCall>();
        let (made, rx) = mpsc::channel();
        let join = thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("client runtime");
            let mut client = None;
            for call in calls {
                let answer = runtime.block_on(pair(&mut client, &endpoint, call));
                if made.send(answer).is_err() {
                    break;
                }
                wake();
            }
        });
        Self {
            tx: Some(tx),
            rx,
            join: Some(join),
        }
    }
}
impl Drop for PairingWorker {
    fn drop(&mut self) {
        self.tx.take();
        self.join.take();
    }
}
impl crate::Pairing for PairingWorker {
    fn step(&mut self, call: PairingCall) {
        if let Some(tx) = &self.tx {
            let _ = tx.send(call);
        }
    }
    fn drain(&mut self) -> Vec<Result<PairingMade, String>> {
        self.rx.try_iter().collect()
    }
}

impl crate::Custody for Worker {
    fn send(&mut self, request: Request) {
        Worker::send(self, request);
    }
    fn drain(&mut self) -> Vec<(Reply, bool)> {
        Worker::drain(self)
    }
}
