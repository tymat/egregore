//! A scriptable mock ircd for integration tests
//! (openspec change `add-irc-client`): speaks enough RFC1459 to
//! register a client, lets each test script the `004`/`005` burst,
//! nick collisions, PING/PONG cadence, and captures every line the
//! client sends.

#![allow(dead_code)]

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;

/// Events observed by the mock server.
#[derive(Debug, Clone)]
pub enum Observed {
    Line(String),
    Connected,
    Disconnected,
}

/// Script knobs for one test.
#[derive(Debug, Clone, Default)]
pub struct IrcdScript {
    /// 005 token lines (each: full token list after the nick).
    pub isupport: Vec<Vec<String>>,
    /// 004 params (server, version) after the nick.
    pub server_004: Vec<String>,
    /// Nicks to reject with 433 (in registration order).
    pub collide_nicks: Vec<String>,
    /// Whether to answer PING with PONG.
    pub pong: bool,
    /// Lines queued for clients that connect later (each may use
    /// `{nick}` placeholders).
    pub on_registration: VecDeque<String>,
}

pub struct MockIrcd {
    pub port: u16,
    lines: Arc<Mutex<Vec<String>>>,
    script: Arc<Mutex<IrcdScript>>,
    /// Push channel to the (single) connected client.
    client_tx: Arc<Mutex<Option<mpsc::UnboundedSender<String>>>>,
}

impl MockIrcd {
    /// Default script: charybdis-flavoured 004/005, PONG on.
    pub async fn start() -> MockIrcd {
        Self::with_script(IrcdScript {
            pong: true,
            server_004: vec!["irc.example.net".to_string(), "charybdis-4.2.0".to_string()],
            isupport: vec![vec![
                "MODES=4",
                "NICKLEN=30",
                "CASEMAPPING=rfc1459",
                "CHANTYPES=#&",
                "NETWORK=ExampleNet",
                "MONITOR=100",
                "WHOX",
                ":are supported by this server",
            ]
            .into_iter()
            .map(str::to_string)
            .collect()],
            ..Default::default()
        })
        .await
    }

    pub async fn with_script(script: IrcdScript) -> MockIrcd {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind mock ircd");
        let port = listener.local_addr().expect("addr").port();
        let lines = Arc::new(Mutex::new(Vec::new()));
        let script = Arc::new(Mutex::new(script));
        let client_tx = Arc::new(Mutex::new(None::<mpsc::UnboundedSender<String>>));
        let server_lines = Arc::clone(&lines);
        let server_script = Arc::clone(&script);
        let server_tx = Arc::clone(&client_tx);
        tokio::spawn(async move {
            loop {
                let Ok((socket, _)) = listener.accept().await else {
                    continue;
                };
                let lines = Arc::clone(&server_lines);
                let script = Arc::clone(&server_script);
                let client_tx = Arc::clone(&server_tx);
                tokio::spawn(async move {
                    if let Err(err) = serve_client(socket, lines, script, client_tx).await {
                        eprintln!("mock ircd client error: {err}");
                    }
                });
            }
        });
        MockIrcd {
            port,
            lines,
            script,
            client_tx,
        }
    }

    /// Push a raw line to the connected client (or queue it for the
    /// next registration when nothing is connected). `{nick}` is
    /// substituted at send time when possible.
    pub fn push(&self, line: &str) {
        let tx = self.client_tx.lock().expect("lock").clone();
        match tx {
            Some(tx) => {
                let _ = tx.send(line.to_string());
            }
            None => {
                self.script
                    .lock()
                    .expect("lock")
                    .on_registration
                    .push_back(line.to_string());
            }
        }
    }

    /// All lines received so far, in order.
    pub fn received(&self) -> Vec<String> {
        self.lines.lock().expect("lock").clone()
    }

    /// Wait until at least `n` lines have arrived (5s cap).
    pub async fn wait_for_lines(&self, n: usize) -> Vec<String> {
        let start = std::time::Instant::now();
        loop {
            if self.lines.lock().expect("lock").len() >= n {
                return self.received();
            }
            if start.elapsed() > Duration::from_secs(5) {
                return self.received();
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    /// Wait until a line matching `pred` arrives (5s cap), returning
    /// all lines so far.
    pub async fn wait_for<F: Fn(&str) -> bool>(&self, pred: F) -> Vec<String> {
        self.wait_for_within(pred, Duration::from_secs(5)).await
    }

    /// [`Self::wait_for`] with an explicit budget.
    pub async fn wait_for_within<F: Fn(&str) -> bool>(
        &self,
        pred: F,
        budget: Duration,
    ) -> Vec<String> {
        let start = std::time::Instant::now();
        loop {
            if self.received().iter().any(|l| pred(l)) {
                return self.received();
            }
            if start.elapsed() > budget {
                return self.received();
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }
}

async fn serve_client(
    socket: TcpStream,
    lines: Arc<Mutex<Vec<String>>>,
    script: Arc<Mutex<IrcdScript>>,
    client_tx: Arc<Mutex<Option<mpsc::UnboundedSender<String>>>>,
) -> std::io::Result<()> {
    let (read_half, write_half) = socket.into_split();
    let mut reader = BufReader::new(read_half);
    let (tx, mut rx) = mpsc::unbounded_channel::<String>();
    *client_tx.lock().expect("lock") = Some(tx.clone());
    let mut writer = write_half;
    let writer_task = tokio::spawn(async move {
        while let Some(mut line) = rx.recv().await {
            line.push_str("\r\n");
            if writer.write_all(line.as_bytes()).await.is_err() {
                break;
            }
        }
    });
    let mut current_nick = String::new();
    let mut saw_user = false;
    let mut registered = false;
    let mut line = String::new();
    let result: std::io::Result<()> = async {
        loop {
            line.clear();
            let n = reader.read_line(&mut line).await?;
            if n == 0 {
                break;
            }
            let trimmed = line.trim_end_matches(['\r', '\n']);
            if trimmed.is_empty() {
                continue;
            }
            lines.lock().expect("lock").push(trimmed.to_string());
            let mut parts = trimmed.split_ascii_whitespace();
            let command = parts.next().unwrap_or_default().to_ascii_uppercase();
            let params: Vec<String> = match trimmed.find(' ') {
                Some(idx) => trimmed
                    .get(idx.saturating_add(1)..)
                    .unwrap_or_default()
                    .split_ascii_whitespace()
                    .map(str::to_string)
                    .collect(),
                None => vec![],
            };
            match command.as_str() {
                "NICK" => {
                    let requested = params.first().cloned().unwrap_or_default();
                    let collide = {
                        let mut script = script.lock().expect("lock");
                        script
                            .collide_nicks
                            .iter()
                            .position(|n| n.is_empty() || n.eq_ignore_ascii_case(&requested))
                            .map(|idx| {
                                script.collide_nicks.remove(idx);
                                true
                            })
                            .unwrap_or(false)
                    };
                    if collide && !registered {
                        let _ = tx.send(format!(
                            ":irc.example.net 433 * {requested} :Nickname is already in use"
                        ));
                        continue;
                    }
                    current_nick = requested;
                }
                "USER" => {
                    saw_user = true;
                }
                "PING" => {
                    if script.lock().expect("lock").pong {
                        let token = params.first().cloned().unwrap_or_default();
                        let _ = tx.send(format!(":irc.example.net PONG irc.example.net {token}"));
                    }
                }
                "QUIT" => break,
                _ => {}
            }
            if saw_user && !current_nick.is_empty() && !registered {
                registered = true;
                let script = script.lock().expect("lock").clone();
                let nick = current_nick.clone();
                let _ = tx.send(format!(":irc.example.net 001 {nick} :Welcome to the net"));
                if !script.server_004.is_empty() {
                    let mut line = format!(":irc.example.net 004 {nick}");
                    for param in &script.server_004 {
                        line.push(' ');
                        line.push_str(param);
                    }
                    let _ = tx.send(line);
                }
                for tokens in &script.isupport {
                    let mut line = format!(":irc.example.net 005 {nick}");
                    for token in tokens {
                        line.push(' ');
                        line.push_str(token);
                    }
                    let _ = tx.send(line);
                }
                // End of MOTD: real ircds always send 376 (or 422
                // when the MOTD file is missing) after the burst.
                let _ = tx.send(format!(
                    ":irc.example.net 376 {nick} :End of /MOTD command."
                ));
                for extra in &script.on_registration {
                    let _ = tx.send(extra.replace("{nick}", &nick));
                }
            }
        }
        Ok(())
    }
    .await;
    *client_tx.lock().expect("lock") = None;
    drop(tx);
    let _ = writer_task.await;
    result
}
