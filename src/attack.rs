use anyhow::{anyhow, bail, Context, Result};
use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{
    io::copy_bidirectional,
    net::{TcpListener, TcpStream},
    sync::{mpsc, oneshot, Semaphore},
    task::JoinSet,
    time::timeout,
};
use tokio_rustls::server::TlsStream;

use crate::{
    cli::{address, Options},
    output::Output,
    protocol::{self, ControlWriter, DataRequest, Job, Message},
    socks, tls,
};

type DataStream = TlsStream<TcpStream>;
type PendingMap = Arc<Mutex<HashMap<String, oneshot::Sender<Result<DataStream>>>>>;

// Removing a request on cancellation also causes a late data connection to be dropped.
struct Pending {
    id: String,
    entries: PendingMap,
}
impl Drop for Pending {
    fn drop(&mut self) {
        self.entries
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .remove(&self.id);
    }
}

pub async fn run(o: &Options, output: Output) -> Result<()> {
    let (acceptor, fp) = tls::server()?;
    let token = Arc::new(protocol::random_id()?);
    let listener = TcpListener::bind(&o.listen)
        .await
        .context("control listener")?;
    let connect = address(&o.advertise, listener.local_addr()?.port());
    output.status(
        false,
        "control",
        format!("listening on {}", listener.local_addr()?),
    );
    output.status(
        false,
        "pivot",
        format!("routedoctor pivot --connect {connect} --token {token} --fingerprint {fp}"),
    );
    output.status(
        false,
        "pivot Windows",
        format!(".\\routedoctor.exe pivot --connect {connect} --token {token} --fingerprint {fp}"),
    );
    output.status(false, "control", "waiting for pivot host...");

    let (mut control, info) = {
        let mut handshakes = JoinSet::new();
        loop {
            tokio::select! {
                accepted = listener.accept() => {
                    let (socket, _) = accepted?;
                    if handshakes.len() >= 256 { drop(socket); continue; }
                    let acceptor = acceptor.clone();
                    let token = token.clone();
                    handshakes.spawn(async move {
                        timeout(Duration::from_secs(15), async {
                            let mut stream = acceptor.accept(socket).await.context("control TLS handshake")?;
                            let hello = protocol::read_message(&mut stream).await?;
                            if hello.kind != "hello" || !protocol::secret_equal(&hello.token, &token) {
                                bail!("invalid pairing token or message");
                            }
                            let info = hello.info.context("pivot information missing")?;
                            Ok::<_, anyhow::Error>((stream, info))
                        }).await
                    });
                }
                finished = handshakes.join_next(), if !handshakes.is_empty() => {
                    match finished {
                        Some(Ok(Ok(Ok(paired)))) => break paired,
                        _ => output.status(true, "REJECTED", "unpaired connection rejected or handshake timed out"),
                    }
                }
            }
        }
    };
    output.status(
        false,
        "pivot",
        format!(
            "paired: {} ({}), networks: {}",
            info.hostname,
            info.os,
            info.networks.join(", ")
        ),
    );
    protocol::write_message(&mut control, &Message::new("accepted")).await?;
    let socks_listener = TcpListener::bind(("127.0.0.1", o.socks_port))
        .await
        .context("local SOCKS listener")?;
    let socks_address = socks_listener.local_addr()?.to_string();
    let mut job = Message::new("job");
    job.job = Some(Job {
        connect,
        probe: o.probe.clone(),
        socks_port: o.socks_port,
    });
    protocol::write_message(&mut control, &job).await?;
    let readiness = timeout(
        Duration::from_secs(15),
        protocol::read_message(&mut control),
    )
    .await
    .context("pivot readiness timed out")??;
    let status = readiness.status.context("pivot readiness missing")?;
    if readiness.kind != "status" || !status.started {
        bail!("pivot not ready: {}", status.error);
    }
    if !o.probe.is_empty() {
        output.status(
            status.direct_probe != "reachable",
            "pivot",
            format!("direct destination probe: {}", status.direct_probe),
        );
    }

    let entries: PendingMap = Arc::new(Mutex::new(HashMap::new()));
    let (mut read, write) = tokio::io::split(control);
    let (writer, mut write_failed) = protocol::control_writer(write);
    let (messages, mut incoming) = mpsc::channel(64);
    let mut tasks = JoinSet::new();
    // A persistent reader avoids losing partial JSON when another select branch wins.
    tasks.spawn(async move {
        loop {
            let result = protocol::read_message(&mut read).await;
            let failed = result.is_err();
            if messages.send(result).await.is_err() || failed {
                break;
            }
        }
    });
    let slots = Arc::new(Semaphore::new(256));
    let handshake_slots = Arc::new(Semaphore::new(256));
    output.status(
        false,
        "OK",
        format!("pivot ready; SOCKS5 at {socks_address}"),
    );
    if o.probe.is_empty() {
        output.status(
            true,
            "INFO",
            "no --probe set; destination reachability is unverified",
        );
    } else {
        let target = o.probe.clone();
        let direct = status.direct_probe;
        tasks.spawn(async move {
            let result = match timeout(
                Duration::from_secs(25),
                socks::probe(&socks_address, &target),
            )
            .await
            {
                Ok(result) => result,
                Err(_) => "failed: end-to-end probe timed out".into(),
            };
            output.status(
                !result.starts_with("reachable"),
                if result.starts_with("reachable") {
                    "OK"
                } else {
                    "FAIL"
                },
                format!("{target}: {result}; pivot direct probe: {direct}"),
            );
        });
    }
    output.status(false, "control", "monitoring; press Ctrl-C to stop");
    loop {
        tokio::select! {
            _ = write_failed.recv() => bail!("control write failed"),
            message = incoming.recv() => {
                let message = message.context("pivot control reader stopped")?.context("pivot control connection closed")?;
                if message.kind == "connect_error" {
                    if let Some(status) = message.status {
                        if let Some(sender) = entries.lock().unwrap_or_else(|p| p.into_inner()).remove(&message.token) { let _ = sender.send(Err(anyhow!(status.error))); }
                    }
                }
            }
            accepted = socks_listener.accept() => {
                let (socket, _) = accepted.context("SOCKS accept")?;
                let permit = match slots.clone().try_acquire_owned() { Ok(p) => p, Err(_) => { output.status(true, "BUSY", "concurrent stream limit reached"); drop(socket); continue; } };
                let writer = writer.clone(); let entries = entries.clone();
                tasks.spawn(async move {
                    let _permit = permit;
                    if let Err(e) = serve_socks(socket, entries, writer, output).await { output.status(true, "FAIL", format!("SOCKS stream: {e:#}")); }
                });
            }
            accepted = listener.accept() => {
                let (socket, _) = accepted.context("data accept")?;
                let permit = match handshake_slots.clone().try_acquire_owned() { Ok(p) => p, Err(_) => { drop(socket); continue; } };
                let acceptor = acceptor.clone(); let token = token.clone(); let entries = entries.clone();
                tasks.spawn(async move {
                    let _permit = permit;
                    let _ = timeout(Duration::from_secs(10), async {
                        let mut data = acceptor.accept(socket).await?;
                        let request: DataRequest = protocol::read_frame(&mut data).await?;
                        if !protocol::secret_equal(&request.token, &token) { bail!("data authentication rejected"); }
                        let sender = entries.lock().unwrap_or_else(|p| p.into_inner()).remove(&request.id);
                        if let Some(sender) = sender {
                            let result = if request.error.is_empty() { Ok(data) } else { Err(anyhow!(request.error)) };
                            let _ = sender.send(result);
                        }
                        Ok::<_, anyhow::Error>(())
                    }).await;
                });
            }
            finished = tasks.join_next(), if !tasks.is_empty() => {
                if let Some(Err(error)) = finished { output.status(true, "ERROR", format!("session task failed: {error}")); }
            }
        }
    }
}

async fn serve_socks(
    mut client: TcpStream,
    entries: PendingMap,
    writer: ControlWriter,
    output: Output,
) -> Result<()> {
    let target = timeout(Duration::from_secs(10), socks::read_connect(&mut client))
        .await
        .context("SOCKS negotiation timed out")??;
    let id = protocol::random_id()?;
    let (sender, receiver) = oneshot::channel();
    entries
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .insert(id.clone(), sender);
    let _pending = Pending {
        id: id.clone(),
        entries,
    };
    let mut request = Message::new("connect");
    request.token = id;
    request.job = Some(Job {
        connect: target.clone(),
        ..Job::default()
    });
    if let Err(e) = protocol::send(&writer, &request).await {
        let _ = socks::reply(&mut client, 1).await;
        return Err(e);
    }
    let result = match timeout(Duration::from_secs(20), receiver).await {
        Ok(Ok(result)) => result,
        Ok(Err(_)) => Err(anyhow!("data request cancelled")),
        Err(_) => Err(anyhow!("pivot data response timed out")),
    };
    let mut data = match result {
        Ok(data) => data,
        Err(e) => {
            socks::reply(&mut client, 4).await?;
            output.status(true, "FAIL", format!("{target}: {e:#}"));
            return Ok(());
        }
    };
    socks::reply(&mut client, 0).await?;
    // Tokio propagates half-closes and keeps the other direction alive for the response.
    copy_bidirectional(&mut client, &mut data)
        .await
        .context("stream relay")?;
    Ok(())
}
