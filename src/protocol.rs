use anyhow::{bail, Context, Result};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub type ControlWriter = std::sync::Arc<tokio::sync::Mutex<Box<dyn AsyncWrite + Unpin + Send>>>;

pub async fn send(writer: &ControlWriter, message: &Message) -> Result<()> {
    tokio::time::timeout(std::time::Duration::from_secs(8), async {
        write_message(&mut *writer.lock().await, message).await
    })
    .await
    .context("control write timed out")?
}

const MAX_CONTROL: usize = 65_536;
const MAX_FRAME: usize = 4096;

#[derive(Debug, Default, Serialize, Deserialize)]
pub struct Message {
    #[serde(rename = "type")]
    pub kind: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub token: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub info: Option<PeerInfo>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub job: Option<Job>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<PeerStatus>,
}
impl Message {
    pub fn new(kind: &str) -> Self {
        Self {
            kind: kind.into(),
            ..Self::default()
        }
    }
}

#[derive(Debug, Default, Serialize, Deserialize)]
pub struct PeerInfo {
    pub hostname: String,
    pub os: String,
    #[serde(default)]
    pub networks: Vec<String>,
}

#[derive(Debug, Default, Serialize, Deserialize)]
pub struct Job {
    pub connect: String,
    #[serde(default)]
    pub probe: String,
    #[serde(default)]
    pub socks_port: u16,
}

#[derive(Debug, Default, Serialize, Deserialize)]
pub struct PeerStatus {
    #[serde(default)]
    pub started: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub direct_probe: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub error: String,
}

#[derive(Debug, Default, Serialize, Deserialize)]
pub struct DataRequest {
    pub id: String,
    #[serde(default)]
    pub token: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub error: String,
}

pub fn fingerprint(cert: &[u8]) -> String {
    hex::encode_upper(Sha256::digest(cert))
}

pub fn secret_equal(a: &str, b: &str) -> bool {
    let a = Sha256::digest(a.as_bytes());
    let b = Sha256::digest(b.as_bytes());
    a.iter()
        .zip(b.iter())
        .fold(0u8, |diff, (a, b)| diff | (a ^ b))
        == 0
}

pub fn random_id() -> Result<String> {
    let mut bytes = [0u8; 24];
    getrandom::fill(&mut bytes).map_err(|e| anyhow::anyhow!("OS random generator: {e}"))?;
    Ok(hex::encode(bytes))
}

pub async fn write_message<W: AsyncWrite + Unpin>(w: &mut W, m: &Message) -> Result<()> {
    let mut bytes = serde_json::to_vec(m)?;
    if bytes.len() > MAX_CONTROL {
        bail!("control message too large");
    }
    bytes.push(b'\n');
    w.write_all(&bytes).await?;
    w.flush().await?;
    Ok(())
}

pub async fn read_message<R: AsyncRead + Unpin>(r: &mut R) -> Result<Message> {
    let mut bytes = Vec::new();
    loop {
        let c = r.read_u8().await.context("control connection closed")?;
        if c == b'\n' {
            return serde_json::from_slice(&bytes).context("invalid control JSON");
        }
        if bytes.len() >= MAX_CONTROL {
            bail!("control message too large");
        }
        bytes.push(c);
    }
}

pub async fn write_frame<W: AsyncWrite + Unpin, T: Serialize>(w: &mut W, value: &T) -> Result<()> {
    let bytes = serde_json::to_vec(value)?;
    if bytes.is_empty() || bytes.len() > MAX_FRAME {
        bail!("invalid data handshake size");
    }
    w.write_u16(bytes.len() as u16).await?;
    w.write_all(&bytes).await?;
    w.flush().await?;
    Ok(())
}

pub async fn read_frame<R: AsyncRead + Unpin, T: DeserializeOwned>(r: &mut R) -> Result<T> {
    let size = r.read_u16().await? as usize;
    if size == 0 || size > MAX_FRAME {
        bail!("invalid data handshake size");
    }
    let mut bytes = vec![0; size];
    r.read_exact(&mut bytes).await?;
    Ok(serde_json::from_slice(&bytes)?)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn token_comparison() {
        assert!(secret_equal("abc", "abc"));
        assert!(!secret_equal("abc", "abd"));
        assert!(!secret_equal("", "abc"));
    }
    #[tokio::test]
    async fn go_control_message() {
        let mut bytes = &b"{\"type\":\"status\",\"status\":{\"started\":true}}\n"[..];
        assert!(
            read_message(&mut bytes)
                .await
                .unwrap()
                .status
                .unwrap()
                .started
        );
    }
    #[tokio::test]
    async fn frame_preserves_following_payload() {
        let (mut a, mut b) = tokio::io::duplex(8192);
        let sent = tokio::spawn(async move {
            write_frame(
                &mut a,
                &DataRequest {
                    id: "42".into(),
                    token: "test".into(),
                    error: String::new(),
                },
            )
            .await
            .unwrap();
            a.write_all(b"payload").await.unwrap();
        });
        let request: DataRequest = read_frame(&mut b).await.unwrap();
        assert_eq!(request.id, "42");
        let mut payload = [0; 7];
        b.read_exact(&mut payload).await.unwrap();
        assert_eq!(&payload, b"payload");
        sent.await.unwrap();
    }
    #[tokio::test]
    async fn oversized_frame_rejected() {
        let mut bytes = &b"\xff\xff"[..];
        assert!(read_frame::<_, DataRequest>(&mut bytes).await.is_err());
    }
}
