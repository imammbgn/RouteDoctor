use crate::cli::{address, split_address};
use anyhow::{bail, Context, Result};
use std::{
    net::{Ipv4Addr, Ipv6Addr},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::TcpStream,
    time::timeout,
};

pub async fn read_connect<S: AsyncRead + AsyncWrite + Unpin>(stream: &mut S) -> Result<String> {
    let mut greeting = [0; 2];
    stream.read_exact(&mut greeting).await?;
    if greeting[0] != 5 || greeting[1] == 0 {
        bail!("unsupported SOCKS greeting");
    }
    let mut methods = vec![0; greeting[1] as usize];
    stream.read_exact(&mut methods).await?;
    if !methods.contains(&0) {
        stream.write_all(&[5, 255]).await?;
        bail!("SOCKS no-auth method unavailable");
    }
    stream.write_all(&[5, 0]).await?;
    let mut head = [0; 4];
    stream.read_exact(&mut head).await?;
    if head[0] != 5 || head[1] != 1 || head[2] != 0 {
        reply(stream, 7).await?;
        bail!("only SOCKS5 TCP CONNECT is supported");
    }
    let host = match head[3] {
        1 => {
            let mut b = [0; 4];
            stream.read_exact(&mut b).await?;
            Ipv4Addr::from(b).to_string()
        }
        4 => {
            let mut b = [0; 16];
            stream.read_exact(&mut b).await?;
            Ipv6Addr::from(b).to_string()
        }
        3 => {
            let size = stream.read_u8().await? as usize;
            if size == 0 {
                bail!("empty SOCKS host");
            }
            let mut b = vec![0; size];
            stream.read_exact(&mut b).await?;
            String::from_utf8(b).context("invalid SOCKS hostname")?
        }
        _ => {
            reply(stream, 8).await?;
            bail!("unsupported SOCKS address type");
        }
    };
    let port = stream.read_u16().await?;
    if port == 0 {
        reply(stream, 1).await?;
        bail!("destination port is zero");
    }
    Ok(address(&host, port))
}

pub async fn reply<W: AsyncWrite + Unpin>(w: &mut W, code: u8) -> Result<()> {
    w.write_all(&[5, code, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
    w.flush().await?;
    Ok(())
}

pub async fn probe(proxy: &str, target: &str) -> String {
    let result: Result<()> = async {
        let (host, port) = split_address(target).map_err(anyhow::Error::msg)?;
        let mut socket = TcpStream::connect(proxy).await?;
        socket.write_all(&[5, 1, 0]).await?;
        let mut greeting = [0; 2];
        socket.read_exact(&mut greeting).await?;
        if greeting != [5, 0] {
            bail!("SOCKS greeting rejected");
        }
        if host.len() > 255 {
            bail!("target hostname too long");
        }
        let mut request = vec![5, 1, 0, 3, host.len() as u8];
        request.extend_from_slice(host.as_bytes());
        request.extend_from_slice(&port.to_be_bytes());
        socket.write_all(&request).await?;
        let mut response = [0; 10];
        socket.read_exact(&mut response).await?;
        if response[0] != 5 || response[1] != 0 {
            bail!("SOCKS connect failed (code {})", response[1]);
        }
        Ok(())
    }
    .await;
    match result {
        Ok(()) => "reachable through SOCKS".into(),
        Err(e) => format!("failed: {e:#}"),
    }
}

pub async fn direct_probe(target: &str) -> String {
    match timeout(Duration::from_secs(4), TcpStream::connect(target)).await {
        Ok(Ok(_)) => "reachable".into(),
        Ok(Err(e)) => format!("failed: {e}"),
        Err(_) => "failed: destination timed out".into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn socks_connect_domain() {
        let (mut client, mut server) = tokio::io::duplex(512);
        let task = tokio::spawn(async move { read_connect(&mut server).await.unwrap() });
        client.write_all(&[5, 1, 0]).await.unwrap();
        let mut greeting = [0; 2];
        client.read_exact(&mut greeting).await.unwrap();
        assert_eq!(greeting, [5, 0]);
        client
            .write_all(b"\x05\x01\x00\x03\x0btarget.test\x00\x50")
            .await
            .unwrap();
        assert_eq!(task.await.unwrap(), "target.test:80");
    }
    #[tokio::test]
    async fn unsupported_auth_rejected() {
        let (mut client, mut server) = tokio::io::duplex(512);
        let task = tokio::spawn(async move { read_connect(&mut server).await });
        client.write_all(&[5, 1, 2]).await.unwrap();
        let mut response = [0; 2];
        client.read_exact(&mut response).await.unwrap();
        assert_eq!(response, [5, 255]);
        assert!(task.await.unwrap().is_err());
    }
}
