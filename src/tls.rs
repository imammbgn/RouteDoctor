use anyhow::{bail, Context, Result};
use rustls::{
    client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    crypto::{verify_tls12_signature, verify_tls13_signature, CryptoProvider},
    pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime},
    ClientConfig, DigitallySignedStruct, Error, ServerConfig, SignatureScheme,
};
use std::{sync::Arc, time::Duration};
use tokio::{net::TcpStream, time::timeout};
use tokio_rustls::{client::TlsStream, TlsAcceptor, TlsConnector};

use crate::protocol::{fingerprint, secret_equal};

pub fn server() -> Result<(TlsAcceptor, String)> {
    let key = rcgen::generate_simple_self_signed(vec!["routedoctor.local".into()])?;
    let cert = key.cert.der().clone();
    let fp = fingerprint(cert.as_ref());
    let private = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.signing_key.serialize_der()));
    let config =
        ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_safe_default_protocol_versions()?
            .with_no_client_auth()
            .with_single_cert(vec![cert], private)?;
    Ok((TlsAcceptor::from(Arc::new(config)), fp))
}

#[derive(Debug)]
struct PinnedVerifier {
    expected: String,
    provider: Arc<CryptoProvider>,
}

impl ServerCertVerifier for PinnedVerifier {
    fn verify_server_cert(
        &self,
        cert: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        if !secret_equal(&fingerprint(cert.as_ref()), &self.expected) {
            return Err(Error::General(
                "attack certificate fingerprint mismatch".into(),
            ));
        }
        Ok(ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }
    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

pub fn connector(fp: &str) -> Result<TlsConnector> {
    let expected = fp.replace(':', "").to_uppercase();
    if expected.len() != 64 || !expected.bytes().all(|c| c.is_ascii_hexdigit()) {
        bail!("invalid SHA-256 fingerprint");
    }
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(PinnedVerifier { expected, provider }))
        .with_no_client_auth();
    Ok(TlsConnector::from(Arc::new(config)))
}

pub async fn connect(connector: &TlsConnector, address: &str) -> Result<TlsStream<TcpStream>> {
    timeout(Duration::from_secs(8), async {
        let socket = TcpStream::connect(address).await.context("TCP connect")?;
        socket.set_nodelay(true)?;
        // Identity is the exact certificate pin, not DNS or the ephemeral cert SAN.
        let name = ServerName::try_from("routedoctor.local".to_owned())?;
        connector
            .connect(name, socket)
            .await
            .context("pinned TLS handshake")
    })
    .await
    .context("TCP/TLS connection timed out")?
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn certificate_pin_and_signature_verification() {
        let generated = rcgen::generate_simple_self_signed(vec!["test.local".into()]).unwrap();
        let cert = generated.cert.der().clone();
        let mut verifier = PinnedVerifier {
            expected: fingerprint(cert.as_ref()),
            provider: Arc::new(rustls::crypto::ring::default_provider()),
        };
        let name = ServerName::try_from("test.local").unwrap();
        assert!(verifier
            .verify_server_cert(
                &cert,
                &[],
                &name,
                &[],
                UnixTime::since_unix_epoch(Duration::from_secs(1))
            )
            .is_ok());
        verifier.expected = "00".repeat(32);
        assert!(verifier
            .verify_server_cert(
                &cert,
                &[],
                &name,
                &[],
                UnixTime::since_unix_epoch(Duration::from_secs(1))
            )
            .is_err());
        assert!(!verifier.supported_verify_schemes().is_empty());
    }

    #[tokio::test]
    async fn pinned_tls_handshake_and_payload_in_memory() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (acceptor, fp) = server().unwrap();
        let client = connector(&fp).unwrap();
        let (a, b) = tokio::io::duplex(32_768);
        let (server_result, client_result) = tokio::join!(
            acceptor.accept(a),
            client.connect(ServerName::try_from("routedoctor.local").unwrap(), b)
        );
        let mut server = server_result.unwrap();
        let mut client = client_result.unwrap();
        let exchange = async {
            tokio::try_join!(
                async {
                    server.write_all(b"pivot-data").await?;
                    server.flush().await
                },
                async {
                    let mut payload = [0; 10];
                    client.read_exact(&mut payload).await?;
                    assert_eq!(&payload, b"pivot-data");
                    Ok::<(), std::io::Error>(())
                }
            )
            .unwrap();
        };
        timeout(Duration::from_secs(3), exchange).await.unwrap();
    }

    #[tokio::test]
    async fn mismatched_pin_cannot_complete_tls_handshake() {
        let (acceptor, _) = server().unwrap();
        let client = connector(&"00".repeat(32)).unwrap();
        let (a, b) = tokio::io::duplex(32_768);
        let result = timeout(Duration::from_secs(3), async {
            tokio::join!(
                acceptor.accept(a),
                client.connect(ServerName::try_from("routedoctor.local").unwrap(), b)
            )
        })
        .await
        .unwrap();
        assert!(result.1.is_err());
    }
}
