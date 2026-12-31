use std::sync::Arc;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, ServerName, SubjectPublicKeyInfoDer, UnixTime};
use rustls::{CertificateError, DigitallySignedStruct, Error, PeerMisbehaved, SignatureScheme};

/// Verifies TLS handshake signatures while accepting the short-lived,
/// self-signed certificate used by Cast receiver services.
#[derive(Debug)]
pub(crate) struct SelfSignedCertificateVerifier {
    provider: Arc<CryptoProvider>,
}

impl SelfSignedCertificateVerifier {
    pub(crate) fn new() -> Self {
        Self {
            provider: Arc::new(rustls::crypto::ring::default_provider()),
        }
    }
}

impl ServerCertVerifier for SelfSignedCertificateVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        certificate: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        // rustls's verify_tls12_signature without its webpki certificate parse: TLS 1.2 names no
        // single algorithm for a scheme, so try each candidate until one fits the key.
        let spki = public_key(certificate)?;
        let key = webpki::RawPublicKeyEntity::try_from(&spki).map_err(pki_error)?;
        let algs = self
            .provider
            .signature_verification_algorithms
            .mapping
            .iter()
            .find(|(scheme, _)| *scheme == signature.scheme)
            .map(|(_, algs)| *algs)
            .ok_or(PeerMisbehaved::SignedHandshakeWithUnadvertisedSigScheme)?;
        let mut last = None;
        for alg in algs {
            match key.verify_signature(*alg, message, signature.signature()) {
                Ok(()) => return Ok(HandshakeSignatureValid::assertion()),
                Err(e @ webpki::Error::UnsupportedSignatureAlgorithmForPublicKeyContext(_)) => {
                    last = Some(e)
                }
                Err(e) => return Err(pki_error(e)),
            }
        }
        Err(last.map_or(
            PeerMisbehaved::SignedHandshakeWithUnadvertisedSigScheme.into(),
            pki_error,
        ))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        certificate: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature_with_raw_key(
            message,
            &public_key(certificate)?,
            signature,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// The certificate's public key, read with x509-parser: rustls's own signature checks parse the
/// certificate with webpki, which takes only X.509 v3, and some receivers (LG webOS TVs) present v1.
fn public_key(certificate: &CertificateDer<'_>) -> Result<SubjectPublicKeyInfoDer<'static>, Error> {
    let (_, cert) = x509_parser::parse_x509_certificate(certificate)
        .map_err(|_| Error::InvalidCertificate(CertificateError::BadEncoding))?;
    Ok(SubjectPublicKeyInfoDer::from(
        cert.tbs_certificate.subject_pki.raw.to_vec(),
    ))
}

fn pki_error(error: webpki::Error) -> Error {
    match error {
        webpki::Error::InvalidSignatureForPublicKey => {
            Error::InvalidCertificate(CertificateError::BadSignature)
        }
        _ => {
            Error::InvalidCertificate(CertificateError::Other(rustls::OtherError(Arc::new(error))))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
    use rustls::server::{ClientHello, ResolvesServerCert};
    use rustls::sign::CertifiedKey;
    use rustls::{ClientConfig, ServerConfig, SupportedProtocolVersion};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};
    use tokio_rustls::{TlsAcceptor, TlsConnector};

    // A receiver's TLS certificate as some Cast receivers send it: X.509 v1, self-signed, RSA.
    const V1_CERT: &[u8] = include_bytes!("testdata/v1-cert.der");
    const V1_KEY: &[u8] = include_bytes!("testdata/v1-key.der");

    // with_single_cert checks the key against the certificate through webpki, which refuses v1
    #[derive(Debug)]
    struct V1Certificate(Arc<CertifiedKey>);

    impl ResolvesServerCert for V1Certificate {
        fn resolve(&self, _hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
            Some(self.0.clone())
        }
    }

    fn certified_key() -> Arc<CertifiedKey> {
        let key = rustls::crypto::ring::default_provider()
            .key_provider
            .load_private_key(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(V1_KEY)))
            .unwrap();
        Arc::new(CertifiedKey::new(vec![CertificateDer::from(V1_CERT)], key))
    }

    async fn handshake(version: &'static SupportedProtocolVersion) {
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let server = ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[version])
            .unwrap()
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(V1Certificate(certified_key())));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let acceptor = TlsAcceptor::from(Arc::new(server));
        let served = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut stream = acceptor.accept(tcp).await.unwrap();
            stream.write_all(b"ok").await.unwrap();
            stream.shutdown().await.unwrap();
        });

        let client = ClientConfig::builder()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(SelfSignedCertificateVerifier::new()))
            .with_no_client_auth();
        let tcp = TcpStream::connect(address).await.unwrap();
        let mut stream = TlsConnector::from(Arc::new(client))
            .connect(ServerName::IpAddress(address.ip().into()), tcp)
            .await
            .unwrap();
        let mut reply = Vec::new();
        stream.read_to_end(&mut reply).await.unwrap();
        assert_eq!(reply, b"ok");
        served.await.unwrap();
    }

    #[tokio::test]
    async fn accepts_a_version_1_certificate_over_tls13() {
        handshake(&rustls::version::TLS13).await;
    }

    #[tokio::test]
    async fn accepts_a_version_1_certificate_over_tls12() {
        handshake(&rustls::version::TLS12).await;
    }
}
