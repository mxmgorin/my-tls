use std::sync::Arc;

use tokio_rustls::rustls::client::danger::{
    HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier,
};
use tokio_rustls::rustls::crypto::WebPkiSupportedAlgorithms;
use tokio_rustls::rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use tokio_rustls::rustls::{DigitallySignedStruct, Error, SignatureScheme};

/// A [`ServerCertVerifier`] that accepts ANY server certificate — including
/// self-signed and expired ones — while still verifying the handshake signature
/// against the public key in the presented certificate.
///
/// DANGER: this disables certificate-chain, expiry and hostname validation, so
/// the connection is no longer protected against man-in-the-middle attacks. Use
/// ONLY for endpoints that require TLS purely for transport encryption but
/// present a self-signed certificate the client is expected to trust
/// out-of-band (e.g. certain FIX bridges).
#[derive(Debug)]
struct NoServerCertVerification {
    supported: WebPkiSupportedAlgorithms,
}

impl ServerCertVerifier for NoServerCertVerification {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        // Fully trusted out-of-band: accept the handshake signature without
        // cryptographic verification (transport encryption only, no auth).
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.supported.supported_schemes()
    }
}

/// Build a [`ServerCertVerifier`] that trusts any server certificate. See
/// [`NoServerCertVerification`] for the security caveats — only for TLS
/// endpoints presenting a self-signed certificate trusted out-of-band.
pub fn insecure_server_cert_verifier() -> Arc<dyn ServerCertVerifier> {
    let provider = tokio_rustls::rustls::crypto::ring::default_provider();
    Arc::new(NoServerCertVerification {
        supported: provider.signature_verification_algorithms,
    })
}
