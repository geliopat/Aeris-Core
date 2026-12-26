//! Верификатор `skip-cert-verify` (паритет Go `InsecureSkipVerify`).
//!
//! Извлечён из [`crate::hysteria2`] (срез A4.3, realm контроль-канал)
//! в общий модуль диспетчера (срез A5, D-A5-4): TUIC `disable-sni`
//! применяет тот же верификатор (Go-семантика tuic.go:230-233:
//! `DisableSni` ⇒ `ServerName = ""` + `InsecureSkipVerify = true`).
//!
//! Цепь/имя НЕ проверяются; хендшейк-подписи — делегированы
//! алгоритмам провайдера (Go при InsecureSkipVerify подписи всё равно
//! проверяет публичным ключом — паритет поведения, не послабление).

/// Верификатор сертификата сервера с делегированной проверкой
/// подписей (конструктор: `algorithms` — из `CryptoProvider`
/// явно выбранного провайдера, D-30).
#[derive(Debug)]
pub(crate) struct SkipVerifyDelegatedSignatures {
    /// Алгоритмы проверки подписей провайдера (делегирование).
    pub(crate) algorithms: rustls::crypto::WebPkiSupportedAlgorithms,
}

impl rustls::client::danger::ServerCertVerifier for SkipVerifyDelegatedSignatures {
    fn verify_server_cert(
        &self,
        _end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        // Цепь/имя не проверяются (паритет InsecureSkipVerify).
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.algorithms.supported_schemes()
    }
}

// ---------------------------------------------------------------------------
// Tests (конструкция + непроверяемая ветвь; ветки подписей проходят
// хендшейк-тесты крейтов — здесь только конструируемость)
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::client::danger::ServerCertVerifier;

    /// Конструкция с алгоритмами aws-lc-rs (D-30 провайдер): верификатор
    /// собирается, схемы непусты, verify_server_cert — «проверено»
    /// (цепь/имя делегированы мимо). Ветки подписей (verify_tls12/13_
    /// signature) требуют реальной криптографии хендшейка — покрываются
    /// тестами рукоделов крейтов (честная фиксация, D-36).
    #[test]
    fn constructs_with_provider_algorithms() {
        let provider = rustls::crypto::aws_lc_rs::default_provider();
        let verifier = SkipVerifyDelegatedSignatures {
            algorithms: provider.signature_verification_algorithms,
        };
        // Сертификат-заглушка + имя: верификатор их НЕ проверяет
        // (паритет InsecureSkipVerify — «проверено» всегда).
        let end_entity: rustls::pki_types::CertificateDer<'_> =
            rustls::pki_types::CertificateDer::from(vec![0u8; 1]);
        let server_name = rustls::pki_types::ServerName::try_from("example.com".to_owned())
            .expect("валидное DNS-имя");
        assert!(
            verifier
                .verify_server_cert(
                    &end_entity,
                    &[],
                    &server_name,
                    &[],
                    rustls::pki_types::UnixTime::now()
                )
                .is_ok(),
            "сертификат/имя не проверяются (паритет InsecureSkipVerify)"
        );
        assert!(
            !verifier.supported_verify_schemes().is_empty(),
            "схемы делегированы провайдеру"
        );
    }
}
