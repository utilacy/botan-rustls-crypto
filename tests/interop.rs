//! Interoperability tests against rustls' stock `ring` provider, using only the
//! public `provider()` entry point.

use std::io::{Read, Write};
use std::sync::Arc;

use botan_crypto_provider::provider;
use rcgen::{CertificateParams, KeyPair};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use rustls::server::WebPkiClientVerifier;
use rustls::{
    CipherSuite, ClientConfig, ClientConnection, Error, HandshakeKind, NamedGroup, PeerMisbehaved,
    ProtocolVersion, RootCertStore, ServerConfig, ServerConnection, SignatureScheme,
    SupportedProtocolVersion, version,
};

/// The largest plaintext that fits one TLS record.
const MAX_RECORD: usize = 1 << 14;

/// `ring` is the reference peer; its lack of post-quantum support, the reason
/// for the deprecation, does not matter here.
#[allow(deprecated)]
fn ring_provider() -> CryptoProvider {
    rustls::crypto::ring::default_provider()
}

struct Identity {
    key: KeyPair,
    cert: CertificateDer<'static>,
}

impl Identity {
    fn new(key: KeyPair) -> Self {
        let cert = CertificateParams::new(vec!["localhost".to_string()])
            .unwrap()
            .self_signed(&key)
            .unwrap()
            .der()
            .clone();
        Self { key, cert }
    }

    fn ecdsa_p256() -> Self {
        Self::new(KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap())
    }

    fn ecdsa_p384() -> Self {
        Self::new(KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).unwrap())
    }

    /// rcgen generates PKCS#8 v2 (RFC 5958) Ed25519 keys, which Botan cannot
    /// load, so let Botan generate a v1 key.
    fn ed25519() -> Self {
        Self::botan_generated("Ed25519", "")
    }

    /// rcgen's ring backend cannot generate RSA keys.
    fn rsa() -> Self {
        Self::botan_generated("RSA", "2048")
    }

    fn botan_generated(algo: &str, params: &str) -> Self {
        let mut rng = botan::RandomNumberGenerator::new().unwrap();
        let der = botan::Privkey::create(algo, params, &mut rng)
            .unwrap()
            .der_encode()
            .unwrap();
        Self::new(KeyPair::try_from(&PrivatePkcs8KeyDer::from(der)).unwrap())
    }

    fn key_der(&self) -> PrivateKeyDer<'static> {
        PrivatePkcs8KeyDer::from(self.key.serialize_der()).into()
    }

    fn roots(&self) -> Arc<RootCertStore> {
        let mut roots = RootCertStore::empty();
        roots.add(self.cert.clone()).unwrap();
        Arc::new(roots)
    }
}

/// Mutually authenticated configs: both sides present, and trust, `id`.
fn configs(
    client: CryptoProvider,
    server: CryptoProvider,
    version: &'static SupportedProtocolVersion,
    id: &Identity,
) -> (Arc<ClientConfig>, Arc<ServerConfig>) {
    let server = Arc::new(server);
    let verifier = WebPkiClientVerifier::builder_with_provider(id.roots(), server.clone())
        .build()
        .unwrap();
    let server = ServerConfig::builder_with_provider(server)
        .with_protocol_versions(&[version])
        .unwrap()
        .with_client_cert_verifier(verifier)
        .with_single_cert(vec![id.cert.clone()], id.key_der())
        .expect("server config");
    let client = ClientConfig::builder_with_provider(Arc::new(client))
        .with_protocol_versions(&[version])
        .unwrap()
        .with_root_certificates(id.roots())
        .with_client_auth_cert(vec![id.cert.clone()], id.key_der())
        .expect("client config");
    (Arc::new(client), Arc::new(server))
}

fn connect(
    client: &Arc<ClientConfig>,
    server: &Arc<ServerConfig>,
) -> (ClientConnection, ServerConnection) {
    let name = ServerName::try_from("localhost").unwrap();
    (
        ClientConnection::new(client.clone(), name).unwrap(),
        ServerConnection::new(server.clone()).unwrap(),
    )
}

/// Shuttle bytes between both ends, in memory, until neither has more to send.
fn pump(client: &mut ClientConnection, server: &mut ServerConnection) -> Result<(), Error> {
    while client.wants_write() || server.wants_write() {
        let mut buf = Vec::new();
        while client.wants_write() {
            client.write_tls(&mut buf).unwrap();
        }
        let mut rd = &buf[..];
        while !rd.is_empty() {
            server.read_tls(&mut rd).unwrap();
            server.process_new_packets()?;
        }

        let mut buf = Vec::new();
        while server.wants_write() {
            server.write_tls(&mut buf).unwrap();
        }
        let mut rd = &buf[..];
        while !rd.is_empty() {
            client.read_tls(&mut rd).unwrap();
            client.process_new_packets()?;
        }
    }
    Ok(())
}

/// Send several records of varying size in both directions and compare what
/// arrives.
fn exchange_data(client: &mut ClientConnection, server: &mut ServerConnection) {
    for len in [1, 1000, MAX_RECORD, MAX_RECORD] {
        let sent: Vec<u8> = (0..len).map(|i| (i % 251) as u8).collect();
        let mut received = vec![0u8; len];

        client.writer().write_all(&sent).unwrap();
        pump(client, server).unwrap();
        server.reader().read_exact(&mut received).unwrap();
        assert_eq!(received, sent);

        received.fill(0);
        server.writer().write_all(&sent).unwrap();
        pump(client, server).unwrap();
        client.reader().read_exact(&mut received).unwrap();
        assert_eq!(received, sent);
    }
}

/// The (client, server) provider pairings with Botan on at least one side.
fn pairings() -> [(&'static str, CryptoProvider, CryptoProvider); 3] {
    [
        ("botan client", provider(), ring_provider()),
        ("botan server", ring_provider(), provider()),
        ("botan both", provider(), provider()),
    ]
}

/// Every cipher suite with every key exchange group, in every pairing.
#[test]
fn all_suites_and_groups_interoperate() {
    let suites = [
        (&version::TLS13, CipherSuite::TLS13_AES_128_GCM_SHA256),
        (&version::TLS13, CipherSuite::TLS13_AES_256_GCM_SHA384),
        (
            &version::TLS12,
            CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
        ),
        (
            &version::TLS12,
            CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
        ),
    ];
    assert_eq!(provider().cipher_suites.len(), suites.len());

    let groups = [
        NamedGroup::X25519,
        NamedGroup::secp256r1,
        NamedGroup::secp384r1,
    ];
    assert_eq!(provider().kx_groups.len(), groups.len());

    let id = Identity::ecdsa_p256();
    for (version, suite) in suites {
        for group in groups {
            for (pairing, mut client, server) in pairings() {
                let case = format!("{pairing}, {suite:?}, {group:?}");
                client.cipher_suites.retain(|s| s.suite() == suite);
                client.kx_groups.retain(|g| g.name() == group);

                let (client, server) = configs(client, server, version, &id);
                let (mut client, mut server) = connect(&client, &server);
                pump(&mut client, &mut server).unwrap_or_else(|e| panic!("{case}: {e}"));

                assert!(
                    !client.is_handshaking() && !server.is_handshaking(),
                    "{case}"
                );
                assert_eq!(server.protocol_version(), Some(version.version), "{case}");
                assert_eq!(
                    server.negotiated_cipher_suite().map(|s| s.suite()),
                    Some(suite),
                    "{case}"
                );
                assert_eq!(
                    server.negotiated_key_exchange_group().map(|g| g.name()),
                    Some(group),
                    "{case}"
                );
                exchange_data(&mut client, &mut server);
            }
        }
    }
}

/// Every certificate key type, authenticating both the server and the client.
#[test]
fn all_certificate_types_authenticate() {
    let cases = [
        ("ECDSA P-256", Identity::ecdsa_p256(), true),
        ("ECDSA P-384", Identity::ecdsa_p384(), true),
        ("Ed25519", Identity::ed25519(), true),
        // There is no TLS 1.2 ECDHE_RSA suite in the provider
        ("RSA", Identity::rsa(), false),
    ];

    for (name, id, tls12) in &cases {
        for version in [&version::TLS13, &version::TLS12] {
            if version.version == ProtocolVersion::TLSv1_2 && !tls12 {
                continue;
            }
            for (pairing, client, server) in pairings() {
                let case = format!("{pairing}, {name}, {:?}", version.version);
                let (client, server) = configs(client, server, version, id);
                let (mut client, mut server) = connect(&client, &server);
                pump(&mut client, &mut server).unwrap_or_else(|e| panic!("{case}: {e}"));
                assert!(server.peer_certificates().is_some(), "{case}");
                exchange_data(&mut client, &mut server);
            }
        }
    }
}

#[test]
fn sessions_resume() {
    let id = Identity::ecdsa_p256();
    for version in [&version::TLS13, &version::TLS12] {
        for (pairing, client, server) in pairings() {
            let (client, server) = configs(client, server, version, &id);
            for resumed in [false, true] {
                let (mut client, mut server) = connect(&client, &server);
                pump(&mut client, &mut server).unwrap();
                // A full handshake may or may not involve a HelloRetryRequest,
                // depending on which groups rustls prefers.
                assert_eq!(
                    client.handshake_kind() == Some(HandshakeKind::Resumed),
                    resumed,
                    "{pairing}, {:?}",
                    version.version
                );
                exchange_data(&mut client, &mut server);
            }
        }
    }
}

#[test]
fn untrusted_server_certificate_is_rejected() {
    let trusted = Identity::ecdsa_p256();
    let (_, server) = configs(
        provider(),
        ring_provider(),
        &version::TLS13,
        &Identity::ecdsa_p256(),
    );
    let (client, _) = configs(provider(), ring_provider(), &version::TLS13, &trusted);
    let (mut client, mut server) = connect(&client, &server);
    assert!(matches!(
        pump(&mut client, &mut server),
        Err(Error::InvalidCertificate(_))
    ));
}

/// Signatures made by Botan verify under ring and vice versa, and neither the
/// message nor the signature can be altered.
#[test]
fn signatures_interoperate() {
    let cases: [(Identity, &[SignatureScheme]); 4] = [
        (
            Identity::ecdsa_p256(),
            &[SignatureScheme::ECDSA_NISTP256_SHA256],
        ),
        (
            Identity::ecdsa_p384(),
            &[SignatureScheme::ECDSA_NISTP384_SHA384],
        ),
        (Identity::ed25519(), &[SignatureScheme::ED25519]),
        (
            Identity::rsa(),
            &[
                SignatureScheme::RSA_PKCS1_SHA256,
                SignatureScheme::RSA_PKCS1_SHA384,
                SignatureScheme::RSA_PKCS1_SHA512,
                SignatureScheme::RSA_PSS_SHA256,
                SignatureScheme::RSA_PSS_SHA384,
                SignatureScheme::RSA_PSS_SHA512,
            ],
        ),
    ];
    let message = b"the quick brown fox jumps over the lazy dog";

    for (id, schemes) in &cases {
        for &scheme in *schemes {
            for (pairing, signing, verifying) in pairings() {
                let case = format!("{pairing}, {scheme:?}");
                let signature = signing
                    .key_provider
                    .load_private_key(id.key_der())
                    .unwrap()
                    .choose_scheme(&[scheme])
                    .unwrap_or_else(|| panic!("{case}: scheme not supported"))
                    .sign(message)
                    .unwrap();

                // A scheme maps to one algorithm per curve; any may accept.
                let algorithms = verifying
                    .signature_verification_algorithms
                    .mapping
                    .iter()
                    .find(|(s, _)| *s == scheme)
                    .unwrap_or_else(|| panic!("{case}: scheme not verifiable"))
                    .1;
                let verifies = |message: &[u8], signature: &[u8]| {
                    algorithms.iter().any(|alg| {
                        alg.verify_signature(id.key.public_key_raw(), message, signature)
                            .is_ok()
                    })
                };

                assert!(verifies(message, &signature), "{case}");
                assert!(!verifies(b"another message", &signature), "{case}");
                assert!(!verifies(message, &[]), "{case}");
                let mut tampered = signature.clone();
                *tampered.last_mut().unwrap() ^= 1;
                assert!(!verifies(message, &tampered), "{case}");
            }
        }
    }
}

/// Key shares of the right length that are not usable public keys.
#[test]
fn invalid_key_shares_are_rejected() {
    for group in provider().kx_groups {
        let len = group.start().unwrap().pub_key().len();
        let mut shares = vec![("all zero", vec![0u8; len])];
        if group.name() == NamedGroup::X25519 {
            // u = 1 has small order and yields the all-zero secret
            let mut one = vec![0u8; len];
            one[0] = 1;
            shares.push(("small order", one));
        } else {
            // Well-formed uncompressed point that is not on the curve
            let mut off_curve = vec![1u8; len];
            off_curve[0] = 4;
            shares.push(("off curve", off_curve));

            let mut tweaked = group.start().unwrap().pub_key().to_vec();
            *tweaked.last_mut().unwrap() ^= 1;
            shares.push(("off curve by one bit", tweaked));
        }

        for (what, share) in shares {
            let result = group.start().unwrap().complete(&share);
            assert!(
                matches!(
                    result,
                    Err(Error::PeerMisbehaved(PeerMisbehaved::InvalidKeyShare))
                ),
                "{:?} accepted a key share that is {what}",
                group.name()
            );
        }
    }
}
