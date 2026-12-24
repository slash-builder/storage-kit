//! The sealed-partition gate on the S3 and HTTP backends, with no network: a backend is built only from a
//! `ReplicationTarget`, which is refused for a plaintext partition that must be sealed; on a sealed partition `put` checks
//! the block before any request is made, and a presigned PUT is refused. A `put` that passes the check reaches the
//! transport and fails there (the endpoint is a closed local port), which tells a refused call from one that went through.
#![cfg(feature = "engine")]

use storage_kit::d1::PartitionTag;
#[cfg(any(feature = "http", feature = "s3"))]
use storage_kit::d1::{D1Block, KEpoch};
#[cfg(any(feature = "http", feature = "s3"))]
use storage_kit::AsyncImmutableStore;
use storage_kit::{
    EncryptionMode, PartitionId, PartitionKey, PartitionRecord, PartitionSpec, PartitionStore,
    ReplicationTarget, RetentionClass, StorageError, Subject, SubjectKind, FORMAT_VERSION,
};

fn tag(n: u8) -> PartitionTag {
    PartitionTag::from_bytes([n; 16])
}

fn record(id: PartitionId, mode: EncryptionMode) -> PartitionRecord {
    PartitionRecord {
        format_version: FORMAT_VERSION,
        partition_id: id.to_hex(),
        encryption_mode: mode,
        retention_class: RetentionClass::Standard,
        key: PartitionKey {
            current_epoch: 0,
            kek_ref: None,
            kek_scheme: None,
        },
        created_at: "2026-12-22T00:00:00Z".to_string(),
    }
}

fn subject(kind: SubjectKind, id: &str) -> Subject {
    Subject {
        kind,
        id: id.to_string(),
    }
}

#[cfg(any(feature = "http", feature = "s3"))]
fn block(id: PartitionId, plain: &[u8]) -> Vec<u8> {
    D1Block::seal(&id.as_tag(), 1, &KEpoch::generate().unwrap(), plain)
        .unwrap()
        .to_canonical_bytes()
}

#[test]
fn a_target_is_built_for_a_sealed_partition_and_for_a_services_plaintext_one_only() {
    let sealed_id = PartitionId::from_tag(&tag(1));
    let sealed = record(sealed_id, EncryptionMode::SealedRequired);
    let plain_id = PartitionId::for_service("svc");
    let plain = record(plain_id, EncryptionMode::Plaintext);
    // Sealed: whatever the subject, and with none stated.
    for s in [
        None,
        Some(subject(SubjectKind::Person, "acct")),
        Some(subject(SubjectKind::Household, "home")),
        Some(Subject::household_stewardship()),
        Some(subject(SubjectKind::Service, "svc")),
    ] {
        let t = ReplicationTarget::from_record(&sealed, s.as_ref()).unwrap();
        assert!(t.is_sealed());
        assert_eq!(t.partition_id(), sealed_id);
    }
    // Plaintext: a service's only; a person's, a household's, the stewardship partition and one with no stated subject are
    // refused before a backend exists.
    let t = ReplicationTarget::from_record(&plain, Some(&subject(SubjectKind::Service, "svc")))
        .unwrap();
    assert!(!t.is_sealed());
    assert_eq!(t.partition_id(), plain_id);
    for s in [
        None,
        Some(subject(SubjectKind::Person, "acct")),
        Some(subject(SubjectKind::Household, "home")),
        Some(Subject::household_stewardship()),
    ] {
        let err = ReplicationTarget::from_record(&plain, s.as_ref()).unwrap_err();
        assert!(
            matches!(err, StorageError::PlaintextRefused(_)),
            "{s:?}: {err}"
        );
    }
    // The subject is checked against the id: another partition's record cannot pass with a service's subject.
    let svc = subject(SubjectKind::Service, "svc");
    for id in [
        PartitionId::for_household("svc"),
        PartitionId::for_person("svc"),
        PartitionId::for_household("home"),
        PartitionId::for_service("another"),
        PartitionId::derive("household:stewardship"),
    ] {
        let err =
            ReplicationTarget::from_record(&record(id, EncryptionMode::Plaintext), Some(&svc))
                .unwrap_err();
        assert!(matches!(err, StorageError::PartitionBoundary(_)), "{err}");
    }
    // A subject with no id names no one: an empty service id is refused, though `derive("service:")` is a value.
    let empty = subject(SubjectKind::Service, "");
    let err = ReplicationTarget::from_record(
        &record(PartitionId::derive("service:"), EncryptionMode::Plaintext),
        Some(&empty),
    )
    .unwrap_err();
    assert!(matches!(err, StorageError::InvalidAddress(_)), "{err}");
    // So does an id of white space or with a control character.
    for id in [" ", "\t", "a\nb", "a\u{200b}b"] {
        let odd = subject(SubjectKind::Service, id);
        let err = ReplicationTarget::from_record(
            &record(
                PartitionId::derive(&format!("service:{id}")),
                EncryptionMode::Plaintext,
            ),
            Some(&odd),
        )
        .unwrap_err();
        assert!(
            matches!(err, StorageError::InvalidAddress(_)),
            "{id:?}: {err}"
        );
    }
    // A record this build cannot read, or whose id is not an id, is no target.
    let mut odd = sealed.clone();
    odd.format_version += 1;
    assert!(ReplicationTarget::from_record(&odd, None).is_err());
    let mut odd = sealed.clone();
    odd.partition_id = "not hex".into();
    assert!(ReplicationTarget::from_record(&odd, None).is_err());
    let mut odd = sealed;
    odd.key.kek_ref = Some("x".into());
    assert!(ReplicationTarget::from_record(&odd, None).is_err());
}

#[test]
fn the_target_of_a_stored_partition_follows_its_record_and_its_local_binding() {
    let dir = tempfile::tempdir().unwrap();
    let spec = |subject: Subject, mode| PartitionSpec {
        subject,
        retention_class: RetentionClass::Standard,
        encryption_mode: mode,
        label: None,
    };
    let sealed_id = PartitionId::from_tag(&tag(4));
    PartitionStore::create_sealed(
        dir.path(),
        &sealed_id.as_tag(),
        spec(
            subject(SubjectKind::Person, "acct"),
            EncryptionMode::SealedRequired,
        ),
    )
    .unwrap();
    assert!(PartitionStore::replication_target(dir.path(), sealed_id)
        .unwrap()
        .is_sealed());
    let svc = PartitionId::for_service("svc");
    PartitionStore::create(
        dir.path(),
        svc,
        spec(
            subject(SubjectKind::Service, "svc"),
            EncryptionMode::Plaintext,
        ),
    )
    .unwrap();
    assert!(!PartitionStore::replication_target(dir.path(), svc)
        .unwrap()
        .is_sealed());
    let home = PartitionId::for_household("home");
    PartitionStore::create(
        dir.path(),
        home,
        spec(
            subject(SubjectKind::Household, "home"),
            EncryptionMode::Plaintext,
        ),
    )
    .unwrap();
    assert!(matches!(
        PartitionStore::replication_target(dir.path(), home),
        Err(StorageError::PlaintextRefused(_))
    ));
    assert!(matches!(
        PartitionStore::replication_target(dir.path(), PartitionId::for_household("none")),
        Err(StorageError::PartitionNotProvisioned(_))
    ));
}

/// A port nothing listens on: a request that is made fails to connect.
#[cfg(feature = "http")]
fn closed_port() -> u16 {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.local_addr().unwrap().port()
}

#[cfg(feature = "http")]
mod http {
    use super::*;
    use storage_kit::HttpBackend;

    fn backend(target: &ReplicationTarget) -> HttpBackend {
        HttpBackend::new(format!("http://127.0.0.1:{}", closed_port()), target)
    }

    #[tokio::test]
    async fn put_on_a_sealed_partition_checks_the_block_before_any_request() {
        let id = PartitionId::from_tag(&tag(1));
        let target =
            ReplicationTarget::from_record(&record(id, EncryptionMode::SealedRequired), None)
                .unwrap();
        let b = backend(&target);
        assert_eq!(b.partition_id(), id);
        // Refused with no request: plaintext, and a block of another partition.
        assert!(matches!(
            b.put(b"plaintext").await,
            Err(StorageError::PlaintextRefused(_))
        ));
        assert!(matches!(
            b.put(&block(PartitionId::from_tag(&tag(2)), b"x")).await,
            Err(StorageError::PartitionBoundary(_))
        ));
        // A block of its own tag goes through the check and reaches the transport, where it fails to connect.
        assert!(matches!(
            b.put(&block(id, b"x")).await,
            Err(StorageError::Backend(_))
        ));
    }

    #[tokio::test]
    async fn put_on_a_services_plaintext_partition_is_not_gated() {
        let id = PartitionId::for_service("svc");
        let target = ReplicationTarget::from_record(
            &record(id, EncryptionMode::Plaintext),
            Some(&subject(SubjectKind::Service, "svc")),
        )
        .unwrap();
        assert!(matches!(
            backend(&target).put(b"ci cache").await,
            Err(StorageError::Backend(_))
        ));
    }

    /// A one-request server on a local port: it answers `404` and reports the request line it was sent.
    fn one_request_server() -> (u16, std::sync::mpsc::Receiver<String>) {
        use std::io::{BufRead, BufReader, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut line = String::new();
            reader.read_line(&mut line).unwrap();
            tx.send(line.trim_end().to_string()).unwrap();
            stream
                .write_all(
                    b"HTTP/1.1 404 Not Found\r\ncontent-length: 0\r\nconnection: close\r\n\r\n",
                )
                .unwrap();
        });
        (port, rx)
    }

    #[tokio::test]
    async fn an_object_lives_at_the_partition_id_and_the_hash() {
        let id = PartitionId::from_tag(&tag(1));
        let target =
            ReplicationTarget::from_record(&record(id, EncryptionMode::SealedRequired), None)
                .unwrap();
        let (port, request) = one_request_server();
        let b = HttpBackend::new(format!("http://127.0.0.1:{port}/base/"), &target);
        let hash = storage_kit::Hash::of(b"x");
        assert!(!b.has(&hash).await.unwrap());
        assert_eq!(
            request.recv().unwrap(),
            format!("HEAD /base/{}/{} HTTP/1.1", id.to_hex(), hash.to_hex())
        );
    }
}

#[cfg(feature = "s3")]
mod s3 {
    use super::*;
    use aws_sdk_s3::config::{BehaviorVersion, Credentials, Region};
    use std::time::Duration;
    use storage_kit::S3Backend;

    /// A client with no HTTP client, which is how this crate leaves it: the caller of `S3Backend::new` brings its own. A request
    /// is refused inside the SDK before it leaves the process, so it comes back as a `StorageError::Backend`; the tests below
    /// tell a refusal made by this crate (before any request) from that error.
    fn client() -> aws_sdk_s3::Client {
        let conf = aws_sdk_s3::Config::builder()
            .behavior_version(BehaviorVersion::latest())
            .region(Region::new("us-east-1"))
            .credentials_provider(Credentials::new("id", "secret", None, None, "test"))
            .endpoint_url("http://127.0.0.1:9")
            .force_path_style(true)
            .retry_config(aws_sdk_s3::config::retry::RetryConfig::disabled())
            .build();
        aws_sdk_s3::Client::from_conf(conf)
    }

    fn backend(target: &ReplicationTarget) -> S3Backend {
        S3Backend::new(client(), "bucket", "prefix", target)
    }

    #[tokio::test]
    async fn put_on_a_sealed_partition_checks_the_block_before_any_request() {
        let id = PartitionId::from_tag(&tag(1));
        let target =
            ReplicationTarget::from_record(&record(id, EncryptionMode::SealedRequired), None)
                .unwrap();
        let b = backend(&target);
        assert_eq!(b.partition_id(), id);
        assert!(matches!(
            b.put(b"plaintext").await,
            Err(StorageError::PlaintextRefused(_))
        ));
        assert!(matches!(
            b.put(&block(PartitionId::from_tag(&tag(2)), b"x")).await,
            Err(StorageError::PartitionBoundary(_))
        ));
        // Its own block passes the check and fails in the SDK (there is no HTTP client to send the request with).
        assert!(matches!(
            b.put(&block(id, b"x")).await,
            Err(StorageError::Backend(_))
        ));
    }

    #[tokio::test]
    async fn a_presigned_put_is_refused_on_a_sealed_partition_and_issued_otherwise() {
        let hash = storage_kit::Hash::of(b"x");
        let sealed = ReplicationTarget::from_record(
            &record(
                PartitionId::from_tag(&tag(1)),
                EncryptionMode::SealedRequired,
            ),
            None,
        )
        .unwrap();
        let err = backend(&sealed)
            .presigned_put_url(&hash, Duration::from_secs(60))
            .await
            .unwrap_err();
        assert!(matches!(err, StorageError::PlaintextRefused(_)), "{err}");
        // Reading is not a write: a presigned GET is issued for a sealed partition.
        let url = backend(&sealed)
            .presigned_get_url(&hash, Duration::from_secs(60))
            .await
            .unwrap();
        assert!(
            url.contains(&PartitionId::from_tag(&tag(1)).to_hex()),
            "{url}"
        );
        // A service's plaintext partition may be presigned for upload (a local computation, no request).
        let svc = ReplicationTarget::from_record(
            &record(PartitionId::for_service("svc"), EncryptionMode::Plaintext),
            Some(&subject(SubjectKind::Service, "svc")),
        )
        .unwrap();
        let url = backend(&svc)
            .presigned_put_url(&hash, Duration::from_secs(60))
            .await
            .unwrap();
        assert!(url.contains("X-Amz-Signature"), "{url}");
    }

    #[tokio::test]
    async fn put_on_a_services_plaintext_partition_is_not_gated() {
        let target = ReplicationTarget::from_record(
            &record(PartitionId::for_service("svc"), EncryptionMode::Plaintext),
            Some(&subject(SubjectKind::Service, "svc")),
        )
        .unwrap();
        assert!(matches!(
            backend(&target).put(b"ci cache").await,
            Err(StorageError::Backend(_))
        ));
    }
}
