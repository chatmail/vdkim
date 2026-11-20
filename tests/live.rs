pub mod common;

use n0_dns_resolver::DnsResolver;
use std::sync::Arc;
use viadkim::verifier::{Config, VerificationStatus};

// Note:
// If either the CI relay domain or DKIM key has changed,
// a new signed message will have to be generated (`messages/ci-chatmail.eml`).
// To use a real deltachat message, it's best to make a profile on ci-chatmail.testrun.org
// (or other ci relay, if it changes) and send a message to a profile on a relay we control.
// Then the eml can be captured e.g. using filtermail with TRACE log level.
// (The message cannot be extracted from dovecot, as at this point the DKIM signature would be stripped.)
/// Verify my signatures on a real message.
#[tokio::test]
#[ignore = "depends on live DNS records"]
async fn live_verify() {
    let _ = tracing_subscriber::fmt::try_init();

    let resolver = Arc::new(DnsResolver::system_with_fallback());

    let msg = include_str!("messages/ci-chatmail.eml");

    let (header, body) = msg.split_once("\r\n\r\n").unwrap();

    let headers = header.parse().unwrap();

    let config = Config {
        allow_expired: true,
        ..Default::default()
    };

    let sigs = viadkim::verify(&resolver, &headers, body.as_bytes(), &config).await;

    assert_eq!(sigs.len(), 1);

    for sig in sigs {
        assert_eq!(sig.status, VerificationStatus::Success);
    }
}
