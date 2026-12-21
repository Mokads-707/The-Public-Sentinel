use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::plugins::api::PluginCapability;
use crate::plugins::sandbox::is_privileged;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PluginListing {
    pub id: String,
    pub name: String,
    pub version: String,
    pub description: String,
    pub publisher: String,
    pub capabilities: Vec<String>,

    pub sha256: String,

    pub signature_b64: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct MarketplaceIndex {
    pub listings: Vec<PluginListing>,
}

impl MarketplaceIndex {
    pub fn parse(json: &str) -> Result<Self, String> {
        serde_json::from_str(json).map_err(|e| format!("bad marketplace index: {e}"))
    }

    pub fn find(&self, id: &str) -> Option<&PluginListing> {
        self.listings.iter().find(|l| l.id == id)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CapabilityReview {
    pub ordinary: Vec<PluginCapability>,
    pub privileged: Vec<PluginCapability>,

    pub unknown: Vec<String>,
}

pub fn review(listing: &PluginListing) -> CapabilityReview {
    let mut ordinary = Vec::new();
    let mut privileged = Vec::new();
    let mut unknown = Vec::new();
    for s in &listing.capabilities {
        match PluginCapability::from_label(s) {
            Some(c) if is_privileged(c) => privileged.push(c),
            Some(c) => ordinary.push(c),
            None => unknown.push(s.clone()),
        }
    }
    CapabilityReview {
        ordinary,
        privileged,
        unknown,
    }
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(bytes);
    h.finalize().iter().map(|b| format!("{b:02x}")).collect()
}

pub fn verify_package(
    listing: &PluginListing,
    package: &[u8],
    publisher_key: &VerifyingKey,
) -> Result<(), String> {
    let actual = sha256_hex(package);
    if !actual.eq_ignore_ascii_case(&listing.sha256) {
        return Err("package digest does not match the listing (corrupted or swapped)".into());
    }

    let sig_bytes = base64_decode(&listing.signature_b64).ok_or("signature is not valid base64")?;
    let sig =
        Signature::from_slice(&sig_bytes).map_err(|_| "signature is malformed".to_string())?;
    publisher_key
        .verify(package, &sig)
        .map_err(|_| "package is not signed by the trusted publisher key".to_string())?;
    Ok(())
}

fn base64_decode(s: &str) -> Option<Vec<u8>> {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD
        .decode(s.trim())
        .ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine;
    use ed25519_dalek::{Signer, SigningKey};

    fn signing_key() -> SigningKey {
        SigningKey::from_bytes(&[7u8; 32])
    }

    fn listing_for(package: &[u8], sig_b64: &str, caps: &[&str]) -> PluginListing {
        PluginListing {
            id: "demo".into(),
            name: "Demo".into(),
            version: "1.0".into(),
            description: "d".into(),
            publisher: "acme".into(),
            capabilities: caps.iter().map(|s| s.to_string()).collect(),
            sha256: sha256_hex(package),
            signature_b64: sig_b64.into(),
        }
    }

    #[test]
    fn a_correctly_signed_package_verifies() {
        let sk = signing_key();
        let package = b"plugin-bytes-v1";
        let sig = sk.sign(package);
        let sig_b64 = base64::engine::general_purpose::STANDARD.encode(sig.to_bytes());
        let listing = listing_for(package, &sig_b64, &["Importer"]);
        assert!(verify_package(&listing, package, &sk.verifying_key()).is_ok());
    }

    #[test]
    fn a_tampered_package_is_rejected() {
        let sk = signing_key();
        let package = b"plugin-bytes-v1";
        let sig = sk.sign(package);
        let sig_b64 = base64::engine::general_purpose::STANDARD.encode(sig.to_bytes());
        let listing = listing_for(package, &sig_b64, &["Importer"]);

        assert!(verify_package(&listing, b"evil-bytes!!!!!", &sk.verifying_key()).is_err());
    }

    #[test]
    fn a_wrong_publisher_key_is_rejected() {
        let sk = signing_key();
        let package = b"plugin-bytes-v1";
        let sig = sk.sign(package);
        let sig_b64 = base64::engine::general_purpose::STANDARD.encode(sig.to_bytes());
        let listing = listing_for(package, &sig_b64, &["Importer"]);
        let attacker = SigningKey::from_bytes(&[9u8; 32]);
        assert!(verify_package(&listing, package, &attacker.verifying_key()).is_err());
    }

    #[test]
    fn a_digest_mismatch_is_rejected_before_signature() {
        let sk = signing_key();
        let package = b"plugin-bytes-v1";
        let sig = sk.sign(package);
        let sig_b64 = base64::engine::general_purpose::STANDARD.encode(sig.to_bytes());
        let mut listing = listing_for(package, &sig_b64, &["Importer"]);
        listing.sha256 = "deadbeef".into();
        assert!(verify_package(&listing, package, &sk.verifying_key()).is_err());
    }

    #[test]
    fn capability_review_calls_out_privileged_and_unknown() {
        let listing = listing_for(b"x", "", &["Importer", "OAuthSessionAccess", "TimeTravel"]);
        let r = review(&listing);
        assert_eq!(r.ordinary, vec![PluginCapability::Importer]);
        assert_eq!(r.privileged, vec![PluginCapability::OAuthSessionAccess]);
        assert_eq!(r.unknown, vec!["TimeTravel".to_string()]);
    }

    #[test]
    fn index_parses_and_finds_by_id() {
        let json = r#"{"listings":[{"id":"demo","name":"Demo","version":"1.0","description":"d","publisher":"acme","capabilities":["Importer"],"sha256":"ab","signature_b64":"c2ln"}]}"#;
        let idx = MarketplaceIndex::parse(json).unwrap();
        assert!(idx.find("demo").is_some());
        assert!(idx.find("nope").is_none());
    }
}
