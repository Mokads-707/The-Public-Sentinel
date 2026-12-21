use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};

const PREFIX: &str = "enc:v1:";

#[derive(Clone)]
pub struct HistoryCrypto {
    cipher: ChaCha20Poly1305,
}

impl HistoryCrypto {
    pub fn from_key(key: [u8; 32]) -> Self {
        Self {
            cipher: ChaCha20Poly1305::new(Key::from_slice(&key)),
        }
    }

    pub fn load_or_create(db_path: &std::path::Path) -> Option<Self> {
        let key_path = key_path_for(db_path);
        let key = match std::fs::read_to_string(&key_path) {
            Ok(hex) => decode_hex_32(hex.trim())?,
            Err(_) => {
                let mut key = [0u8; 32];
                rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut key);
                std::fs::write(&key_path, encode_hex(&key)).ok()?;
                restrict_permissions(&key_path);
                key
            }
        };
        Some(Self::from_key(key))
    }

    pub fn seal(&self, plaintext: &str) -> String {
        if plaintext.is_empty() {
            return String::new();
        }
        let mut nonce_bytes = [0u8; 12];
        rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut nonce_bytes);
        let nonce = Nonce::from_slice(&nonce_bytes);
        match self.cipher.encrypt(nonce, plaintext.as_bytes()) {
            Ok(ct) => {
                let mut blob = nonce_bytes.to_vec();
                blob.extend_from_slice(&ct);
                format!("{PREFIX}{}", base64_encode(&blob))
            }

            Err(_) => plaintext.to_string(),
        }
    }

    pub fn open(&self, stored: &str) -> String {
        let Some(b64) = stored.strip_prefix(PREFIX) else {
            return stored.to_string();
        };
        let Some(blob) = base64_decode(b64) else {
            return "[unreadable: not valid ciphertext]".to_string();
        };
        if blob.len() < 12 {
            return "[unreadable: truncated ciphertext]".to_string();
        }
        let (nonce_bytes, ct) = blob.split_at(12);
        match self.cipher.decrypt(Nonce::from_slice(nonce_bytes), ct) {
            Ok(pt) => String::from_utf8_lossy(&pt).into_owned(),
            Err(_) => "[unreadable: wrong key or tampered]".to_string(),
        }
    }
}

fn key_path_for(db_path: &std::path::Path) -> std::path::PathBuf {
    let mut p = db_path.as_os_str().to_os_string();
    p.push(".key");
    std::path::PathBuf::from(p)
}

#[cfg(unix)]
fn restrict_permissions(path: &std::path::Path) {
    use std::os::unix::fs::PermissionsExt;
    let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
}
#[cfg(not(unix))]
fn restrict_permissions(_path: &std::path::Path) {}

fn encode_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
fn decode_hex_32(s: &str) -> Option<[u8; 32]> {
    if s.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, chunk) in s.as_bytes().chunks(2).enumerate() {
        out[i] = u8::from_str_radix(std::str::from_utf8(chunk).ok()?, 16).ok()?;
    }
    Some(out)
}

fn base64_encode(bytes: &[u8]) -> String {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD.encode(bytes)
}
fn base64_decode(s: &str) -> Option<Vec<u8>> {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD.decode(s).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn crypto() -> HistoryCrypto {
        HistoryCrypto::from_key([7u8; 32])
    }

    #[test]
    fn round_trips_and_marks_encrypted() {
        let c = crypto();
        let secret = "Cookie: session=abc123; theme=dark";
        let sealed = c.seal(secret);
        assert!(sealed.starts_with(PREFIX));
        assert!(!sealed.contains("abc123"));
        assert_eq!(c.open(&sealed), secret);
    }

    #[test]
    fn empty_stays_empty() {
        assert_eq!(crypto().seal(""), "");
        assert_eq!(crypto().open(""), "");
    }

    #[test]
    fn legacy_plaintext_is_returned_unchanged() {
        assert_eq!(crypto().open("GET / HTTP/1.1"), "GET / HTTP/1.1");
    }

    #[test]
    fn a_different_key_cannot_read_it() {
        let sealed = crypto().seal("secret");
        let other = HistoryCrypto::from_key([9u8; 32]);
        assert!(other.open(&sealed).starts_with("[unreadable"));
    }

    #[test]
    fn two_encryptions_differ_but_both_decrypt() {
        let c = crypto();
        let a = c.seal("same");
        let b = c.seal("same");
        assert_ne!(a, b, "nonce reuse would make them equal");
        assert_eq!(c.open(&a), "same");
        assert_eq!(c.open(&b), "same");
    }

    #[test]
    fn key_file_is_created_and_reused() {
        let dir = std::env::temp_dir().join(format!("sentinel-key-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let db = dir.join("sentinel.db");
        let c1 = HistoryCrypto::load_or_create(&db).unwrap();
        let sealed = c1.seal("secret");

        let c2 = HistoryCrypto::load_or_create(&db).unwrap();
        assert_eq!(c2.open(&sealed), "secret");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
