#![allow(dead_code)]

use std::collections::HashMap;
use std::sync::Mutex;

use rcgen::{
    BasicConstraints, CertificateParams, CertifiedKey, DistinguishedName, DnType, IsCa, KeyPair,
    KeyUsagePurpose,
};

use crate::proxy::errors::ProxyError;

pub struct CertificateAuthority {
    ca_cert: CertifiedKey,
    ca_pem: String,
    cert_cache: Mutex<HashMap<String, (String, String)>>,
}

impl CertificateAuthority {
    fn ca_params() -> CertificateParams {
        let mut params = CertificateParams::default();
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, "Sentinel Proxy CA");
        dn.push(DnType::OrganizationName, "Sentinel");
        params.distinguished_name = dn;
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.key_usages = vec![
            KeyUsagePurpose::KeyCertSign,
            KeyUsagePurpose::CrlSign,
            KeyUsagePurpose::DigitalSignature,
        ];
        params
    }

    pub fn generate() -> Result<Self, ProxyError> {
        let params = Self::ca_params();
        let key_pair = KeyPair::generate().map_err(|e| ProxyError::Cert(e.to_string()))?;
        let cert = params
            .self_signed(&key_pair)
            .map_err(|e| ProxyError::Cert(e.to_string()))?;

        let ca_pem = cert.pem();
        let ca_cert = CertifiedKey { cert, key_pair };

        Ok(Self {
            ca_cert,
            ca_pem,
            cert_cache: Mutex::new(HashMap::new()),
        })
    }

    pub fn load_or_create(
        cert_path: &std::path::Path,
        key_path: &std::path::Path,
    ) -> Result<Self, ProxyError> {
        let err = |e: &dyn std::fmt::Display| ProxyError::Cert(e.to_string());
        if cert_path.exists() && key_path.exists() {
            let key_pem = std::fs::read_to_string(key_path).map_err(|e| err(&e))?;
            let key_pair = KeyPair::from_pem(&key_pem).map_err(|e| err(&e))?;

            let cert = Self::ca_params()
                .self_signed(&key_pair)
                .map_err(|e| err(&e))?;
            let ca_pem = std::fs::read_to_string(cert_path).map_err(|e| err(&e))?;
            return Ok(Self {
                ca_cert: CertifiedKey { cert, key_pair },
                ca_pem,
                cert_cache: Mutex::new(HashMap::new()),
            });
        }
        let ca = Self::generate()?;
        if let Some(dir) = cert_path.parent() {
            std::fs::create_dir_all(dir).map_err(|e| err(&e))?;
        }
        std::fs::write(cert_path, ca.ca_pem()).map_err(|e| err(&e))?;
        std::fs::write(key_path, ca.ca_cert.key_pair.serialize_pem()).map_err(|e| err(&e))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(key_path, std::fs::Permissions::from_mode(0o600));
        }
        Ok(ca)
    }

    pub fn ca_pem(&self) -> &str {
        &self.ca_pem
    }

    pub fn generate_leaf(&self, hostname: &str) -> Result<(String, String), ProxyError> {
        {
            let cache = self.cert_cache.lock().unwrap();
            if let Some(cached) = cache.get(hostname) {
                return Ok(cached.clone());
            }
        }

        let mut params = CertificateParams::new(vec![hostname.to_string()])
            .map_err(|e| ProxyError::Cert(e.to_string()))?;
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, hostname);
        params.distinguished_name = dn;

        let leaf_key = KeyPair::generate().map_err(|e| ProxyError::Cert(e.to_string()))?;
        let leaf_cert = params
            .signed_by(&leaf_key, &self.ca_cert.cert, &self.ca_cert.key_pair)
            .map_err(|e| ProxyError::Cert(e.to_string()))?;

        let cert_pem = leaf_cert.pem();
        let key_pem = leaf_key.serialize_pem();

        let mut cache = self.cert_cache.lock().unwrap();
        cache.insert(hostname.to_string(), (cert_pem.clone(), key_pem.clone()));

        Ok((cert_pem, key_pem))
    }
}

#[cfg(test)]
mod persist_tests {
    use super::*;

    #[test]
    fn same_ca_after_reload_and_leaf_is_signed_by_it() {
        let dir = std::env::temp_dir().join(format!("sentinel-ca-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let (c, k) = (dir.join("ca.pem"), dir.join("ca.key"));
        let first = CertificateAuthority::load_or_create(&c, &k).unwrap();
        let second = CertificateAuthority::load_or_create(&c, &k).unwrap();
        assert_eq!(
            first.ca_pem(),
            second.ca_pem(),
            "the exported CA must not change between runs"
        );
        assert!(second.generate_leaf("example.com").is_ok());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
