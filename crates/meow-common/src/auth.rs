use ipnet::IpNet;
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;
use subtle::{Choice, ConstantTimeEq};

/// Credential store: username → plain-text password.
/// Matches upstream Go mihomo which stores credentials as plain text.
#[derive(Debug)]
pub struct Credentials {
    inner: HashMap<String, String>,
}

/// Constant-time comparison against a secret slice whose runtime depends only
/// on `secret.len()` (never short-circuiting when `provided.len()` differs).
fn ct_secret_eq(secret: &[u8], provided: &[u8]) -> Choice {
    let mut diff = 0u8;
    for (i, &sb) in secret.iter().enumerate() {
        let pb = provided.get(i).copied().unwrap_or(0);
        diff |= sb ^ pb;
    }
    diff.ct_eq(&0) & Choice::from(u8::from(secret.len() == provided.len()))
}

impl Credentials {
    pub fn new(inner: HashMap<String, String>) -> Self {
        Self { inner }
    }

    /// Constant-time credential verification across the full table so neither
    /// username existence nor password length short-circuits timing.
    pub fn verify(&self, username: &str, password: &str) -> bool {
        let mut matched = Choice::from(0u8);
        for (stored_user, stored_pass) in &self.inner {
            let user_ok = ct_secret_eq(stored_user.as_bytes(), username.as_bytes());
            let pass_ok = ct_secret_eq(stored_pass.as_bytes(), password.as_bytes());
            matched |= user_ok & pass_ok;
        }
        bool::from(matched)
    }

    pub fn is_empty(&self) -> bool {
        self.inner.is_empty()
    }
}

/// Authentication configuration built from config at load time.
#[derive(Debug)]
pub struct AuthConfig {
    pub credentials: Arc<Credentials>,
    /// Source IP ranges that bypass auth. Always includes 127.0.0.1/32 and ::1/128.
    pub skip_prefixes: Vec<IpNet>,
}

impl AuthConfig {
    pub fn new(credentials: Arc<Credentials>, skip_prefixes: Vec<IpNet>) -> Self {
        Self {
            credentials,
            skip_prefixes,
        }
    }

    pub fn should_skip(&self, src_ip: &IpAddr) -> bool {
        let ip = src_ip.to_canonical();
        self.skip_prefixes.iter().any(|net| net.contains(&ip))
    }
}

impl Default for AuthConfig {
    fn default() -> Self {
        Self::new(
            Arc::new(Credentials::new(HashMap::new())),
            vec!["127.0.0.1/32".parse().unwrap(), "::1/128".parse().unwrap()],
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn should_skip_canonicalizes_ipv4_mapped_ipv6() {
        let cfg = AuthConfig::default();
        let mapped_loopback: IpAddr = "::ffff:127.0.0.1".parse().unwrap();
        let mapped_remote: IpAddr = "::ffff:192.0.2.1".parse().unwrap();
        assert!(cfg.should_skip(&mapped_loopback));
        assert!(!cfg.should_skip(&mapped_remote));
    }

    #[test]
    fn credentials_verify_checks_exact_pairs_without_length_short_circuit() {
        let creds = Credentials::new(HashMap::from([
            ("alice".into(), "secret-123".into()),
            ("bob".into(), "pw".into()),
        ]));
        assert!(creds.verify("alice", "secret-123"));
        assert!(creds.verify("bob", "pw"));
        assert!(!creds.verify("alice", "secret-12"));
        assert!(!creds.verify("alice", "secret-1234"));
        assert!(!creds.verify("alice", "pw"));
        assert!(!creds.verify("charlie", "secret-123"));
        assert!(!Credentials::new(HashMap::new()).verify("alice", "secret-123"));
    }
}
