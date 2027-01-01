use std::collections::HashMap;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, OnceLock, RwLock};

use crate::anytls::HEADER_OVERHEAD_SIZE;

pub const CHECK_MARK: i32 = -1;

pub const DEFAULT_PADDING_SCHEME: &str = r#"stop=8
0=30-30
1=100-400
2=400-500,c,500-1000,c,500-1000,c,500-1000,c,500-1000
3=9-9,500-1000
4=500-1000
5=500-1000
6=500-1000
7=500-1000"#;

const MAX_PACKET_PADDING: usize = 1024 * 1024;
const MAX_SCHEME_BYTES: usize = u16::MAX as usize;

#[derive(Debug, Clone)]
enum PaddingSize {
    Check,
    Range(u16, u16),
}

#[derive(Debug, Clone)]
pub struct PaddingFactory {
    sizes: HashMap<u32, Vec<PaddingSize>>,
    raw_scheme: Vec<u8>,
    stop: u32,
    md5: String,
}

static DEFAULT_FACTORY: OnceLock<Arc<PaddingFactory>> = OnceLock::new();

struct SharedPaddingCell {
    factory: RwLock<Arc<PaddingFactory>>,
    stop: AtomicU32,
}

#[derive(Clone)]
pub struct SharedPaddingFactory(Arc<SharedPaddingCell>);

impl SharedPaddingFactory {
    pub fn stop(&self) -> u32 {
        self.0.stop.load(Ordering::Acquire)
    }

    pub fn load(&self) -> Arc<PaddingFactory> {
        Arc::clone(
            &self
                .0
                .factory
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        )
    }

    pub fn store(&self, factory: Arc<PaddingFactory>) {
        let stop = factory.stop();
        let mut guard = self
            .0
            .factory
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *guard = factory;
        self.0.stop.store(stop, Ordering::Release);
    }
}

fn parse_scheme(raw_scheme: &[u8]) -> Result<(u32, HashMap<u32, Vec<PaddingSize>>), String> {
    if raw_scheme.len() > MAX_SCHEME_BYTES {
        return Err(format!(
            "padding scheme exceeds {MAX_SCHEME_BYTES} bytes — it must fit one frame"
        ));
    }
    let text = String::from_utf8_lossy(raw_scheme);
    let mut entries: HashMap<&str, &str> = HashMap::new();
    let mut stop_raw: Option<&str> = None;
    for line in text.lines() {
        if let Some((key, value)) = line.split_once('=') {
            if key.trim() == "stop" {
                stop_raw = Some(value);
            }
            entries.insert(key, value);
        }
    }

    let stop = match stop_raw {
        Some(stop) => stop
            .trim()
            .parse::<u32>()
            .map_err(|_| "invalid 'stop' value".to_string())?,
        None => return Err("missing 'stop' in padding scheme".to_string()),
    };

    let mut sizes = HashMap::new();
    for (key, spec) in entries {
        let Ok(pkt) = key.parse::<u32>() else {
            continue;
        };
        let mut packet_sizes = Vec::new();
        let mut total = 0usize;
        for part in spec.split(',').map(str::trim) {
            if part == "c" {
                packet_sizes.push(PaddingSize::Check);
                continue;
            }
            let (min, max) = part
                .split_once('-')
                .ok_or_else(|| "invalid padding range".to_string())?;
            let parse_size = |value: &str| {
                value
                    .trim()
                    .parse::<u16>()
                    .ok()
                    .filter(|n| *n > 0)
                    .ok_or_else(|| "padding size must be between 1 and 65535".to_string())
            };
            let (a, b) = (parse_size(min)?, parse_size(max)?);
            let (lo, hi) = (a.min(b), a.max(b));
            total += usize::from(hi) + HEADER_OVERHEAD_SIZE;
            if total > MAX_PACKET_PADDING {
                return Err("padding for one packet exceeds 1 MiB".to_string());
            }
            packet_sizes.push(PaddingSize::Range(lo, hi));
        }
        sizes.insert(pkt, packet_sizes);
    }

    Ok((stop, sizes))
}

pub fn parse_and_validate_scheme(raw_scheme: &[u8]) -> Result<u32, String> {
    parse_scheme(raw_scheme).map(|(stop, _)| stop)
}

impl PaddingFactory {
    pub fn new(raw_scheme: &[u8]) -> Result<Self, String> {
        let (stop, sizes) = parse_scheme(raw_scheme)?;
        let md5 = crate::crypto::md5_hex(raw_scheme);
        Ok(Self {
            sizes,
            raw_scheme: raw_scheme.to_vec(),
            stop,
            md5,
        })
    }

    #[allow(
        clippy::should_implement_trait,
        reason = "returns a shared Arc<Self> singleton rather than a fresh owned Self"
    )]
    pub fn default() -> Arc<Self> {
        Arc::clone(DEFAULT_FACTORY.get_or_init(|| {
            Arc::new(
                Self::new(DEFAULT_PADDING_SCHEME.as_bytes())
                    .expect("default padding scheme is valid"),
            )
        }))
    }

    pub fn into_shared(self: Arc<Self>) -> SharedPaddingFactory {
        let stop = self.stop;
        SharedPaddingFactory(Arc::new(SharedPaddingCell {
            factory: RwLock::new(self),
            stop: AtomicU32::new(stop),
        }))
    }

    pub fn stop(&self) -> u32 {
        self.stop
    }

    pub fn md5(&self) -> &str {
        &self.md5
    }

    pub fn raw_scheme(&self) -> &[u8] {
        &self.raw_scheme
    }

    pub fn generate_record_payload_sizes(&self, pkt: u32) -> Vec<i32> {
        let Some(spec) = self.sizes.get(&pkt) else {
            return Vec::new();
        };
        spec.iter()
            .map(|size| match *size {
                PaddingSize::Check => CHECK_MARK,
                PaddingSize::Range(min, max) if min == max => i32::from(min),
                PaddingSize::Range(min, max) => i32::from(rand::random_range(min..=max)),
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_factory_and_md5() {
        let factory = PaddingFactory::default();
        assert_eq!(factory.stop(), 8);
        assert_eq!(factory.generate_record_payload_sizes(0), vec![30]);
        let s1 = factory.generate_record_payload_sizes(1);
        assert_eq!(s1.len(), 1);
        assert!((100..=400).contains(&s1[0]));
        let factory2 = PaddingFactory::new(DEFAULT_PADDING_SCHEME.as_bytes()).unwrap();
        assert_eq!(factory.md5(), factory2.md5());
    }

    #[test]
    fn validation_and_shared_updates() {
        let factory = PaddingFactory::new(b"stop=2\n0=65535-65535\n1=2-1,c,9-9").unwrap();
        assert_eq!(factory.generate_record_payload_sizes(0), vec![65535]);
        let sizes = factory.generate_record_payload_sizes(1);
        assert!((1..=2).contains(&sizes[0]));
        assert_eq!(&sizes[1..], &[CHECK_MARK, 9]);

        for bad in ["65536-65536", "0-30", "30", "x-30"] {
            let scheme = format!("stop=2\n1={bad}");
            assert!(PaddingFactory::new(scheme.as_bytes()).is_err());
        }

        let overs = ["65535-65535"; 17].join(",");
        assert!(PaddingFactory::new(format!("stop=2\n1={overs}").as_bytes()).is_err());

        let dup = PaddingFactory::new(b"stop=8\n stop = 12 \n0=30-30").unwrap();
        assert_eq!(dup.stop(), 12);

        let shared = PaddingFactory::default().into_shared();
        let updated = Arc::new(PaddingFactory::new(b"stop=3\n0=10-10").unwrap());
        shared.store(Arc::clone(&updated));
        assert_eq!(shared.stop(), 3);
        assert_eq!(shared.load().md5(), updated.md5());
    }
}
