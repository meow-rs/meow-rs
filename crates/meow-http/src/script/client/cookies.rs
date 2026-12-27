use http::{header, HeaderMap, HeaderValue};
use parking_lot::Mutex;
use std::collections::HashSet;
use std::time::{Duration, SystemTime};
use url::{Origin, Url};

const MAX_COOKIES: usize = 64;

#[derive(Default)]
pub(in crate::script) struct Jar(Mutex<Vec<Cookie>>);

struct Cookie {
    origin: Origin,
    policy: String,
    path: String,
    name: String,
    value: String,
    expires: Option<SystemTime>,
}

impl Cookie {
    fn parse(policy: &str, url: &Url, text: &str) -> Option<Self> {
        if text.len() > 4096 {
            return None;
        }
        let mut parts = text.split(';');
        let (name, value) = parts.next()?.trim().split_once('=')?;
        let name = name.trim();
        name.parse::<header::HeaderName>().ok()?;
        let mut path = None;
        let mut expires = None;
        let mut age = None;
        let mut secure = false;
        let mut domain = false;
        for attr in parts {
            let (key, value) = attr.trim().split_once('=').unwrap_or((attr.trim(), ""));
            let value = value.trim();
            match key.trim().to_ascii_lowercase().as_str() {
                "domain" => {
                    // A parent domain is valid at the issuing host. Storage
                    // stays keyed to the exact origin, including the port.
                    let scope = value
                        .strip_prefix('.')
                        .unwrap_or(value)
                        .to_ascii_lowercase();
                    let parent = url
                        .domain()
                        .and_then(|host| host.strip_suffix(&scope))
                        .is_some_and(|prefix| prefix.ends_with('.'));
                    if scope.is_empty()
                        || scope.starts_with('.')
                        || !(url.host_str()? == scope || parent)
                    {
                        return None;
                    }
                    domain = true;
                }
                "secure" => secure = true,
                "path" if value.starts_with('/') => path = Some(value),
                "max-age" => age = value.parse::<i64>().ok(),
                "expires" => {
                    // Some servers combine a four-digit year with the older
                    // hyphenated day-month-year form.
                    expires = httpdate::parse_http_date(value)
                        .or_else(|_| httpdate::parse_http_date(&value.replace('-', " ")))
                        .ok();
                }
                _ => {}
            }
        }
        if secure && url.scheme() != "https"
            || name.starts_with("__Secure-") && !secure
            || name.starts_with("__Host-") && (!secure || domain || path != Some("/"))
        {
            return None;
        }
        if let Some(age) = age {
            expires = SystemTime::now().checked_add(Duration::from_secs(age.max(0) as u64));
        }
        let default_path = url.path().rsplit_once('/')?.0;
        let path = path.unwrap_or(if default_path.is_empty() {
            "/"
        } else {
            default_path
        });
        if path.len() > 4096 {
            return None;
        }
        Some(Self {
            origin: url.origin(),
            policy: policy.to_owned(),
            path: path.to_owned(),
            name: name.to_owned(),
            value: value.trim().to_owned(),
            expires,
        })
    }

    fn live(&self) -> bool {
        self.expires.is_none_or(|until| until > SystemTime::now())
    }
}

impl Jar {
    pub(super) fn store(&self, policy: &str, url: &Url, headers: &HeaderMap) {
        let mut jar = self.0.lock();
        for field in headers.get_all(header::SET_COOKIE) {
            let Some(cookie) = field
                .to_str()
                .ok()
                .and_then(|text| Cookie::parse(policy, url, text))
            else {
                continue;
            };
            jar.retain(|entry| {
                entry.live()
                    && !(entry.origin == cookie.origin
                        && entry.policy == policy
                        && entry.name == cookie.name
                        && entry.path == cookie.path)
            });
            if cookie.live() {
                if jar.len() >= MAX_COOKIES {
                    jar.remove(0);
                }
                jar.push(cookie);
            }
        }
    }

    pub(super) fn apply(&self, policy: &str, url: &Url, fields: &mut HeaderMap) {
        let origin = url.origin();
        let jar = self.0.lock();
        let mut entries = jar
            .iter()
            .filter(|entry| {
                entry.origin == origin
                    && entry.policy == policy
                    && entry.live()
                    && url.path().strip_prefix(&entry.path).is_some_and(|rest| {
                        rest.is_empty() || rest.starts_with('/') || entry.path.ends_with('/')
                    })
            })
            .collect::<Vec<_>>();
        if entries.is_empty() {
            return;
        }
        entries.sort_by_key(|entry| std::cmp::Reverse(entry.path.len()));
        let mut explicit = HashSet::new();
        let mut values = Vec::new();
        for field in fields.get_all(header::COOKIE) {
            let Ok(value) = field.to_str() else { return };
            for pair in value.split(';') {
                if let Some((name, _)) = pair.split_once('=') {
                    explicit.insert(name.trim());
                }
            }
            if !value.is_empty() {
                values.push(value.to_owned());
            }
        }
        for cookie in entries {
            if !explicit.contains(cookie.name.as_str()) {
                values.push(format!("{}={}", cookie.name, cookie.value));
            }
        }
        if let Ok(value) = HeaderValue::from_str(&values.join("; ")) {
            fields.insert(header::COOKIE, value);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    impl Jar {
        fn header(&self, policy: &str, url: &Url) -> Option<HeaderValue> {
            let mut fields = HeaderMap::new();
            self.apply(policy, url, &mut fields);
            fields.remove(header::COOKIE)
        }
    }

    #[test]
    fn parent_domains_are_accepted_but_cookies_stay_on_the_original_origin() {
        let jar = Jar::default();
        let url = Url::parse("https://www.example.test/login").unwrap();
        let mut fields = HeaderMap::new();
        for text in [
            "sid=yes; Domain=.EXAMPLE.test; Path=/",
            "invalid=1; Domain=ample.test",
            "invalid=2; Domain=..example.test",
            "__Host-invalid=3; Domain=example.test; Secure; Path=/",
        ] {
            fields.append(header::SET_COOKIE, HeaderValue::from_static(text));
        }
        jar.store("DIRECT", &url, &fields);
        assert_eq!(jar.header("DIRECT", &url).unwrap(), "sid=yes");
        assert!(jar
            .header("DIRECT", &url.join("//other.example.test/").unwrap())
            .is_none());
        let ip = Url::parse("https://127.0.0.1/").unwrap();
        assert!(Cookie::parse("DIRECT", &ip, "sid=1; Domain=0.0.1").is_none());
    }

    #[test]
    fn hyphenated_expires_deletes_a_cookie() {
        let jar = Jar::default();
        let url = Url::parse("https://example.test/").unwrap();
        let mut fields = HeaderMap::new();
        fields.append(header::SET_COOKIE, HeaderValue::from_static("sid=live"));
        fields.append(
            header::SET_COOKIE,
            HeaderValue::from_static("sid=; Expires=Thu, 01-Jan-1970 00:00:00 GMT; Path=/"),
        );
        jar.store("DIRECT", &url, &fields);
        assert!(jar.header("DIRECT", &url).is_none());
    }

    #[test]
    fn cookies_observe_scope_expiration_and_replacement() {
        let jar = Jar::default();
        let url = Url::parse("https://example.test/shop/item").unwrap();
        let mut fields = HeaderMap::new();
        for text in [
            "root=ok; Secure; Path=/",
            "sid=old",
            "sid=new",
            "sibling=secret; Domain=other.test",
            "expired=yes; Expires=Sun, 06 Nov 1994 08:49:37 GMT",
        ] {
            fields.append(header::SET_COOKIE, HeaderValue::from_static(text));
        }
        jar.store("DIRECT", &url, &fields);
        assert_eq!(jar.header("DIRECT", &url).unwrap(), "sid=new; root=ok");
        assert_eq!(
            jar.header("DIRECT", &url.join("/shopping").unwrap())
                .unwrap(),
            "root=ok"
        );
        assert!(jar.header("other", &url).is_none());
        assert!(jar
            .header("DIRECT", &url.join("//example.test:8080/shop").unwrap())
            .is_none());
        fields.clear();
        fields.insert(
            header::SET_COOKIE,
            HeaderValue::from_static("sid=gone; Max-Age=0"),
        );
        jar.store("DIRECT", &url, &fields);
        assert_eq!(jar.header("DIRECT", &url).unwrap(), "root=ok");
    }
}
