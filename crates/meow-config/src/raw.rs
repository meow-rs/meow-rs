use indexmap::IndexMap;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};

/// A `header:` map value: mihomo's `map[string][]string` list form, or the
/// single-string form meow-rs historically accepted. A list sends one field
/// line per value (RFC 9110 §5.2); both forms are kept so existing
/// string-form configs keep loading while mihomo configs parse as-is.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
#[serde(untagged)]
pub enum StringOrList {
    Single(String),
    List(Vec<String>),
}

/// Flatten a raw `header:` map into `(name, value)` pairs. Multi-value
/// entries become one pair per value; pairs are sorted by name to match Go
/// `net/http`'s on-wire header ordering (mihomo parity).
pub(crate) fn flatten_header_map(map: &HashMap<String, StringOrList>) -> Vec<(String, String)> {
    let mut pairs: Vec<(String, String)> = Vec::with_capacity(map.len());
    for (name, value) in map {
        match value {
            StringOrList::Single(s) => pairs.push((name.clone(), s.clone())),
            StringOrList::List(vs) => {
                pairs.extend(vs.iter().map(|s| (name.clone(), s.clone())));
            }
        }
    }
    // Stable sort: same-name entries keep their declared value order (Go's
    // net/http preserves per-name value order; an unstable sort doesn't
    // contractually).
    pairs.sort_by(|a, b| a.0.cmp(&b.0));
    pairs
}

/// `users:` on a `listeners:` entry — one key, two shapes. `type: anytls`
/// carries a YAML mapping of username → password; `type: vless` carries a
/// sequence of `{username, uuid, flow}` entries (mihomo's `VlessOption`
/// users list). The raw layer captures EITHER shape without judging it —
/// which shape is legal, and every content rule, is the typed builder's
/// call (`build_anytls_listener_spec` / `build_vless_listener_spec`).
///
/// The mapping arm decodes into ORDERED pairs exactly like the pre-vless
/// schema did: collecting pairs instead of a map keeps duplicate YAML keys
/// visible (a map silently collapses last-wins), and non-string keys or
/// passwords hard-error on the spot — the AnyTLS parse contract is
/// unchanged. List elements are captured as values through the
/// [`UnknownYamlValue`] visitor (scalar keys stringify rather than fail)
/// so a misplaced or malformed list never kills the whole document at
/// parse time; the vless builder rejects every non-mapping element with
/// the listener name in scope.
#[derive(Debug, Clone, PartialEq)]
pub enum RawListenerUsers {
    /// `type: anytls` shape — ordered `(username, password)` string pairs.
    Mapping(Vec<(String, String)>),
    /// `type: vless` shape — the user entries, captured unparsed.
    List(Vec<serde_json::Value>),
}

impl<'de> Deserialize<'de> for RawListenerUsers {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        use serde::de::{self, MapAccess, SeqAccess, Visitor};
        use std::fmt;

        struct Users;
        impl<'de> Visitor<'de> for Users {
            type Value = RawListenerUsers;

            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                f.write_str(
                    "a mapping of string usernames to string passwords (`type: anytls`) \
                     or a list of user entries (`type: vless`)",
                )
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut v = Vec::new();
                // Keys and values are read as `Value` first: YAML happily
                // coerces `123: x` or `~: x` scalars; the anytls user table
                // is string→string, so a non-string key or password is a
                // hard error, never a coercion.
                while let Some(key) = map.next_key::<serde_json::Value>()? {
                    let serde_json::Value::String(user) = key else {
                        return Err(de::Error::custom("users: username must be a string"));
                    };
                    let value = map.next_value::<serde_json::Value>()?;
                    let serde_json::Value::String(password) = value else {
                        return Err(de::Error::custom(format!(
                            "users: password for '{user}' must be a string"
                        )));
                    };
                    v.push((user, password));
                }
                Ok(RawListenerUsers::Mapping(v))
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                let mut v = Vec::new();
                while let Some(element) = seq.next_element::<UnknownYamlValue>()? {
                    v.push(element.0);
                }
                Ok(RawListenerUsers::List(v))
            }
        }

        deserializer.deserialize_any(Users)
    }
}

/// Serialize `users` back in the shape it was read: the anytls mapping as
/// a mapping (`Vec<(String, String)>`'s derived form would be a *sequence*
/// of pairs, which the mapping reader refuses), the vless list as a
/// sequence. Persisted configs (PUT /configs) must round-trip (F03).
impl Serialize for RawListenerUsers {
    fn serialize<S>(&self, s: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        match self {
            Self::Mapping(pairs) => {
                use serde::ser::SerializeMap;
                let mut map = s.serialize_map(Some(pairs.len()))?;
                for (user, password) in pairs {
                    map.serialize_entry(user, password)?;
                }
                map.end()
            }
            Self::List(elements) => {
                use serde::ser::SerializeSeq;
                let mut seq = s.serialize_seq(Some(elements.len()))?;
                for element in elements {
                    seq.serialize_element(element)?;
                }
                seq.end()
            }
        }
    }
}

fn deserialize_string_or_seq<'de, D>(deserializer: D) -> Result<Option<Vec<String>>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    use serde::de::{self, SeqAccess, Visitor};
    use std::fmt;

    struct StringOrSeq;

    impl<'de> Visitor<'de> for StringOrSeq {
        type Value = Option<Vec<String>>;

        fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
            f.write_str("a string or list of strings")
        }

        fn visit_none<E: de::Error>(self) -> Result<Self::Value, E> {
            Ok(None)
        }

        fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
            Ok(None)
        }

        fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
            Ok(Some(vec![v.to_owned()]))
        }

        fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
            let mut v = Vec::new();
            while let Some(s) = seq.next_element::<String>()? {
                v.push(s);
            }
            Ok(Some(v))
        }
    }

    deserializer.deserialize_any(StringOrSeq)
}

/// `lan-allowed-ips`/`lan-disallowed-ips`: a list of CIDR strings, and
/// nothing else. Absence (`#[serde(default)]` → `None`) is the
/// allow-all/empty-deny default; explicit `null` or a non-list value is
/// a hard parse error — silently mapping a malformed allow policy to
/// the allow-all default would widen the ACL beyond what the operator
/// wrote, while `Some([])` must stay distinguishable ("admit nobody").
fn deserialize_lan_acl<'de, D>(deserializer: D) -> Result<Option<Vec<String>>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    use serde::de::{self, Visitor};
    use std::fmt;

    struct LanAclList;

    impl<'de> Visitor<'de> for LanAclList {
        type Value = Option<Vec<String>>;

        fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
            f.write_str("a list of CIDR strings")
        }

        fn visit_none<E: de::Error>(self) -> Result<Self::Value, E> {
            Err(E::custom(
                "lan-*-ips must be a list of CIDRs, not null; remove the key or supply []",
            ))
        }

        fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
            self.visit_none()
        }

        fn visit_some<D2: serde::Deserializer<'de>>(self, d: D2) -> Result<Self::Value, D2::Error> {
            Vec::<String>::deserialize(d).map(Some)
        }
    }

    deserializer.deserialize_option(LanAclList)
}

fn deserialize_sniffer<'de, D>(deserializer: D) -> Result<Option<RawSniffer>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Ok(Some(
        Option::<RawSniffer>::deserialize(deserializer)?.unwrap_or_default(),
    ))
}

/// `expected-status` accepts either a bare integer (`204`) or a string
/// (`"204"`, `"200-299"`, `"200,204"`). The docs and upstream mihomo both
/// allow the unquoted integer form; normalize it to the string form the
/// health-check range parser consumes (issue #390).
fn deserialize_status_or_int<'de, D>(deserializer: D) -> Result<Option<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    use serde::de::{self, Visitor};
    use std::fmt;

    struct StatusOrInt;

    impl Visitor<'_> for StatusOrInt {
        type Value = Option<String>;

        fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
            f.write_str("an HTTP status code (integer) or status-range string")
        }

        fn visit_none<E: de::Error>(self) -> Result<Self::Value, E> {
            Ok(None)
        }

        fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
            Ok(None)
        }

        fn visit_u64<E: de::Error>(self, v: u64) -> Result<Self::Value, E> {
            Ok(Some(v.to_string()))
        }

        fn visit_i64<E: de::Error>(self, v: i64) -> Result<Self::Value, E> {
            Ok(Some(v.to_string()))
        }

        fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
            Ok(Some(v.to_owned()))
        }
    }

    deserializer.deserialize_any(StatusOrInt)
}

/// Element of a `#[serde(flatten)] extra` map: a `serde_json::Value`
/// whose nested map keys need not be strings.
///
/// serde's flatten capture buffers an unknown key's subtree through
/// `deserialize_any`, so a nested mapping's keys arrive *typed* —
/// `x: {123: a}` hands the inner map a `u64` key where `Value`'s own
/// visitor demands a string and used to fail the whole config load (the
/// subtree previously dropped via `IgnoredAny`, so it loaded). Scalar
/// keys stringify instead (`123` → `"123"`, `true` → `"true"`); null and
/// container keys keep erroring, as a `String`-keyed map did.
#[derive(Serialize, Debug, Clone, PartialEq)]
#[serde(transparent)]
pub struct UnknownYamlValue(pub serde_json::Value);

impl<'de> Deserialize<'de> for UnknownYamlValue {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        deserializer
            .deserialize_any(UnknownValueVisitor::<false>)
            .map(Self)
    }
}

/// Captured YAML for listener fields whose schema has no floating-point
/// value. JSON cannot represent `.nan`/`.inf`, so accepting them through
/// [`UnknownYamlValue`] would rewrite them to null and make malformed
/// numeric fields indistinguishable from an explicit null default.
#[derive(Serialize, Debug, Clone, PartialEq)]
#[serde(transparent)]
pub struct FiniteYamlValue(pub serde_json::Value);

impl<'de> Deserialize<'de> for FiniteYamlValue {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        deserializer
            .deserialize_any(UnknownValueVisitor::<true>)
            .map(Self)
    }
}

struct CapturedYamlValue<const REJECT_NONFINITE: bool>(serde_json::Value);

impl<'de, const REJECT_NONFINITE: bool> Deserialize<'de> for CapturedYamlValue<REJECT_NONFINITE> {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        deserializer
            .deserialize_any(UnknownValueVisitor::<REJECT_NONFINITE>)
            .map(Self)
    }
}

struct UnknownValueVisitor<const REJECT_NONFINITE: bool>;

// Scalar visits mirror `serde_json::Value`'s own visitor so a captured
// subtree keeps identical values — ints narrow through `Number`. The
// strict mode rejects non-finite floats instead of lossily reading them
// as `Null`.
impl<'de, const REJECT_NONFINITE: bool> serde::de::Visitor<'de>
    for UnknownValueVisitor<REJECT_NONFINITE>
{
    type Value = serde_json::Value;

    fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str("any valid YAML value")
    }

    fn visit_bool<E: serde::de::Error>(self, v: bool) -> Result<Self::Value, E> {
        Ok(serde_json::Value::Bool(v))
    }

    fn visit_i64<E: serde::de::Error>(self, v: i64) -> Result<Self::Value, E> {
        Ok(serde_json::Value::from(v))
    }

    fn visit_i128<E: serde::de::Error>(self, v: i128) -> Result<Self::Value, E> {
        serde_json::Number::deserialize(serde::de::value::I128Deserializer::new(v))
            .map(serde_json::Value::Number)
    }

    fn visit_u64<E: serde::de::Error>(self, v: u64) -> Result<Self::Value, E> {
        Ok(serde_json::Value::from(v))
    }

    fn visit_u128<E: serde::de::Error>(self, v: u128) -> Result<Self::Value, E> {
        serde_json::Number::deserialize(serde::de::value::U128Deserializer::new(v))
            .map(serde_json::Value::Number)
    }

    fn visit_f64<E: serde::de::Error>(self, v: f64) -> Result<Self::Value, E> {
        if REJECT_NONFINITE && !v.is_finite() {
            return Err(E::custom(
                "non-finite YAML number (.nan/.inf) is not valid here",
            ));
        }
        Ok(serde_json::Number::from_f64(v)
            .map_or(serde_json::Value::Null, serde_json::Value::Number))
    }

    fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<Self::Value, E> {
        Ok(serde_json::Value::String(v.to_owned()))
    }

    fn visit_string<E: serde::de::Error>(self, v: String) -> Result<Self::Value, E> {
        Ok(serde_json::Value::String(v))
    }

    fn visit_none<E: serde::de::Error>(self) -> Result<Self::Value, E> {
        Ok(serde_json::Value::Null)
    }

    fn visit_unit<E: serde::de::Error>(self) -> Result<Self::Value, E> {
        Ok(serde_json::Value::Null)
    }

    fn visit_some<D: serde::Deserializer<'de>>(self, d: D) -> Result<Self::Value, D::Error> {
        CapturedYamlValue::<REJECT_NONFINITE>::deserialize(d).map(|w| w.0)
    }

    fn visit_newtype_struct<D: serde::Deserializer<'de>>(
        self,
        d: D,
    ) -> Result<Self::Value, D::Error> {
        CapturedYamlValue::<REJECT_NONFINITE>::deserialize(d).map(|w| w.0)
    }

    fn visit_seq<A: serde::de::SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
        let mut items = Vec::new();
        while let Some(v) = seq.next_element::<CapturedYamlValue<REJECT_NONFINITE>>()? {
            items.push(v.0);
        }
        Ok(serde_json::Value::Array(items))
    }

    fn visit_map<A: serde::de::MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        let mut out = serde_json::Map::new();
        while let Some(k) = map.next_key::<ScalarKey>()? {
            out.insert(
                k.0,
                map.next_value::<CapturedYamlValue<REJECT_NONFINITE>>()?.0,
            );
        }
        Ok(serde_json::Value::Object(out))
    }
}

/// A nested map key inside an unknown-key subtree — see
/// [`UnknownYamlValue`]. Only the *nested* keys need this: the `extra`
/// map's own keys are struct-adjacent names that arrive through
/// `deserialize_identifier`, which yields source-spelling strings.
struct ScalarKey(String);

impl<'de> Deserialize<'de> for ScalarKey {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        deserializer.deserialize_any(ScalarKeyVisitor).map(Self)
    }
}

struct ScalarKeyVisitor;

impl<'de> serde::de::Visitor<'de> for ScalarKeyVisitor {
    type Value = String;

    fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str("a scalar mapping key")
    }

    fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<Self::Value, E> {
        Ok(v.to_owned())
    }

    fn visit_string<E: serde::de::Error>(self, v: String) -> Result<Self::Value, E> {
        Ok(v)
    }

    fn visit_bool<E: serde::de::Error>(self, v: bool) -> Result<Self::Value, E> {
        Ok(v.to_string())
    }

    fn visit_i64<E: serde::de::Error>(self, v: i64) -> Result<Self::Value, E> {
        Ok(v.to_string())
    }

    fn visit_i128<E: serde::de::Error>(self, v: i128) -> Result<Self::Value, E> {
        Ok(v.to_string())
    }

    fn visit_u64<E: serde::de::Error>(self, v: u64) -> Result<Self::Value, E> {
        Ok(v.to_string())
    }

    fn visit_u128<E: serde::de::Error>(self, v: u128) -> Result<Self::Value, E> {
        Ok(v.to_string())
    }

    fn visit_f64<E: serde::de::Error>(self, v: f64) -> Result<Self::Value, E> {
        Ok(v.to_string())
    }

    fn visit_char<E: serde::de::Error>(self, v: char) -> Result<Self::Value, E> {
        Ok(v.to_string())
    }

    fn visit_none<E: serde::de::Error>(self) -> Result<Self::Value, E> {
        Err(E::custom("null mapping key"))
    }

    fn visit_unit<E: serde::de::Error>(self) -> Result<Self::Value, E> {
        Err(E::custom("null mapping key"))
    }

    fn visit_seq<A: serde::de::SeqAccess<'de>>(self, _seq: A) -> Result<Self::Value, A::Error> {
        Err(<A::Error as serde::de::Error>::custom(
            "non-scalar mapping key",
        ))
    }

    fn visit_map<A: serde::de::MapAccess<'de>>(self, _map: A) -> Result<Self::Value, A::Error> {
        Err(<A::Error as serde::de::Error>::custom(
            "non-scalar mapping key",
        ))
    }
}

/// Weak YAML→string coercion, matching mihomo's Go decoder (issue #974):
/// a scalar — string verbatim, number rendered, boolean `"true"`/`"false"`
/// — coerces into a string field (`external-controller-tls: 5` parses as
/// `"5"`); a sequence or mapping is a hard decode error. `null`/absent
/// stays `None`.
fn deserialize_weak_string<'de, D>(deserializer: D) -> Result<Option<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    use serde::de::{self, Visitor};
    use std::fmt;

    struct WeakString;

    impl<'de> Visitor<'de> for WeakString {
        type Value = Option<String>;

        fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
            f.write_str("a scalar (string, number or boolean)")
        }

        fn visit_none<E: de::Error>(self) -> Result<Self::Value, E> {
            Ok(None)
        }

        fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
            Ok(None)
        }

        fn visit_some<D2: serde::Deserializer<'de>>(self, d: D2) -> Result<Self::Value, D2::Error> {
            d.deserialize_any(self)
        }

        fn visit_bool<E: de::Error>(self, v: bool) -> Result<Self::Value, E> {
            Ok(Some(v.to_string()))
        }

        fn visit_i64<E: de::Error>(self, v: i64) -> Result<Self::Value, E> {
            Ok(Some(v.to_string()))
        }

        fn visit_i128<E: de::Error>(self, v: i128) -> Result<Self::Value, E> {
            Ok(Some(v.to_string()))
        }

        fn visit_u64<E: de::Error>(self, v: u64) -> Result<Self::Value, E> {
            Ok(Some(v.to_string()))
        }

        fn visit_u128<E: de::Error>(self, v: u128) -> Result<Self::Value, E> {
            Ok(Some(v.to_string()))
        }

        fn visit_f64<E: de::Error>(self, v: f64) -> Result<Self::Value, E> {
            Ok(Some(v.to_string()))
        }

        fn visit_char<E: de::Error>(self, v: char) -> Result<Self::Value, E> {
            Ok(Some(v.to_string()))
        }

        fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
            Ok(Some(v.to_owned()))
        }

        fn visit_string<E: de::Error>(self, v: String) -> Result<Self::Value, E> {
            Ok(Some(v))
        }

        fn visit_seq<A: de::SeqAccess<'de>>(self, _seq: A) -> Result<Self::Value, A::Error> {
            Err(<A::Error as de::Error>::custom(
                "cannot unmarshal sequence into string",
            ))
        }

        fn visit_map<A: de::MapAccess<'de>>(self, _map: A) -> Result<Self::Value, A::Error> {
            Err(<A::Error as de::Error>::custom(
                "cannot unmarshal mapping into string",
            ))
        }
    }

    deserializer.deserialize_option(WeakString)
}

/// One `allow-origins` element under mihomo's weak decoder — scalar items
/// coerce to their string form, containers error (issue #974).
struct WeakOrigin(String);

impl<'de> Deserialize<'de> for WeakOrigin {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        deserialize_weak_string(deserializer).map(|opt| WeakOrigin(opt.unwrap_or_default()))
    }
}

/// `external-controller-cors.allow-origins`: a sequence of (weak) strings
/// or `null` — a bare scalar is a hard error upstream (`cannot unmarshal
/// !!str into []string`), so it is one here too (issue #974).
fn deserialize_allow_origins<'de, D>(deserializer: D) -> Result<Option<Vec<String>>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    use serde::de::{self, SeqAccess, Visitor};
    use std::fmt;

    struct Origins;

    impl<'de> Visitor<'de> for Origins {
        type Value = Option<Vec<String>>;

        fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
            f.write_str("a sequence of origin strings")
        }

        fn visit_none<E: de::Error>(self) -> Result<Self::Value, E> {
            Ok(None)
        }

        fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
            Ok(None)
        }

        fn visit_some<D2: serde::Deserializer<'de>>(self, d: D2) -> Result<Self::Value, D2::Error> {
            d.deserialize_any(self)
        }

        fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
            let mut v = Vec::new();
            while let Some(WeakOrigin(s)) = seq.next_element::<WeakOrigin>()? {
                v.push(s);
            }
            Ok(Some(v))
        }

        fn visit_bool<E: de::Error>(self, _v: bool) -> Result<Self::Value, E> {
            Err(E::custom("cannot unmarshal bool into []string"))
        }

        fn visit_i64<E: de::Error>(self, _v: i64) -> Result<Self::Value, E> {
            Err(E::custom("cannot unmarshal int into []string"))
        }

        fn visit_u64<E: de::Error>(self, _v: u64) -> Result<Self::Value, E> {
            Err(E::custom("cannot unmarshal int into []string"))
        }

        fn visit_f64<E: de::Error>(self, _v: f64) -> Result<Self::Value, E> {
            Err(E::custom("cannot unmarshal float into []string"))
        }

        fn visit_str<E: de::Error>(self, _v: &str) -> Result<Self::Value, E> {
            Err(E::custom("cannot unmarshal string into []string"))
        }

        fn visit_map<A: de::MapAccess<'de>>(self, _map: A) -> Result<Self::Value, A::Error> {
            Err(<A::Error as de::Error>::custom(
                "cannot unmarshal mapping into []string",
            ))
        }
    }

    deserializer.deserialize_option(Origins)
}

/// `external-controller-cors.allow-private-network` under mihomo's
/// decoder (issue #974): `true`/`false` plus the legacy YAML bool
/// spellings (`yes`/`no`/`on`/`off`/`y`/`n`, any case) are accepted;
/// numbers and the quoted strings `"true"`/`"false"` are rejected, and
/// `null` retains the default.
fn deserialize_legacy_bool<'de, D>(deserializer: D) -> Result<Option<bool>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    use serde::de::{self, Visitor};
    use std::fmt;

    struct LegacyBool;

    impl<'de> Visitor<'de> for LegacyBool {
        type Value = Option<bool>;

        fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
            f.write_str("a boolean")
        }

        fn visit_none<E: de::Error>(self) -> Result<Self::Value, E> {
            Ok(None)
        }

        fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
            Ok(None)
        }

        fn visit_some<D2: serde::Deserializer<'de>>(self, d: D2) -> Result<Self::Value, D2::Error> {
            d.deserialize_any(self)
        }

        fn visit_bool<E: de::Error>(self, v: bool) -> Result<Self::Value, E> {
            Ok(Some(v))
        }

        fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
            match v.to_ascii_lowercase().as_str() {
                "y" | "yes" | "on" => Ok(Some(true)),
                "n" | "no" | "off" => Ok(Some(false)),
                _ => Err(E::custom(format!(
                    "cannot unmarshal string '{v}' into bool"
                ))),
            }
        }

        fn visit_string<E: de::Error>(self, v: String) -> Result<Self::Value, E> {
            self.visit_str(&v)
        }

        fn visit_i64<E: de::Error>(self, v: i64) -> Result<Self::Value, E> {
            Err(E::custom(format!("cannot unmarshal int '{v}' into bool")))
        }

        fn visit_u64<E: de::Error>(self, v: u64) -> Result<Self::Value, E> {
            Err(E::custom(format!("cannot unmarshal int '{v}' into bool")))
        }

        fn visit_f64<E: de::Error>(self, v: f64) -> Result<Self::Value, E> {
            Err(E::custom(format!("cannot unmarshal float '{v}' into bool")))
        }

        fn visit_seq<A: de::SeqAccess<'de>>(self, _seq: A) -> Result<Self::Value, A::Error> {
            Err(<A::Error as de::Error>::custom(
                "cannot unmarshal sequence into bool",
            ))
        }

        fn visit_map<A: de::MapAccess<'de>>(self, _map: A) -> Result<Self::Value, A::Error> {
            Err(<A::Error as de::Error>::custom(
                "cannot unmarshal mapping into bool",
            ))
        }
    }

    deserializer.deserialize_option(LegacyBool)
}

/// The `external-controller-cors:` section (issue #974) — mihomo's
/// `RawCors`. A partial map overrides only the supplied keys;
/// [`crate::ApiCorsConfig`] resolves the rest (`allow-origins: ["*"]`,
/// `allow-private-network: true`). Under a configured secret, absent and
/// present maps resolve identically — upstream's permissive `AllowAll`
/// middleware fires only on an explicit `secret: ""` — but the `Option`
/// stays so a saved config preserves whether the map was written.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Default)]
#[serde(rename_all = "kebab-case")]
pub struct RawCors {
    /// `allow-origins` — sequence of origins/`globs`; `null` or absent
    /// resolves `["*"]`, and an explicit `[]` allow-lists every origin
    /// (weird-but-real, probe-verified). Scalar items weak-decode.
    #[serde(
        default,
        deserialize_with = "deserialize_allow_origins",
        skip_serializing_if = "Option::is_none"
    )]
    pub allow_origins: Option<Vec<String>>,
    /// `allow-private-network` — gate the `Access-Control-Allow-
    /// Private-Network` preflight response header; default `true`.
    #[serde(
        default,
        deserialize_with = "deserialize_legacy_bool",
        skip_serializing_if = "Option::is_none"
    )]
    pub allow_private_network: Option<bool>,
    /// Unmodelled keys — warned on by `validation` (issue #974).
    #[serde(flatten)]
    pub extra: BTreeMap<String, UnknownYamlValue>,
}

/// The top-level `tls:` section (issue #974) — mihomo's `RawTLS`.
/// `certificate`/`private-key` serve the `external-controller-tls`
/// listener (they never start a listener by themselves); the remaining
/// upstream members are parsed and warn-ignored this batch.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Default)]
#[serde(rename_all = "kebab-case")]
pub struct RawTls {
    /// `certificate` — inline PEM or a path (resolved under the meow
    /// home, subject to the home/`SAFE_PATHS` check), paired with
    /// `private-key`. Scalar coercion like the listener keys.
    #[serde(
        default,
        deserialize_with = "deserialize_weak_string",
        skip_serializing_if = "Option::is_none"
    )]
    pub certificate: Option<String>,
    /// `private-key` — same contract as `certificate`.
    #[serde(
        default,
        deserialize_with = "deserialize_weak_string",
        skip_serializing_if = "Option::is_none"
    )]
    pub private_key: Option<String>,
    /// `client-auth-type` — upstream mTLS client-auth mode. Parsed for
    /// compatibility, warn-ignored this batch.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_auth_type: Option<serde_json::Value>,
    /// `client-auth-certificates` — upstream client CA pool. Parsed for
    /// compatibility, warn-ignored this batch.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_auth_certificates: Option<serde_json::Value>,
    /// `ech-key` — upstream ECH key material. Parsed for compatibility,
    /// warn-ignored this batch.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ech_key: Option<serde_json::Value>,
    /// `custom-certifactes` — upstream's misspelled key (sic), parsed
    /// for compatibility and warn-ignored this batch.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub custom_certifactes: Option<serde_json::Value>,
    /// Unmodelled keys — warned on by `validation` (issue #974).
    #[serde(flatten)]
    pub extra: BTreeMap<String, UnknownYamlValue>,
}

/// `geodata:` YAML subsection — path overrides, download URLs, auto-update.
///
/// Fields `geodata-mode`, `geodata-loader`, `geosite-matcher`, and
/// `geoip-matcher` exist in upstream Go mihomo but are not meaningful
/// here. They are accepted and produce a `warn!` (Class B per ADR-0002,
/// forward-compat); the flat top-level spellings alias onto the same
/// machinery (`parse_geodata` resolves explicit nested > flat > default).
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Default)]
#[serde(rename_all = "kebab-case")]
pub struct RawGeoDataConfig {
    /// Explicit path to GeoIP Country MMDB. Skips discovery chain when set.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mmdb_path: Option<String>,
    /// Explicit path to GeoLite2-ASN MMDB. Skips discovery chain when set.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub asn_path: Option<String>,
    /// Explicit path to geosite `.mrs` file. Skips discovery chain when set.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub geosite_path: Option<String>,
    /// If true, spawn a background task that periodically re-downloads DBs.
    /// `Option` so an absent key differs from an explicit `false` — only
    /// the explicit value shadows the `geo-auto-update` flat alias.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub auto_update: Option<bool>,
    /// Hours between update checks. Minimum 1 (sub-hour polling hammers CDN
    /// rate limits). Hard parse error on 0.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub auto_update_interval: Option<u32>,
    /// Download URL overrides. Defaults baked in when absent.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub url: Option<RawGeoDataUrls>,
    /// Outbound to download the databases through: `DIRECT` (or any
    /// built-in terminal name) fetches direct, a proxy/group name routes
    /// the download through that adapter. Unset = the default egress
    /// (last `MATCH` target, else `proxies[0]`). Unknown names warn and
    /// fall through to the same default.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub proxy: Option<String>,
    // Upstream-only fields accepted for forward-compat; we warn-once and ignore.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub geodata_mode: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub geodata_loader: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub geoip_matcher: Option<serde_json::Value>,
    /// `geodata.geosite-matcher` — mihomo's nested spelling of the matcher
    /// selector; opaque like the others, warn-and-ignore.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub geosite_matcher: Option<serde_json::Value>,
    /// Unmodelled keys — warned on by `validation` (issue #974).
    #[serde(flatten)]
    pub extra: BTreeMap<String, UnknownYamlValue>,
}

/// `geodata.url.*` — download URL overrides.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Default)]
#[serde(rename_all = "kebab-case")]
pub struct RawGeoDataUrls {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mmdb: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub asn: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub geosite: Option<String>,
    /// Unmodelled keys — warned on by `validation` (issue #974).
    #[serde(flatten)]
    pub extra: BTreeMap<String, UnknownYamlValue>,
}

/// Top-level `geox-url:` block (mihomo's flat alias for `geodata.url.*`).
///
/// Each key overrides the corresponding baked-in download URL, but loses
/// to the same key under `geodata.url.*` — precedence is per-key
/// `geodata.url > geox-url > default`, not block-level.
///
/// `geoip` is accepted for config-porting compatibility and warned on:
/// mihomo maps it to the V2Ray `geoip.dat` artifact and meow-rs has no
/// geoip.dat consumer — the GeoIP MMDB URL lives under `mmdb` (upstream
/// `geoip:`-as-MMDB configs should move the value there).
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Default)]
#[serde(rename_all = "kebab-case")]
pub struct RawGeoXUrl {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mmdb: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub asn: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub geosite: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub geoip: Option<String>,
    /// Unmodelled keys — warned on by `validation` (issue #974).
    #[serde(flatten)]
    pub extra: BTreeMap<String, UnknownYamlValue>,
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Default)]
#[serde(rename_all = "kebab-case")]
pub struct RawConfig {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub socks_port: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mixed_port: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub allow_lan: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub allow_inbound_loopback: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub disallow_inbound_private: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bind_address: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mode: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub log_level: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ipv6: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub external_controller: Option<String>,
    /// `external-controller-tls` — a separate HTTPS controller listener
    /// (issue #974). Kept as a string until endpoint bind so `-t`
    /// validates shape only; `""`/unset disables it. Weak scalar coercion
    /// matches mihomo's decoder (`5` → `"5"`).
    #[serde(
        default,
        deserialize_with = "deserialize_weak_string",
        skip_serializing_if = "Option::is_none"
    )]
    pub external_controller_tls: Option<String>,
    /// `external-controller-unix` — HTTP over a Unix-domain socket,
    /// resolved relative to the daemon home at bind time (issue #974).
    /// `""`/unset disables it. Same weak coercion.
    #[serde(
        default,
        deserialize_with = "deserialize_weak_string",
        skip_serializing_if = "Option::is_none"
    )]
    pub external_controller_unix: Option<String>,
    /// `external-controller-pipe` — Windows named-pipe controller
    /// (issue #974); parsed on every platform but served only on Windows.
    /// `""`/unset disables it. Same weak coercion.
    #[serde(
        default,
        deserialize_with = "deserialize_weak_string",
        skip_serializing_if = "Option::is_none"
    )]
    pub external_controller_pipe: Option<String>,
    /// `external-controller-cors:` — the controller's CORS policy
    /// (issue #974). The `Option` preserves whether the map was written
    /// for round-tripping; for serving, absent and present resolve
    /// identically under a configured secret.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub external_controller_cors: Option<RawCors>,
    /// `tls:` — mihomo's top-level TLS section (issue #974); this batch
    /// uses only `certificate`/`private-key` for the
    /// `external-controller-tls` listener.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tls: Option<RawTls>,
    /// Path to a directory of static files for a third-party web dashboard
    /// (e.g. metacubexd, yacd), mounted at `/ui/` instead of the built-in panel.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub external_ui: Option<String>,
    /// Optional sub-directory under `external-ui` holding a named dashboard
    /// (e.g. `metacubexd`). Used as the `external-ui-url` extraction target and
    /// default `/ui/` redirect target when `<external-ui>/index.html` is absent.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub external_ui_name: Option<String>,
    /// Zip archive URL for auto-downloading a dashboard into `external-ui`
    /// (or `external-ui/external-ui-name`) when the target directory is absent or empty.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub external_ui_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub secret: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dns: Option<RawDns>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub proxies: Option<Vec<HashMap<String, serde_json::Value>>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub proxy_groups: Option<Vec<RawProxyGroup>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub proxy_providers: Option<HashMap<String, RawProxyProvider>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rules: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rule_providers: Option<HashMap<String, RawRuleProvider>>,
    /// Named sub-rule blocks. Each key is a block name; each value is a
    /// list of rule strings parsed identically to the top-level `rules:`
    /// section. Referenced from `rules:` via `SUB-RULE,<name>`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sub_rules: Option<HashMap<String, Vec<String>>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub subscriptions: Option<Vec<RawSubscription>>,
    /// Strict parsing control. Since issue #1062 the rule-admission half is
    /// strict unless this key is explicitly `false`: malformed
    /// `rules:`/`sub-rules:` items, unknown rule types/providers, dead or
    /// match-all domain payloads, and malformed local `file:`/`inline:`
    /// rule-provider entries are hard config errors by default. `strict:
    /// false` restores the historical warn-and-skip behavior for those
    /// ordinary rule defects.
    ///
    /// `strict: true` remains the broader opt-in from issue #533: it also
    /// promotes defects in `proxies:`/`proxy-groups:` items, provider
    /// definitions, dangling `use:` references, shadowing entries, malformed
    /// `dialer-proxy` values, and related operator-authored non-rule
    /// sections. Remote payload bytes remain third-party content even under
    /// `true`: a defect there degrades to registered-empty + background
    /// retry instead of failing the config. `use:`/`RULE-SET` still resolve
    /// an empty-registered provider. The broad non-rule promotion is off by
    /// default because it rejects real-world mihomo subscriptions that mix
    /// in node types meow-rs does not support.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub strict: Option<bool>,
    /// mihomo's `tproxy-port` shorthand. Maps to meow's managed-REDIRECT
    /// listener (TCP, host `output` chain, meow-owned rules) for backward
    /// compatibility — mihomo's real-TPROXY semantic is a `listeners:`
    /// `type: tproxy` entry with `transparent: true`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tproxy_port: Option<u16>,
    /// mihomo's REDIRECT inbound (TCP), rules owned by the deployer.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub redir_port: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tproxy_sni: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub routing_mark: Option<u32>,
    /// mihomo's top-level `interface-name` (issue #974): every outbound
    /// socket binds to this interface unless a `proxies:` node's own
    /// `interface-name` overrides it or the peer is loopback. Resolved
    /// name→index per dial; `None`/empty = unset.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub interface_name: Option<String>,
    /// mihomo `unified-delay`: delay probes report the second
    /// request on a warm connection, without the dial/handshake cost.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unified_delay: Option<bool>,
    /// mihomo's top-level `global-client-fingerprint` (issue #974):
    /// default uTLS ClientHello profile (`chrome`, `firefox`, `safari`,
    /// `ios`, `android`, `edge`, `random`) for `proxies:` and
    /// `proxy-providers:` nodes that omit their own `client-fingerprint`.
    /// Node-level values win; `"none"`/`""` means unset.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub global_client_fingerprint: Option<String>,
    /// mihomo's top-level `global-ua` (issue #974): overrides the default
    /// `User-Agent` (`clash.meta/<version>`) on internal HTTP fetches
    /// (providers, subscriptions, geodata, external-ui) and latency
    /// probes. `None`/`""` keeps the built-in default.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub global_ua: Option<String>,
    /// Wall-clock bound, in seconds, on the built-in DIRECT adapter's
    /// `TcpStream::connect`. Unset = unbounded (legacy behaviour, subject
    /// only to the OS connect timeout). Motivated by iOS/macOS
    /// scoped-routing and reachability-cache transients that can leave a
    /// direct connect hanging indefinitely — see meow-ios
    /// docs/INVESTIGATION-2026-05-18-tcp-direct-rule-disconnect.md.
    /// Explicit `type: direct` proxy blocks are NOT covered by this
    /// global; they accept their own per-proxy `connect-timeout` field.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tcp_connect_timeout: Option<u64>,
    /// mihomo's `tcp-concurrent` — the live dial-candidate policy.
    /// `true` (or unset, the meow-rs default — upstream defaults `false`)
    /// keeps the candidate race; explicit `false` dials the filtered,
    /// ordered list strictly sequentially. Applied through the
    /// `meow_common::dial` process-global at startup/PATCH/PUT-commit,
    /// never per-node (`NodeDialerOpts` stays untouched) and never UDP.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tcp_concurrent: Option<bool>,
    /// mihomo's `find-process-mode` — when the tunnel may walk the OS
    /// socket table to name a flow's owning process: `always` looks up
    /// every eligible new inbound flow before mode dispatch, `strict`
    /// (the default) only at the first reached rule predicate that needs
    /// it, `off` never (issue #974). Applied to the tunnel's live
    /// `meow_common::ProcessLookupPolicy`, which the traffic ledger's app
    /// lookup shares. Invalid spellings fail at the raw boundary even in
    /// lenient mode, matching upstream's parse.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub find_process_mode: Option<meow_common::ProcessLookupMode>,
    /// `connection-notes: true` records a timestamped account of how each
    /// TCP connection was handled (fake-IP reversal, DNS lookups, matched
    /// rule, dial, close), served by `GET /connections/{id}`. A meow
    /// extension; off by default.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub connection_notes: Option<bool>,
    /// `logbook:` — the persistent record of notable engine events served
    /// by `GET /logbook` (see `meow_common::logbook`). A meow extension; on
    /// by default.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub logbook: Option<RawLogbook>,
    /// `traffic-ledger:` — per-day traffic by host, app, policy and
    /// interface, served by `GET /traffic/ledger` (see
    /// `meow_common::traffic_ledger`). A meow extension; on by default.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub traffic_ledger: Option<RawTrafficLedger>,
    /// Static host mappings, preferred over upstream DNS lookups. Values may
    /// be a single IP, a list of IPs, or one domain-name alias. **Document
    /// order decides same-slot collision winners** and round-trips through
    /// the save path — see [`RawHosts`].
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hosts: Option<RawHosts>,
    #[serde(
        default,
        deserialize_with = "deserialize_sniffer",
        skip_serializing_if = "Option::is_none"
    )]
    pub sniffer: Option<RawSniffer>,
    /// Named listener array. Each entry defines an explicitly-named proxy
    /// listener instance. Merged with the shorthand port fields at parse time.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub listeners: Option<Vec<RawListener>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub authentication: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub skip_auth_prefixes: Option<Vec<String>>,
    /// mihomo's top-level `lan-allowed-ips`: CIDRs the mixed/HTTP/SOCKS
    /// TCP accept loops admit remote addresses from. `None` = omitted →
    /// the allow-all default; `Some([])` admits nobody. Explicit `null`
    /// or a non-list value is a parse error — see `deserialize_lan_acl`.
    /// `skip_serializing_if` keeps a PUT-saved document free of
    /// `lan-allowed-ips: null`, which would not re-parse.
    #[serde(
        default,
        deserialize_with = "deserialize_lan_acl",
        skip_serializing_if = "Option::is_none"
    )]
    pub lan_allowed_ips: Option<Vec<String>>,
    /// mihomo's top-level `lan-disallowed-ips`: deny CIDRs checked before
    /// the allow list. Same presence/null contract as `lan_allowed_ips`.
    #[serde(
        default,
        deserialize_with = "deserialize_lan_acl",
        skip_serializing_if = "Option::is_none"
    )]
    pub lan_disallowed_ips: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub geodata: Option<RawGeoDataConfig>,
    /// Top-level `geox-url:` — mihomo's flat download-URL alias. Merged
    /// into [`GeoDataConfig`](crate::GeoDataConfig) by
    /// `geodata::parse_geodata` below `geodata.url.*`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub geox_url: Option<RawGeoXUrl>,
    /// mihomo's flat `geo-auto-update` — alias for
    /// `geodata.auto-update`; the explicit nested key wins when both are
    /// set.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub geo_auto_update: Option<bool>,
    /// mihomo's flat `geo-update-interval` (hours) — alias for
    /// `geodata.auto-update-interval`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub geo_update_interval: Option<u32>,
    /// mihomo's flat `geodata-mode` — `true` selects the `geoip.dat`
    /// backend upstream, which meow-rs has no consumer for; accepted and
    /// warned on, matching the nested selector's contract.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub geodata_mode: Option<bool>,
    /// mihomo's flat `geodata-loader` — DAT loader selection, unsupported
    /// here; accepted and warned on.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub geodata_loader: Option<String>,
    /// mihomo's flat `geosite-matcher` — matcher algorithm selection,
    /// unsupported here; accepted and warned on.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub geosite_matcher: Option<String>,
    /// TUN inbound (issue #326) — mihomo-compatible `tun:` section.
    /// Requires a build with the `listener-tun` feature.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tun: Option<RawTun>,
    /// Global default cap on concurrent in-flight inbound connections per
    /// listener. The default is 256; explicit `0` disables the cap. Individual `listeners:`
    /// entries can override this with their own `max-connections` field.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_connections: Option<usize>,
    /// `tcp-keepalive` — apply `SO_KEEPALIVE` plus the keepalive timing
    /// knobs below to every *accepted inbound* socket (mixed/http/socks5/
    /// tproxy/shadowsocks listeners; TUN netstack flows have no host
    /// socket). Default `true`. These govern *inbound* sockets — they are
    /// deliberately NOT upstream mihomo's `keep-alive-*` names, which tune
    /// both inbound listeners and outbound dials there (the keys below
    /// cover the inbound side only). `false` performs no keepalive
    /// `setsockopt` at all (config-level kill switch).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tcp_keepalive: Option<bool>,
    /// `tcp-keepalive-idle` — seconds of socket silence before the first
    /// keepalive probe. Linux/Android/musl: `TCP_KEEPIDLE`; macOS/iOS:
    /// `TCP_KEEPALIVE`; Windows: `SIO_KEEPALIVE_VALS.keepalivetime`;
    /// OpenBSD/Haiku: not settable — keepalive still engages, timing falls
    /// back to OS defaults. Default
    /// [`meow_common::tcp_opts::DEFAULT_TCP_KEEPALIVE_IDLE_SECS`]; 1–32767 —
    /// Linux rejects (`EINVAL`) `TCP_KEEPIDLE` above 32767, so the config
    /// errors early instead of relying on the syscall.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tcp_keepalive_idle: Option<u64>,
    /// `tcp-keepalive-interval` — seconds between keepalive probes
    /// (`TCP_KEEPINTVL` / `SIO_KEEPALIVE_VALS.keepaliveinterval`;
    /// unsupported on OpenBSD/Haiku). Default
    /// [`meow_common::tcp_opts::DEFAULT_TCP_KEEPALIVE_INTERVAL_SECS`];
    /// 1–32767 — Linux rejects (`EINVAL`) `TCP_KEEPINTVL` above 32767.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tcp_keepalive_interval: Option<u64>,
    /// `tcp-keepalive-probes` — unanswered probes before the kernel
    /// declares the peer dead (`TCP_KEEPCNT`). Not settable on Windows
    /// (`SIO_KEEPALIVE_VALS` has no probe-count field; the OS default
    /// applies). Default
    /// [`meow_common::tcp_opts::DEFAULT_TCP_KEEPALIVE_PROBES`]; 1–127 —
    /// Linux rejects (`EINVAL`) counts above 127, so the config errors
    /// early instead of relying on the syscall.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tcp_keepalive_probes: Option<u32>,
    /// `tcp-idle-timeout` — whole-connection relay idle bound in seconds:
    /// an established relay that moves zero bytes in EITHER direction for
    /// this long is torn down with a `TimedOut` error, releasing its
    /// listener permit and stats entry. Covers flows keepalive cannot see
    /// (TUN netstack streams, dead-but-still-ACKing upstreams). Absent
    /// also leaves the bound disabled (pre-894 behaviour — the feature is
    /// opt-in; [`meow_common::tcp_opts::DEFAULT_TCP_IDLE_TIMEOUT_SECS`]
    /// is the canonical opt-in value); `0` is the explicit off-switch —
    /// a silent relay then has no timer of its own.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tcp_idle_timeout: Option<u64>,
    /// No top-level `firewall` key exists — captured only to warn on the
    /// plausible mistake (`firewall:` belongs on a `listeners:` tproxy
    /// entry, issue #563).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub firewall: Option<serde_json::Value>,
    /// No top-level `udp`/`udp-timeout` keys exist — captured only to
    /// warn on the plausible mistake (`udp:` belongs on a `listeners:`
    /// tproxy entry; `udp-timeout` on `listeners:`/`tun:`, issue #564).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub udp: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub udp_timeout: Option<serde_json::Value>,
    /// `keep-alive-idle` — seconds of outbound-socket silence before the
    /// first keepalive probe (`TCP_KEEPIDLE` / `TCP_KEEPALIVE` /
    /// `SIO_KEEPALIVE_VALS.keepalivetime`). Upstream mihomo applies the
    /// `keep-alive-*` keys to BOTH inbound listeners and outbound dials;
    /// here they cover the outbound side only (`tcp-keepalive*` above
    /// covers inbound). Omitted or `0` resolves to
    /// [`meow_common::tcp_opts::DEFAULT_OUTBOUND_KEEPALIVE_SECS`]; max
    /// [`meow_common::tcp_opts::MAX_TCP_KEEPALIVE_SECS`] (Linux's
    /// `TCP_KEEPIDLE` ceiling — larger would EINVAL at setsockopt).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub keep_alive_idle: Option<u64>,
    /// `keep-alive-interval` — seconds between outbound keepalive probes
    /// (`TCP_KEEPINTVL`); same 0→default resolution and 32767 ceiling as
    /// `keep-alive-idle`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub keep_alive_interval: Option<u64>,
    /// `disable-keep-alive` — `true` clears `SO_KEEPALIVE` on outbound
    /// dials instead of applying the timing knobs above.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub disable_keep_alive: Option<bool>,
    /// `profile:` — mihomo's selection/fake-IP persistence switches
    /// ([`RawProfile`]).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub profile: Option<RawProfile>,
    /// `ntp:` — mihomo's protocol-clock sync service ([`RawNtp`]).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ntp: Option<RawNtp>,
    /// Keys no field above models land here — `validation::validate_and_warn`
    /// warns on them by name (forward-compat, ADR-0002) instead of serde
    /// dropping them silently (issue #974). `BTreeMap` so the save path
    /// writes them back in sorted order.
    #[serde(flatten)]
    pub extra: BTreeMap<String, UnknownYamlValue>,
}

/// The `profile:` section — mihomo's two persistence switches (issue
/// #974). Both are optional so an explicit value always wins over the
/// fallback chain [`crate::resolve_profile`] applies; unmodeled children
/// (`selected`, `tracing`, …) land in `extra` and get a scoped
/// warn-and-ignore like every other section.
#[derive(Debug, Clone, Default, Deserialize, Serialize, PartialEq)]
#[serde(default, rename_all = "kebab-case")]
pub struct RawProfile {
    /// `store-selected` — persist `select`/url-test/fallback pins to the
    /// config's selector cache and restore them into newly built groups.
    /// Absent resolves `true` (upstream's default); `false` builds groups
    /// with no persistence handle at all — in-memory selection still
    /// works, nothing reads or writes the file.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub store_selected: Option<bool>,
    /// `store-fake-ip` — persist fake-IP forward/reverse mappings to a
    /// JSON file. Resolution is `profile` > `dns.store-fake-ip` > `false`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub store_fake_ip: Option<bool>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, UnknownYamlValue>,
}

/// The `ntp:` section — mihomo's SNTP clock-sync service (issue #974).
/// Ranges are validated at [`crate::resolve_ntp`] even when `enable` is
/// false; unmodeled children land in `extra` for the scoped warning.
#[derive(Debug, Clone, Default, Deserialize, Serialize, PartialEq)]
#[serde(default, rename_all = "kebab-case")]
pub struct RawNtp {
    /// `enable` — run the supervisor. Absent resolves `false`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub enable: Option<bool>,
    /// `server` — host or IP literal (bracketed IPv6 accepted) to poll;
    /// absent resolves `time.apple.com` like upstream.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub server: Option<String>,
    /// `port` — `1..=65535`, default `123`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    /// `interval` — poll period in minutes, `1..=525600`, default `30`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub interval: Option<u64>,
    /// `dialer-proxy` — a top-level proxy/group name to carry the poll;
    /// absent or empty dials direct.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dialer_proxy: Option<String>,
    /// `write-to-system` — parsed for compatibility and always ignored
    /// (with a warning when true): meow never invokes a clock syscall.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub write_to_system: Option<bool>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, UnknownYamlValue>,
}

impl RawConfig {
    /// `dns.fake-ip-range`, which also sets the TUN device's default
    /// address ([`crate::parse_tun_config`]).
    pub fn fake_ip_range(&self) -> Option<&str> {
        self.dns.as_ref()?.fake_ip_range.as_deref()
    }
}

/// A `hosts:` map value: one IP/domain alias or a list of IP addresses.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
#[serde(untagged)]
pub enum HostsValue {
    One(String),
    Many(Vec<String>),
}

impl HostsValue {
    pub fn as_slice(&self) -> Vec<&str> {
        match self {
            HostsValue::One(s) => vec![s.as_str()],
            HostsValue::Many(v) => v.iter().map(String::as_str).collect(),
        }
    }
}

/// The raw `hosts:` map, kept in YAML document order: that order decides
/// same-slot collision winners (document-last wins — see `build_hosts_trie`)
/// and is written back verbatim by the save path.
///
/// A YAML-literal duplicate key is a hard parse error, not a fold:
/// every production ingest path (`-f`/`-t`, `--config-string`,
/// `PUT /configs`) funnels through [`crate::parse_raw_yaml`], whose
/// serde-saphyr parser rejects the document with
/// `duplicate mapping key: …` before this map is built. The
/// `IndexMap::insert` fold — first position kept, last value wins — only
/// decides duplicates from non-literal sources: a programmatically built
/// map. (mihomo parses `hosts:` into a plain `map[string]any` — unordered,
/// so its collision winner is nondeterministic per parse; the document
/// order kept here is a deliberate strengthening, and the fold itself is
/// the same collapse mihomo's `orderedmap.Set` applies to
/// `nameserver-policy`.)
///
/// Warning: `IndexMap`'s `PartialEq` is order-INSENSITIVE — `==` cannot
/// tell a pure key reorder apart from identity. Any comparison where
/// order matters (e.g. `dns_inputs_equal` in meow-api) must compare
/// `iter()` pairwise instead.
pub type RawHosts = IndexMap<String, HostsValue>;

/// `tun:` YAML section (issue #326) — mihomo-compatible TUN inbound.
///
/// Only the fields meow-rs implements are typed; upstream-only fields
/// (`strict-route`, `auto-detect-interface`, `auto-redirect`, …) are
/// accepted and produce a `warn!` (Class B per ADR-0002, forward-compat),
/// never a parse error — the same policy as [`RawGeoDataConfig`] and #328.
///
/// `PartialEq` backs the config-commit TUN reconcile: the primary diff
/// compares the parsed [`crate::TunConfig`]s, and this raw equality is the
/// fallback when either side fails to parse — a `tun:` parameter change
/// under an unchanged `enable` must restart the running listener, not be
/// silently ignored (issue #543).
#[derive(Serialize, Deserialize, Debug, Clone, Default, PartialEq)]
#[serde(rename_all = "kebab-case")]
pub struct RawTun {
    /// Master switch; the listener is spawned only when true.
    #[serde(default)]
    pub enable: bool,
    /// Device name. Default: platform-chosen (`meow` on Windows/Linux,
    /// `utunN` auto-assigned on macOS).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub device: Option<String>,
    /// Device MTU. Default 1500; hard parse error below 1280 (the
    /// userspace stack's minimum, RFC 8200 §5).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mtu: Option<u16>,
    /// CIDR assigned to the device. Default: the first /30 of
    /// `dns.fake-ip-range` (`198.18.0.1/30`), like mihomo. A string, or
    /// mihomo's list form (`[]netip.Prefix`; only the first entry is used).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub inet4_address: Option<serde_json::Value>,
    /// Route installation on startup. Accepts the mihomo boolean
    /// (`true` = capture all traffic where supported, `false` = off) plus
    /// the #375 mode strings `fake-ip` and `global`. Default true.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub auto_route: Option<RawAutoRoute>,
    /// Physical interface outbound sockets bind to in global route scope
    /// (loop avoidance, #375). Auto-detected from the default route when
    /// omitted. Ignored in fake-IP scope.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub outbound_interface: Option<String>,
    /// DNS hijack targets. meow-rs hijacks all UDP :53 flows entering the
    /// device when this is absent or lists a `:53` target; `[]` turns it
    /// off, and entries with a port other than 53 warn and are ignored.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dns_hijack: Option<Vec<String>>,
    /// UDP NAT idle timeout in seconds. Default 60.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub udp_timeout: Option<u64>,
    /// IPv6 CIDR assigned to the device, e.g. `fdfe:dcba:9876::1/126` —
    /// a string, or mihomo's list form (the first entry is used). Opts
    /// global route scope into IPv6 capture (#375); ignored with a
    /// warning in every other mode. Default: none (IPv4 only).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub inet6_address: Option<serde_json::Value>,
    /// `stack` — which stack terminates the device's TCP: `system`/`mixed`
    /// hand it to the host kernel (Linux; lwIP elsewhere), anything else
    /// keeps lwIP. Free-form JSON: non-string values warn and keep lwIP.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stack: Option<serde_json::Value>,
    /// Destination CIDRs excluded from automatic route installation.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub route_exclude_address: Option<serde_json::Value>,
    // Upstream-only fields accepted for forward-compat; warn and ignore.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub strict_route: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub auto_detect_interface: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub auto_redirect: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub endpoint_independent_nat: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mtu_v6: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub route_address: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub include_uid: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exclude_uid: Option<serde_json::Value>,
    /// Unmodelled keys — warned on by `validation` (issue #974).
    #[serde(flatten)]
    pub extra: BTreeMap<String, UnknownYamlValue>,
}

/// `tun.auto-route` value: mihomo's boolean or a #375 mode string.
/// Untagged so `auto-route: true` and `auto-route: global` both parse.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
#[serde(untagged)]
pub enum RawAutoRoute {
    Enabled(bool),
    Mode(String),
}

/// One entry in the `listeners:` array.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
#[serde(rename_all = "kebab-case")]
pub struct RawListener {
    pub name: String,
    #[serde(rename = "type")]
    pub listener_type: String,
    /// Optional when `listen` is a `host:port` socket address. `0` (or omitted
    /// with no port in `listen`) means the OS assigns an ephemeral port at bind.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub listen: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tproxy_sni: Option<bool>,
    /// `tproxy` listeners only: whether meow installs and owns the platform
    /// firewall rules (default `true`). `false` leaves rule management to
    /// an external system — no nft/pfctl invocation, no bypass-IP
    /// collection, no cleanup on exit (issue #563).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub firewall: Option<bool>,
    /// `tproxy`/`wireguard`/`tun` listeners: UDP flow idle timeout in
    /// seconds (default 60 on tproxy/wireguard, 300 on `type: tun`,
    /// issue #564). `0` is a config error on tproxy/wireguard but means
    /// "default" on the named-TUN path. The companion `udp`
    /// key itself lives in the shadowsocks field block below — one raw key,
    /// two consumers: for tproxy `udp` defaults to `false` and requires
    /// `firewall: false` (meow does not manage UDP gateway rules); for
    /// wireguard `udp` defaults to `true` and gates the inner-UDP path.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub udp_timeout: Option<u64>,
    /// Per-listener override of the global `max-connections` cap. `0`
    /// disables the cap for this listener.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_connections: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub disallow_private: Option<bool>,
    #[serde(
        default,
        deserialize_with = "deserialize_lan_acl",
        skip_serializing_if = "Option::is_none"
    )]
    pub client_allowed_ips: Option<Vec<String>>,
    #[serde(
        default,
        deserialize_with = "deserialize_lan_acl",
        skip_serializing_if = "Option::is_none"
    )]
    pub client_disallowed_ips: Option<Vec<String>>,

    // ── named-routing overrides (upstream `BaseOption` Additions) ──
    /// `proxy:` — force every flow through this proxy/group name,
    /// bypassing mode dispatch and rule matching entirely. Resolved per
    /// flow against the live route table (a group keeps its current
    /// membership); a missing target fails closed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub proxy: Option<String>,
    /// `rule:` — the name of a `sub-rules:` block scanned *instead of*
    /// the top-level rule list for this listener's flows (upstream
    /// `SpecialRules`). NOT a rule-provider and not an `IN-NAME` rule —
    /// the block is selected by name.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rule: Option<String>,
    /// `routing-mark:` — `SO_MARK` stamped on this listener's socket at
    /// bind (ingress; Linux only — warned about and ignored elsewhere).
    /// Distinct from the top-level `routing-mark`, which marks outbound
    /// dials and feeds the tproxy firewall exemption.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub routing_mark: Option<u32>,

    // ── shadowsocks-listener fields (only meaningful when `type: shadowsocks`) ──
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cipher: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,
    /// `shadowsocks`/`tproxy`/`wireguard` consumers — see `udp_timeout`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub udp: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub simple_obfs: Option<RawSimpleObfs>,
    /// `tproxy`: take TCP by real TPROXY (`IP_TRANSPARENT`; mihomo's
    /// `type: tproxy`) instead of REDIRECT. Requires `firewall: false`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub transparent: Option<bool>,

    // ── wireguard-listener fields (only meaningful when `type: wireguard`) ──
    /// Listener static private key, base64 decoding to exactly 32 bytes
    /// (required for `type: wireguard`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub private_key: Option<String>,
    /// `wireguard`: outer (wire) MTU, default 1420, range `640..=9000`.
    /// `type: tun` shares the field: device MTU, named default 9000,
    /// `0` meaning "default".
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mtu: Option<u16>,
    /// Static peer table; required and non-empty for `type: wireguard`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub peers: Option<Vec<RawWgPeer>>,

    // ── named-TUN fields (only meaningful when `type: tun`) ──
    // Upstream decodes these FLAT on the listener entry (`TunOption`
    // embedding `BaseOption`) — there is no nested `tun:` map and no
    // `enable` (the entry's presence is its enabled state). `mtu`,
    // `udp-timeout` and `max-connections` above are shared with the
    // wireguard/tproxy consumers; everything TUN-only lives here.
    /// Device name; absent = platform-chosen (like `tun.device`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub device: Option<String>,
    /// Stack selector — free-form like `RawTun::stack`: `system`/`mixed`
    /// pick the kernel TCP path, `lwip` (meow extension) and the upstream
    /// `mips`/`gvisor` spellings stay on lwIP (the latter two warn);
    /// any other value is a hard error on the named path.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stack: Option<serde_json::Value>,
    /// DNS-hijack targets; `[]` turns hijacking off, a `:53` target
    /// (`any:53`, `0.0.0.0:53`) keeps it on, other entries warn+ignore.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dns_hijack: Option<Vec<String>>,
    /// `auto-route` — the named default is OFF, unlike the top-level
    /// `tun:` section; same bool-or-mode-string shape as `RawAutoRoute`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub auto_route: Option<RawAutoRoute>,
    /// Physical-interface binding under `auto-route: global`
    /// (loop avoidance); ignored elsewhere.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub outbound_interface: Option<String>,
    /// Device IPv4/IPv6 addresses — a string or mihomo's list form
    /// (first entry used); the IPv4 default derives from
    /// `dns.fake-ip-range` like the top-level section.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub inet4_address: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub inet6_address: Option<serde_json::Value>,
    /// Destination CIDRs excluded from automatic route installation.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub route_exclude_address: Option<serde_json::Value>,
    // Recognized-but-unsupported named-TUN keys — modeled so their
    // presence produces a specific warn (ADR-0002) instead of landing in
    // `extra` as unknown.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dns_mode: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub strict_route: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub auto_detect_interface: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub auto_redirect: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub endpoint_independent_nat: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mtu_v6: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub route_address: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub include_uid: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exclude_uid: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub gso: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub file_descriptor: Option<serde_json::Value>,

    // ── anytls-listener fields (only meaningful when `type: anytls`) ──
    /// `users:` — one key, two shapes: username → password mapping on
    /// `type: anytls` (ordered pairs, so duplicate YAML keys stay
    /// detectable instead of collapsing into a map's last-wins), a list
    /// of `{username, uuid, flow}` entries on `type: vless`. `None`/
    /// empty/`{}` all mean "authenticate nothing" on anytls (warn once,
    /// still serve); vless requires a non-empty list. Serializes back in
    /// the shape it was read so persisted configs round-trip.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub users: Option<RawListenerUsers>,
    /// `certificate` / `private-key` — each is an inline PEM block or a
    /// filesystem path; mixing the two forms is a build error.
    /// `private_key` above is shared with `type: wireguard`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub certificate: Option<String>,
    /// `client-auth-type`/`client-auth-cert` — mTLS is NOT implemented;
    /// a non-empty value hard-errors (never silently ignored).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_auth_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_auth_cert: Option<String>,
    /// `ech-key` — ECH is NOT implemented for the inbound; a non-empty
    /// value hard-errors.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ech_key: Option<String>,
    /// `allow-insecure` — explicit plaintext opt-in, only legal when no
    /// TLS material exists; warns loudly when it takes effect.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub allow_insecure: Option<bool>,
    /// `padding-scheme` — validated at build by the shared
    /// `meow_common::anytls_padding` contract; carried as raw bytes.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub padding_scheme: Option<String>,
    /// `enable` — upstream accepts it but an entry's presence already is
    /// its enabled state: `true` warns redundant, `false` hard-errors
    /// (remove the entry instead).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub enable: Option<bool>,

    // ── vless-listener fields (only meaningful when `type: vless`) ──
    /// `decryption` — the inbound VLESS encryption selector. Absent,
    /// `""` and `none` are equivalent (no encryption — the only mode
    /// meow serves); any other value hard-errors in the typed builder.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub decryption: Option<String>,
    /// `alpn` — the standard-TLS outer ALPN list. Captured as a value so
    /// a non-list shape errors in the typed builder with the listener
    /// name in scope rather than failing the whole document at parse.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub alpn: Option<FiniteYamlValue>,
    /// `reality-config` — the nested REALITY server block (mihomo's
    /// inbound spelling; `reality-opts` is the outbound one). Captured
    /// raw so shape/unknown-key errors carry the listener name; mutually
    /// exclusive with the flat certificate pair in the typed builder.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reality_config: Option<FiniteYamlValue>,

    // ── upstream sub-options not yet supported by meow-rs ──
    // Captured as opaque `Value`s so their mere presence can be warned about
    // (ADR-0002: never silently ignore a mihomo flag) without modelling the
    // full schema. `None` when absent.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub shadow_tls: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub res_tls: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub jls_config: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kcp_tun: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mux_option: Option<serde_json::Value>,

    /// Keys no listener type's schema models land here — let the typed
    /// consumer warn-and-ignore them by name (forward-compat, ADR-0002)
    /// instead of serde dropping them silently.
    #[serde(flatten)]
    pub extra: BTreeMap<String, UnknownYamlValue>,
}

/// One `peers:` element of a `type: wireguard` listener (kebab-case).
///
/// The raw layer only shapes the fields; every presence/format check
/// (required `public-key`/`allowed-ips`, base64 → 32-byte keys, CIDR
/// entries, 3-byte `reserved`) happens in `build_wg_listener_spec` — the
/// same "raw loose, typed strict" split the rest of `raw.rs` follows.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
#[serde(rename_all = "kebab-case")]
pub struct RawWgPeer {
    /// Peer static public key, base64 → exactly 32 bytes (required).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub public_key: Option<String>,
    /// Optional pre-shared symmetric key, base64 → exactly 32 bytes.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub preshared_key: Option<String>,
    /// Inbound inner-source-IP ACL for this peer (required, non-empty) —
    /// a list of CIDR strings.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub allowed_ips: Option<Vec<String>>,
    /// Log/diagnostic label only; defaults to `peer-<index>` when absent.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Cloudflare WARP-style 3-byte `reserved` field: a list of three
    /// bytes or a base64 string decoding to exactly 3 bytes (same shapes
    /// as the outbound `reserved`, mirrored server-side).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reserved: Option<serde_json::Value>,
    /// Unmodelled keys land here so the typed builder can warn-and-ignore
    /// them by name (ADR-0002) — e.g. a `pre-shared-key` typo otherwise
    /// drops the peer's PSK silently.
    #[serde(flatten)]
    pub extra: BTreeMap<String, UnknownYamlValue>,
}

/// Raw `simple-obfs:` block for a shadowsocks listener.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
#[serde(rename_all = "kebab-case")]
pub struct RawSimpleObfs {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enable: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mode: Option<String>,
    /// Unmodelled keys — warned on by `validation` (issue #974).
    #[serde(flatten)]
    pub extra: BTreeMap<String, UnknownYamlValue>,
}

/// `dns.nftset`: `family#table#set` per address family and
/// the minimum element timeout in seconds (default one day).
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Default)]
#[serde(rename_all = "kebab-case")]
pub struct RawNftset {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ipv4: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ipv6: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub timeout: Option<u64>,
    /// Unmodelled keys — warned on by `validation` (issue #974).
    #[serde(flatten)]
    pub extra: BTreeMap<String, UnknownYamlValue>,
}

impl RawNftset {
    pub fn parse(&self) -> Result<Option<meow_common::nftset::NftsetConfig>, String> {
        meow_common::nftset::NftsetConfig::parse(
            self.ipv4.as_deref(),
            self.ipv6.as_deref(),
            self.timeout,
        )
    }
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
#[serde(rename_all = "kebab-case")]
pub struct RawDns {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub enable: Option<bool>,
    /// Add answers of domains the rules route through the
    /// core to nftables sets (see `meow_common::nftset`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nftset: Option<RawNftset>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub listen: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub enhanced_mode: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fake_ip_range: Option<String>,
    /// Optional additional IPv6 fake-IP pool (mihomo `fake-ip-range6`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fake_ip_range6: Option<String>,
    /// Fake-IP filter mode: `blacklist` (default) or `whitelist`. Controls
    /// how `fake_ip_filter` patterns are interpreted.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fake_ip_filter_mode: Option<String>,
    /// If true, the fake-IP host↔ip map is persisted to disk and survives
    /// restarts. The on-disk file is `fakeip-v4.json` / `fakeip-v6.json`
    /// under the provider cache dir (file-backed config) or the resolved
    /// home dir (`--config-string`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub store_fake_ip: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub default_nameserver: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub nameserver: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fallback: Option<Vec<String>>,
    /// Nameservers used exclusively to resolve proxy server hostnames
    /// (mihomo `proxy-server-nameserver`). When set, proxy adapters resolve
    /// their `server:` through these instead of the main `nameserver` list.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub proxy_server_nameserver: Option<Vec<String>>,
    /// Domain policy used only by the dedicated proxy-server resolver.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub proxy_server_nameserver_policy: Option<RawNameserverPolicy>,
    /// Nameservers used to resolve destinations dialed by `DIRECT`
    /// outbounds (mihomo `direct-nameserver`). Unset keeps `DIRECT` on the
    /// main `nameserver` list.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub direct_nameserver: Option<Vec<String>>,
    /// If true, `nameserver-policy` also applies to `direct-nameserver`
    /// lookups (mihomo `direct-nameserver-follow-policy`, default false).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub direct_nameserver_follow_policy: Option<bool>,
    /// mihomo `respect-rules`: dial every nameserver entry that carries no
    /// explicit `?proxy=`/`#PROXY` tag through the tunnel's rule engine.
    ///
    /// The rules are matched against the **upstream DNS server** (its address
    /// and port, `metadata.type = inner`), not the queried domain — the same
    /// decision mihomo's `DNSDialer` makes. An entry whose tag names a proxy
    /// keeps that proxy; `proxy-server-nameserver` and `direct-nameserver` are
    /// never rule-routed (they are the bootstrap path that would otherwise
    /// recurse).
    ///
    /// Hostname nameserver URLs are resolved **per dial** through the
    /// `default-nameserver` bootstrap resolver (mihomo's `defaultResolver`
    /// parity — every list shares its DNS view), keeping `Host` for domain
    /// rules while filling the address for IP/GEOIP rules; a resolution
    /// failure aborts the dial before the rule scan. The bootstrap resolver
    /// is dual-stack regardless of the `ipv6` flag (DNS-infrastructure
    /// connectivity invariant). Because resolution happens at dial time —
    /// when meow's own listener may already be the system resolver — there
    /// is deliberately no system-DNS fallback: a rule-routed hostname
    /// upstream with an empty `default-nameserver` fails validation at load
    /// (mihomo hard-requires default-nameserver for any `dns.enable`).
    /// `proxy-server-nameserver` is a different view —
    /// it exists for *node* hostnames — and is deliberately not used here.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub respect_rules: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fake_ip_filter: Option<Vec<String>>,
    /// If false, the hosts trie lookup is skipped entirely at query time.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub use_hosts: Option<bool>,
    /// If true, the OS hosts file is read at startup and merged (lower
    /// priority than top-level `hosts` config entries): `/etc/hosts` on
    /// Unix, `%SystemRoot%\System32\drivers\etc\hosts` on Windows. An
    /// unreadable file logs a `warn!` and merges nothing.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub use_system_hosts: Option<bool>,
    /// Per-domain nameserver routing: each key is an exact domain, a `+.` /
    /// `*.` / `.` wildcard prefix, or a `geosite:`/`rule-set:` matcher;
    /// value is a single server URL or a list of URLs. **Document order is
    /// the lookup priority** — see [`RawNameserverPolicy`].
    #[serde(skip_serializing_if = "Option::is_none")]
    pub nameserver_policy: Option<RawNameserverPolicy>,
    /// Ordered DNS wire responses (meow extension, see the response-policy spec).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub response_rules: Option<Vec<RawDnsResponseRule>>,
    /// Confine queries matching a `nameserver-policy` key to that entry's
    /// nameservers: their answer is used as-is — or the query fails —
    /// instead of escalating through the `fallback-filter` domain gate,
    /// its `ipcidr`/geoip rejection, or the main/`fallback:` tiers
    /// (mihomo `ipExchange` parity, which returns right after a
    /// `matchPolicy` hit). A matched domain therefore also bypasses the
    /// fallback-filter's poisoned-answer checks — confining a zone to a
    /// private upstream means trusting that upstream's answers. The flag
    /// is policy-wide (per-key exclusivity is not offered) and also
    /// constrains `direct-nameserver` lookups when
    /// `direct-nameserver-follow-policy` is on. Defaults to true.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub nameserver_policy_exclusive: Option<bool>,
    /// Controls when the `fallback:` nameservers replace the primary result.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fallback_filter: Option<RawFallbackFilter>,
    /// mihomo `prefer-h3`: every `https://` nameserver prefers HTTP/3 and
    /// falls back to HTTP/1.1 when the QUIC exchange fails. A per-entry
    /// `?h3=true` overrides it (HTTP/3 only), `?h3=false` turns it off, and
    /// `?h3=prefer` opts a single entry in without the global flag.
    ///
    /// Requires a build with the `dns-quic` feature (meow-config forwards it
    /// to `meow-dns/quic-dns`); without it, a config
    /// that asks for HTTP/3 is a hard load error rather than a silent
    /// downgrade (ADR-0002 Class A).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub prefer_h3: Option<bool>,
    /// Unmodelled keys — warned on by `validation` (issue #974).
    #[serde(flatten)]
    pub extra: BTreeMap<String, UnknownYamlValue>,
}

/// A nameserver-policy value: either a single URL string or a list of URLs.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
#[serde(untagged)]
pub enum RawNspValue {
    One(String),
    Many(Vec<String>),
}

impl RawNspValue {
    pub fn as_urls(&self) -> Vec<&str> {
        match self {
            RawNspValue::One(s) => vec![s.as_str()],
            RawNspValue::Many(v) => v.iter().map(String::as_str).collect(),
        }
    }
}

/// One ordered response rule. Invalid fields fail loading even outside strict mode.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct RawDnsResponseRule {
    #[serde(rename = "match")]
    pub matcher: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub types: Option<Vec<String>>,
    pub action: RawDnsResponseAction,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub address: Option<std::net::IpAddr>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ttl: Option<u32>,
}

#[derive(Serialize, Deserialize, Debug, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum RawDnsResponseAction {
    #[serde(rename = "nodata")]
    NoData,
    Refused,
    Address,
    FakeIp,
    Forward,
}

/// The raw `nameserver-policy:` map, kept in YAML document order: that
/// order IS the lookup priority. The built `NameserverPolicy` walks its
/// arms in this order and the first match wins (mihomo
/// `parseNameServerPolicy` parity — a `rule-set:`/`geosite:` key written
/// before a domain key shadows it).
///
/// A YAML-literal duplicate key is a hard parse error, not a fold:
/// every production ingest path (`-f`/`-t`, `--config-string`,
/// `PUT /configs`) funnels through [`crate::parse_raw_yaml`], whose
/// serde-saphyr parser rejects the document with
/// `duplicate mapping key: …` before this map is built. The
/// `IndexMap::insert` fold — first position kept, last value wins, the
/// same collapse mihomo's `orderedmap.Set` produces — only decides
/// duplicates from non-literal sources: a programmatically built map,
/// or segments of one comma-mixed key expanding in place.
///
/// Warning: `IndexMap`'s `PartialEq` is order-INSENSITIVE — `==` cannot
/// tell a pure key reorder apart from identity. Any comparison where
/// order matters (e.g. `dns_inputs_equal` in meow-api) must compare
/// `iter()` pairwise instead.
pub type RawNameserverPolicy = IndexMap<String, RawNspValue>;

/// `fallback-filter` YAML block.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Default)]
#[serde(rename_all = "kebab-case")]
pub struct RawFallbackFilter {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub geoip: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub geoip_code: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ipcidr: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub domain: Option<Vec<String>>,
    /// Unmodelled keys — warned on by `validation` (issue #974).
    #[serde(flatten)]
    pub extra: BTreeMap<String, UnknownYamlValue>,
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Default)]
#[serde(rename_all = "kebab-case")]
pub struct RawProxyGroup {
    pub name: String,
    #[serde(rename = "type")]
    pub group_type: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub proxies: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub chain_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub interval: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tolerance: Option<u16>,
    #[serde(
        default,
        deserialize_with = "deserialize_status_or_int",
        skip_serializing_if = "Option::is_none"
    )]
    pub expected_status: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub strategy: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lazy: Option<bool>,
    #[serde(rename = "use", skip_serializing_if = "Option::is_none")]
    pub use_providers: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub filter: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exclude_filter: Option<String>,
    #[serde(
        default,
        deserialize_with = "deserialize_string_or_seq",
        skip_serializing_if = "Option::is_none"
    )]
    pub exclude_type: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub include_all: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub include_all_proxies: Option<bool>,
    /// Upstream's providers-only alias — identical to `include-all` here
    /// (our `include-all` never pulls statics; `include-all-proxies` does).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub include_all_providers: Option<bool>,
    /// mihomo `hidden:` — asks GUIs to leave the group out of their group
    /// list. Reported on the group in `GET /proxies`; routing ignores it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hidden: Option<bool>,
    /// mihomo `icon:` — an image URL, path or inline SVG a GUI shows for
    /// the group. Reported on the group in `GET /proxies`; routing ignores
    /// it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub icon: Option<String>,
    /// Keys no field above models land here — `validation` warns on them
    /// (e.g. `test-timeout`, which mihomo spells `timeout`; issue #974).
    #[serde(flatten)]
    pub extra: BTreeMap<String, UnknownYamlValue>,
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
#[serde(rename_all = "kebab-case")]
pub struct RawProxyProvider {
    #[serde(rename = "type")]
    pub provider_type: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub interval: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub filter: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exclude_filter: Option<String>,
    #[serde(
        default,
        deserialize_with = "deserialize_string_or_seq",
        skip_serializing_if = "Option::is_none"
    )]
    pub exclude_type: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub health_check: Option<RawHealthCheck>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub header: Option<HashMap<String, StringOrList>>,
    /// Opt-in: allow `plugin:` fields on this provider's nodes to name
    /// external SIP003 executables. Off by default — provider content is
    /// remote-controlled and the plugin name reaches `Command::new`
    /// (issue #513). mihomo has no external-plugin mechanism, so no
    /// mihomo subscription relies on it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub allow_external_plugin: Option<bool>,
    /// mihomo `proxy:` — route this provider's fetches through a named
    /// proxy/group, resolved against the live route map at fetch time
    /// (issue #625). `DIRECT` or absent fetches directly.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub proxy: Option<String>,
    /// mihomo `dialer-proxy` — chain every node in this provider through the
    /// named front hop. Upstream writes it into each node's mapping
    /// unconditionally, so it overrides node-level `dialer-proxy` fields
    /// (and is itself overridden by `override.dialer-proxy`) (issue #489).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dialer_proxy: Option<String>,
    /// mihomo `override:` block — provider-level defaults applied to every
    /// node unconditionally (`OverrideSchema.Apply` writes last, so it
    /// outranks node-level fields). Only `dialer-proxy` is honoured
    /// (issue #489); other keys warn at load time.
    #[serde(rename = "override", skip_serializing_if = "Option::is_none")]
    pub override_: Option<HashMap<String, serde_json::Value>>,
    /// Inline payload: list of proxy node mappings (only for `type: inline`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub payload: Option<Vec<HashMap<String, serde_json::Value>>>,
    /// Unmodelled keys — warned on by `validation` (issue #974).
    #[serde(flatten)]
    pub extra: BTreeMap<String, UnknownYamlValue>,
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
#[serde(rename_all = "kebab-case")]
pub struct RawHealthCheck {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub enable: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub interval: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub timeout: Option<u64>,
    #[serde(
        default,
        deserialize_with = "deserialize_status_or_int",
        skip_serializing_if = "Option::is_none"
    )]
    pub expected_status: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lazy: Option<bool>,
    /// Unmodelled keys — warned on by `validation` (issue #974).
    #[serde(flatten)]
    pub extra: BTreeMap<String, UnknownYamlValue>,
}

/// A single entry in the top-level `rule-providers:` map.
///
/// `interval` is the refresh period in seconds for HTTP providers (0 =
/// loaded once at startup); ignored (warn) for `file` providers and
/// rejected — provider fails to load, fatal under `strict: true` — for
/// `inline` providers.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
#[serde(rename_all = "kebab-case")]
pub struct RawRuleProvider {
    #[serde(rename = "type")]
    pub provider_type: String, // "http" | "file" | "inline"
    pub behavior: String, // "domain" | "ipcidr" | "classical"
    #[serde(skip_serializing_if = "Option::is_none")]
    pub format: Option<String>, // "yaml" (default) | "text" | "mrs"
    #[serde(skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub interval: Option<u64>,
    /// mihomo-compatible download policy for http providers (issue #377):
    /// the name of a proxy or group to route this provider's fetches
    /// through, or `DIRECT` to force a direct fetch. Absent = the global
    /// default (the first proxy in `proxies:`, direct when none).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub proxy: Option<String>,
    /// Custom HTTP request headers for http providers (mihomo
    /// `map[string][]string`; the single-string form is also accepted).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub header: Option<HashMap<String, StringOrList>>,
    /// Inline payload: list of rule strings (only for type=inline).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub payload: Option<Vec<String>>,
    /// Unmodelled keys — warned on by `validation` (issue #974).
    #[serde(flatten)]
    pub extra: BTreeMap<String, UnknownYamlValue>,
}

/// `traffic-ledger:` section.
#[derive(Serialize, Deserialize, Debug, Clone, Default, PartialEq)]
#[serde(rename_all = "kebab-case")]
pub struct RawTrafficLedger {
    /// Record traffic under `<home>/traffic/`. Default true.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub enable: Option<bool>,
    /// Record the hosts traffic went to. Default true.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hosts: Option<bool>,
    /// Record the app that opened each flow: the package name on Android,
    /// the owning process of a flow from this host elsewhere, looked up
    /// for every such flow. Default true.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub apps: Option<bool>,
    /// Unmodelled keys — warned on by `validation` (issue #974).
    #[serde(flatten)]
    pub extra: BTreeMap<String, UnknownYamlValue>,
}

// `serde_json::Value` cannot derive `Eq` but never holds NaN, so its
// `PartialEq` is reflexive — the impl stays valid with `extra` present.
impl Eq for RawTrafficLedger {}

impl RawTrafficLedger {
    /// The effective `traffic-ledger.enable` of a config.
    pub fn enabled(raw: Option<&Self>) -> bool {
        raw.and_then(|ledger| ledger.enable).unwrap_or(true)
    }

    /// The ledger options of a config.
    pub fn options(raw: Option<&Self>) -> meow_common::traffic_ledger::Options {
        meow_common::traffic_ledger::Options {
            hosts: raw.and_then(|ledger| ledger.hosts).unwrap_or(true),
            apps: raw.and_then(|ledger| ledger.apps).unwrap_or(true),
        }
    }
}

/// `logbook:` section.
#[derive(Serialize, Deserialize, Debug, Clone, Default, PartialEq)]
#[serde(rename_all = "kebab-case")]
pub struct RawLogbook {
    /// Record events under `<home>/logbook/`. Default true.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub enable: Option<bool>,
    /// Unmodelled keys — warned on by `validation` (issue #974).
    #[serde(flatten)]
    pub extra: BTreeMap<String, UnknownYamlValue>,
}

// Same `serde_json::Value`-in-`Eq` justification as `RawTrafficLedger`.
impl Eq for RawLogbook {}

impl RawLogbook {
    /// The effective `logbook.enable` of a config.
    pub fn enabled(raw: Option<&Self>) -> bool {
        raw.and_then(|logbook| logbook.enable).unwrap_or(true)
    }
}

#[derive(Serialize, Deserialize, Debug, Clone, Default, PartialEq)]
#[serde(rename_all = "kebab-case")]
pub struct RawSniffer {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub enable: Option<bool>,
    /// Peek timeout in milliseconds (1–60000, default 100).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub timeout: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parse_pure_ip: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub override_destination: Option<bool>,
    /// Accepted; respected when fake-ip mode is enabled. When true and the
    /// destination IP is a fake-IP allocation, the sniffer skips peek and
    /// trusts the fake-IP reverse mapping. Currently unused (the tunnel's
    /// `pre_handle_metadata` always consults the reverse map regardless), so
    /// this flag is parsed and ignored for upstream-config compatibility.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub force_dns_mapping: Option<bool>,
    /// Protocol → port list map. Recognised keys: `TLS`, `HTTP`, `QUIC`
    /// (TUN UDP flows; v1 and v2, no draft-29).
    #[serde(
        default,
        deserialize_with = "deserialize_sniff_map",
        skip_serializing_if = "Option::is_none"
    )]
    pub sniff: Option<HashMap<String, RawSniffProtocol>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub force_domain: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub skip_domain: Option<Vec<String>>,
    /// Unmodelled keys — warned on by `validation` (issue #974).
    #[serde(flatten)]
    pub extra: BTreeMap<String, UnknownYamlValue>,
}

#[derive(Serialize, Deserialize, Debug, Clone, Default, PartialEq)]
#[serde(rename_all = "kebab-case")]
pub struct RawSniffProtocol {
    #[serde(
        default,
        deserialize_with = "deserialize_port_list",
        skip_serializing_if = "Option::is_none"
    )]
    pub ports: Option<Vec<u16>>,
    /// Unmodelled keys — warned on by `validation` (issue #974).
    #[serde(flatten)]
    pub extra: BTreeMap<String, UnknownYamlValue>,
}

/// Cumulative cap on expanded sniff port entries: the u16 space holds at
/// most 65,536 values and the consumer dedups into a `HashMap`, so a larger
/// `Vec` is pure waste. `sniff:` is a map with caller-chosen keys — without
/// this bound, N ranged entries expand to N × 128 KiB of `u16`s at YAML
/// deserialize time, before any validation runs (issue #648 review).
const MAX_SNIFF_PORT_ENTRIES: usize = u16::MAX as usize + 1;

/// `sniff:` keys are caller-chosen strings; each entry can carry a full
/// 65,536-port `Vec` (128 KiB), so the key count must also be bounded at
/// deserialize time — recognised protocols number in single digits, 32 is
/// generous headroom for forward-compat keys (issue #648 review).
const MAX_SNIFF_MAP_ENTRIES: usize = 32;

fn deserialize_sniff_map<'de, D>(
    deserializer: D,
) -> Result<Option<HashMap<String, RawSniffProtocol>>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    use serde::de::{MapAccess, Visitor};
    use std::fmt;

    struct SniffMapVisitor;
    impl<'de> Visitor<'de> for SniffMapVisitor {
        type Value = Option<HashMap<String, RawSniffProtocol>>;

        fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
            f.write_str("a protocol → port-list map")
        }

        fn visit_none<E: serde::de::Error>(self) -> Result<Self::Value, E> {
            Ok(None)
        }

        fn visit_unit<E: serde::de::Error>(self) -> Result<Self::Value, E> {
            Ok(None)
        }

        fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
            let mut out = HashMap::new();
            // Count iterations, not distinct keys: a repeated key still
            // materializes its value's port Vec, so the loop bound must
            // cap parses, not insertions.
            for _ in 0..MAX_SNIFF_MAP_ENTRIES {
                let Some(key) = map.next_key::<String>()? else {
                    return Ok(Some(out));
                };
                out.insert(key, map.next_value::<RawSniffProtocol>()?);
            }
            // Bound the key count *before* deserializing the (N+1)th value —
            // a post-materialization `map.len()` check would still let N
            // caller-chosen keys each expand a 128 KiB port Vec first.
            if map.next_key::<serde::de::IgnoredAny>()?.is_some() {
                return Err(serde::de::Error::custom(format!(
                    "sniff map exceeds {MAX_SNIFF_MAP_ENTRIES} entries"
                )));
            }
            Ok(Some(out))
        }
    }

    deserializer.deserialize_any(SniffMapVisitor)
}

fn deserialize_port_list<'de, D>(deserializer: D) -> Result<Option<Vec<u16>>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    use serde::de::{self, SeqAccess, Visitor};
    use std::fmt;

    struct PortListVisitor;

    impl<'de> Visitor<'de> for PortListVisitor {
        type Value = Option<Vec<u16>>;

        fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
            f.write_str("a list of ports or port ranges (e.g. [80, \"8080-8880\"])")
        }

        fn visit_none<E: de::Error>(self) -> Result<Self::Value, E> {
            Ok(None)
        }

        fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
            Ok(None)
        }

        fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
            let mut ports = Vec::new();
            while let Some(item) = seq.next_element::<serde_json::Value>()? {
                match item {
                    serde_json::Value::Number(n) => {
                        let p = n
                            .as_u64()
                            .and_then(|v| u16::try_from(v).ok())
                            .ok_or_else(|| de::Error::custom(format!("invalid port: {n}")))?;
                        if ports.len() >= MAX_SNIFF_PORT_ENTRIES {
                            return Err(de::Error::custom(format!(
                                "port list expands beyond {MAX_SNIFF_PORT_ENTRIES} entries"
                            )));
                        }
                        ports.push(p);
                    }
                    serde_json::Value::String(s) => {
                        if let Some((start_s, end_s)) = s.split_once('-') {
                            let start: u16 = start_s.trim().parse().map_err(|_| {
                                de::Error::custom(format!("invalid port range start: {start_s}"))
                            })?;
                            let end: u16 = end_s.trim().parse().map_err(|_| {
                                de::Error::custom(format!("invalid port range end: {end_s}"))
                            })?;
                            if start > end {
                                return Err(de::Error::custom(format!(
                                    "invalid port range: {start}-{end}"
                                )));
                            }
                            let span = end as usize - start as usize + 1;
                            if ports.len() + span > MAX_SNIFF_PORT_ENTRIES {
                                return Err(de::Error::custom(format!(
                                    "port list expands beyond {MAX_SNIFF_PORT_ENTRIES} entries"
                                )));
                            }
                            ports.extend(start..=end);
                        } else {
                            let p: u16 = s
                                .trim()
                                .parse()
                                .map_err(|_| de::Error::custom(format!("invalid port: {s}")))?;
                            if ports.len() >= MAX_SNIFF_PORT_ENTRIES {
                                return Err(de::Error::custom(format!(
                                    "port list expands beyond {MAX_SNIFF_PORT_ENTRIES} entries"
                                )));
                            }
                            ports.push(p);
                        }
                    }
                    other => {
                        return Err(de::Error::custom(format!(
                            "expected port number or range string, got: {other:?}"
                        )));
                    }
                }
            }
            Ok(Some(ports))
        }
    }

    deserializer.deserialize_any(PortListVisitor)
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
#[serde(rename_all = "kebab-case")]
pub struct RawSubscription {
    pub name: String,
    pub url: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub interval: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_updated: Option<i64>,
    /// Route this subscription's fetches through the named proxy/group,
    /// resolved against the live route map at fetch time — the same
    /// semantics as proxy-provider `proxy:` (issue #625). `DIRECT` or
    /// absent fetches directly.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_subscription_proxy"
    )]
    pub proxy: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prepend_rules: Option<bool>,
    /// Names/rules this subscription's last fetch contributed to
    /// `proxies:`/`proxy-groups:`/`rules:` — subscription apply is a
    /// contribution merge (issue #640): only these tracked entries are
    /// replaced on refresh or removed on `DELETE`, so local content and
    /// sibling subscriptions survive. Empty for configs written before
    /// the tracking existed; those entries are kept rather than wiped.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub applied_proxies: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub applied_groups: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub applied_rules: Vec<String>,
    /// Unmodelled keys — warned on by `validation` (issue #974).
    #[serde(flatten)]
    pub extra: BTreeMap<String, UnknownYamlValue>,
}

/// `subscriptions[].proxy`: absent/`""` → unset (fetches direct); a
/// whitespace-only value is a typo, not a clear — reject it (issue #625
/// review). This is stricter than provider whitespace handling, which can
/// warn-and-skip under lenient mode: serde cannot see `strict` (same
/// document), so the rejection is unconditional. Values are stored
/// trimmed so `" name "` normalizes to `name`.
fn deserialize_subscription_proxy<'de, D>(d: D) -> Result<Option<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    match Option::<String>::deserialize(d)? {
        None => Ok(None),
        Some(s) if s.trim().is_empty() => {
            if s.is_empty() {
                Ok(None)
            } else {
                Err(serde::de::Error::custom(
                    "subscription 'proxy' must be a proxy/group name — whitespace-only is not valid",
                ))
            }
        }
        Some(s) => Ok(Some(s.trim().to_string())),
    }
}

#[cfg(test)]
mod tests {
    use super::{RawConfig, RawHealthCheck, RawProxyGroup, RawSubscription};

    #[test]
    fn subscription_proxy_normalization_matrix() {
        let parse = |yaml: &str| {
            serde_saphyr::from_str::<RawSubscription>(yaml)
                .unwrap()
                .proxy
        };

        assert_eq!(parse("name: s\nurl: http://x\n"), None);
        assert_eq!(parse("name: s\nurl: http://x\nproxy: null\n"), None);
        assert_eq!(parse("name: s\nurl: http://x\nproxy: ''\n"), None);
        assert_eq!(
            parse("name: s\nurl: http://x\nproxy: front\n").as_deref(),
            Some("front")
        );
        assert_eq!(
            parse("name: s\nurl: http://x\nproxy: ' front '\n").as_deref(),
            Some("front"),
            "values are stored trimmed"
        );
        assert_eq!(
            parse("name: s\nurl: http://x\nproxy: DIRECT\n").as_deref(),
            Some("DIRECT"),
            "DIRECT stays a value — it is resolved, not erased, at fetch time"
        );
        let err =
            serde_saphyr::from_str::<RawSubscription>("name: s\nurl: http://x\nproxy: '   '\n")
                .expect_err("whitespace-only proxy must fail the parse");
        assert!(
            err.to_string().contains("whitespace-only"),
            "unexpected: {err}"
        );
    }

    #[test]
    fn expected_status_accepts_integer_scalar() {
        // issue #390: docs promise `expected-status: 204` (integer); it used
        // to fail with "invalid type: integer `204`, expected a string".
        let group: RawProxyGroup =
            serde_saphyr::from_str("name: auto\ntype: url-test\nexpected-status: 204\n").unwrap();
        assert_eq!(group.expected_status.as_deref(), Some("204"));

        let hc: RawHealthCheck =
            serde_saphyr::from_str("enable: true\nexpected-status: 204\n").unwrap();
        assert_eq!(hc.expected_status.as_deref(), Some("204"));
    }

    #[test]
    fn expected_status_accepts_string_forms() {
        let group: RawProxyGroup =
            serde_saphyr::from_str("name: auto\ntype: url-test\nexpected-status: \"200-299\"\n")
                .unwrap();
        assert_eq!(group.expected_status.as_deref(), Some("200-299"));

        let hc: RawHealthCheck =
            serde_saphyr::from_str("enable: true\nexpected-status: \"204\"\n").unwrap();
        assert_eq!(hc.expected_status.as_deref(), Some("204"));
    }

    #[test]
    fn expected_status_absent_is_none() {
        let group: RawProxyGroup = serde_saphyr::from_str("name: auto\ntype: url-test\n").unwrap();
        assert_eq!(group.expected_status, None);

        let hc: RawHealthCheck = serde_saphyr::from_str("enable: true\n").unwrap();
        assert_eq!(hc.expected_status, None);
    }

    #[test]
    fn tcp_connect_timeout_parses_from_kebab_yaml() {
        let raw: RawConfig = serde_saphyr::from_str("tcp-connect-timeout: 10\n").unwrap();
        assert_eq!(raw.tcp_connect_timeout, Some(10));
    }

    #[test]
    fn tcp_connect_timeout_defaults_to_none() {
        let raw: RawConfig = serde_saphyr::from_str("mixed-port: 7890\n").unwrap();
        assert_eq!(raw.tcp_connect_timeout, None);
    }

    #[test]
    fn sniff_port_range_at_bound_is_accepted() {
        let raw: RawConfig =
            serde_saphyr::from_str("sniffer:\n  sniff:\n    TLS:\n      ports: [\"0-65535\"]\n")
                .unwrap();
        assert_eq!(
            raw.sniffer
                .and_then(|s| s.sniff)
                .and_then(|m| m.get("TLS").cloned())
                .and_then(|p| p.ports)
                .map(|v| v.len()),
            Some(65536)
        );
    }

    #[test]
    fn sniff_port_list_rejects_cumulative_expansion() {
        // Two full ranges = 131,072 entries — same primitive hy2's
        // `MAX_HOP_PORT_ENTRIES` already bounds (issue #648 review).
        let err = serde_saphyr::from_str::<RawConfig>(
            "sniffer:\n  sniff:\n    TLS:\n      ports: [\"0-65535\", \"0-1\"]\n",
        )
        .unwrap_err();
        assert!(err.to_string().contains("expands beyond"), "msg: {err}");

        // Scalar pushes are bound too — 65,537 valid u16 entries.
        let many = std::iter::once(80)
            .chain(0..=65535u32)
            .map(|p| p.to_string())
            .collect::<Vec<_>>()
            .join(",");
        let err = serde_saphyr::from_str::<RawConfig>(&format!(
            "sniffer:\n  sniff:\n    TLS:\n      ports: [{many}]\n"
        ))
        .unwrap_err();
        assert!(err.to_string().contains("expands beyond"), "msg: {err}");
    }

    #[test]
    fn sniff_map_rejects_arbitrary_key_fanout() {
        // 33 caller-chosen keys × a full range each would demand ~4 MiB of
        // u16s during deserialization — before any validation runs.
        let mut yaml = String::from("sniffer:\n  sniff:\n");
        for i in 0..33 {
            use std::fmt::Write as _;
            let _ = write!(yaml, "    K{i}:\n      ports: [80]\n");
        }
        let err = serde_saphyr::from_str::<RawConfig>(&yaml).unwrap_err();
        assert!(err.to_string().contains("exceeds 32"), "msg: {err}");
    }

    #[test]
    fn sniff_map_at_bound_is_accepted() {
        let mut yaml = String::from("sniffer:\n  sniff:\n");
        for i in 0..32 {
            use std::fmt::Write as _;
            let _ = write!(yaml, "    K{i}:\n      ports: [80]\n");
        }
        let raw: RawConfig = serde_saphyr::from_str(&yaml).unwrap();
        assert_eq!(raw.sniffer.and_then(|s| s.sniff).map(|m| m.len()), Some(32));
    }

    #[test]
    fn sniff_map_count_fires_before_33rd_value() {
        // The 33rd key carries a value that is itself invalid; the count
        // check must fire first — proving the value is never materialized
        // (where it could have carried a 128 KiB port expansion instead).
        let mut yaml = String::from("sniffer:\n  sniff:\n");
        for i in 0..32 {
            use std::fmt::Write as _;
            let _ = write!(yaml, "    K{i}:\n      ports: [80]\n");
        }
        yaml.push_str("    K32:\n      ports: [notaport]\n");
        let err = serde_saphyr::from_str::<RawConfig>(&yaml).unwrap_err();
        assert!(err.to_string().contains("exceeds 32"), "msg: {err}");
    }
}
