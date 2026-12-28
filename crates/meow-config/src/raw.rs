use indexmap::IndexMap;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};

/// Accepts mihomo's list form or legacy single-string form; untagged for config compatibility.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
#[serde(untagged)]
pub enum StringOrList {
    Single(String),
    List(Vec<String>),
}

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
    // Stable sort matches Go net/http key order while preserving declared per-name value order.
    pairs.sort_by(|a, b| a.0.cmp(&b.0));
    pairs
}

/// `users:` accepts an ordered `(user, pass)` mapping (`anytls`, preserving duplicate keys) or a value list (`vless`, validated per-entry by its builder).
#[derive(Debug, Clone, PartialEq)]
pub enum RawListenerUsers {
    Mapping(Vec<(String, String)>),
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
                // Read as Value first so YAML doesn't coerce non-string scalars (e.g. 123, ~) into strings.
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

/// Custom Serialize: Mapping must emit a YAML map (not a sequence of pairs) so PUT /configs round-trips.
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

/// Security/serde trap: reject explicit null (which would widen ACL to allow-all) while keeping absent=None vs Some([]) distinct; callers must use skip_serializing_if.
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

/// Normalize bare-integer YAML `expected-status` (e.g. `204`) into the string form the range parser expects.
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

/// Captures unknown YAML subtrees via deserialize_any, stringifying scalar nested map keys (which serde's Value visitor otherwise rejects).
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

/// Like UnknownYamlValue, but rejects .nan/.inf instead of silently coercing them to JSON null.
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

/// Coerces YAML scalars (int/bool/float) to String to match mihomo's weak decoder, rejecting containers.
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

struct WeakOrigin(String);

impl<'de> Deserialize<'de> for WeakOrigin {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        deserialize_weak_string(deserializer).map(|opt| WeakOrigin(opt.unwrap_or_default()))
    }
}

/// Matches upstream's allow-origins decode: accepts sequence of weak strings or null, rejects bare scalars.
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

/// Accepts YAML 1.1 legacy bool spellings (yes/no/on/off/y/n) while rejecting numbers and quoted "true"/"false", matching mihomo.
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

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Default)]
#[serde(rename_all = "kebab-case")]
pub struct RawCors {
    #[serde(
        default,
        deserialize_with = "deserialize_allow_origins",
        skip_serializing_if = "Option::is_none"
    )]
    pub allow_origins: Option<Vec<String>>,
    #[serde(
        default,
        deserialize_with = "deserialize_legacy_bool",
        skip_serializing_if = "Option::is_none"
    )]
    pub allow_private_network: Option<bool>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, UnknownYamlValue>,
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Default)]
#[serde(rename_all = "kebab-case")]
pub struct RawTls {
    #[serde(
        default,
        deserialize_with = "deserialize_weak_string",
        skip_serializing_if = "Option::is_none"
    )]
    pub certificate: Option<String>,
    #[serde(
        default,
        deserialize_with = "deserialize_weak_string",
        skip_serializing_if = "Option::is_none"
    )]
    pub private_key: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_auth_type: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_auth_certificates: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ech_key: Option<serde_json::Value>,
    /// Upstream's misspelled key (sic); parsed and warn-ignored.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub custom_certifactes: Option<serde_json::Value>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, UnknownYamlValue>,
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Default)]
#[serde(rename_all = "kebab-case")]
pub struct RawGeoDataConfig {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mmdb_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub asn_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub geosite_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub auto_update: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub auto_update_interval: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub url: Option<RawGeoDataUrls>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub proxy: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub geodata_mode: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub geodata_loader: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub geoip_matcher: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub geosite_matcher: Option<serde_json::Value>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, UnknownYamlValue>,
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Default)]
#[serde(rename_all = "kebab-case")]
pub struct RawGeoDataUrls {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mmdb: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub asn: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub geosite: Option<String>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, UnknownYamlValue>,
}

/// Top-level `geox-url:` alias; `geoip` is accepted only for config-porting warnings (MMDB URL belongs in `mmdb`).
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
    #[serde(
        default,
        deserialize_with = "deserialize_weak_string",
        skip_serializing_if = "Option::is_none"
    )]
    pub external_controller_tls: Option<String>,
    #[serde(
        default,
        deserialize_with = "deserialize_weak_string",
        skip_serializing_if = "Option::is_none"
    )]
    pub external_controller_unix: Option<String>,
    #[serde(
        default,
        deserialize_with = "deserialize_weak_string",
        skip_serializing_if = "Option::is_none"
    )]
    pub external_controller_pipe: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub external_controller_cors: Option<RawCors>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tls: Option<RawTls>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub external_ui: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub external_ui_name: Option<String>,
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
    #[serde(
        default,
        serialize_with = "crate::surge_modules::serialize_entries",
        deserialize_with = "crate::surge_modules::deserialize_entries",
        skip_serializing_if = "Option::is_none"
    )]
    pub module: Option<Vec<crate::surge_modules::Entry>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub script: Option<crate::surge_modules::ScriptList>,
    #[serde(alias = "surge-mitm", skip_serializing_if = "Option::is_none")]
    pub mitm: Option<crate::surge_modules::Mitm>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rule_providers: Option<HashMap<String, RawRuleProvider>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sub_rules: Option<HashMap<String, Vec<String>>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub subscriptions: Option<Vec<RawSubscription>>,
    /// Absent (`None`) enforces strict rule/local-payload admission while allowing unsupported remote nodes; `true` promotes non-rule operator defects too.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub strict: Option<bool>,
    /// Linux: real TPROXY TCP listener (`firewall: false`, `transparent: true`,
    /// bound per `bind-address`/`allow-lan`; deployer owns the rules). Other
    /// platforms (macOS): legacy managed-REDIRECT shorthand bound to 127.0.0.1.
    /// Real TPROXY can also be declared explicitly with a `listeners:` `type:
    /// tproxy` entry and `transparent: true`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tproxy_port: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub redir_port: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tproxy_sni: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub routing_mark: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub interface_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unified_delay: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub health_check_lazy: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub global_client_fingerprint: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub global_ua: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tcp_connect_timeout: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tcp_concurrent: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub find_process_mode: Option<meow_common::ProcessLookupMode>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub connection_notes: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub logbook: Option<RawLogbook>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub traffic_ledger: Option<RawTrafficLedger>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hosts: Option<RawHosts>,
    #[serde(
        default,
        deserialize_with = "deserialize_sniffer",
        skip_serializing_if = "Option::is_none"
    )]
    pub sniffer: Option<RawSniffer>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub listeners: Option<Vec<RawListener>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub authentication: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub skip_auth_prefixes: Option<Vec<String>>,
    #[serde(
        default,
        deserialize_with = "deserialize_lan_acl",
        skip_serializing_if = "Option::is_none"
    )]
    pub lan_allowed_ips: Option<Vec<String>>,
    #[serde(
        default,
        deserialize_with = "deserialize_lan_acl",
        skip_serializing_if = "Option::is_none"
    )]
    pub lan_disallowed_ips: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub geodata: Option<RawGeoDataConfig>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub geox_url: Option<RawGeoXUrl>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub geo_auto_update: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub geo_update_interval: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub geodata_mode: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub geodata_loader: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub geosite_matcher: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tun: Option<RawTun>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_connections: Option<usize>,
    /// Inbound-only keepalive (distinct from outbound `keep-alive-*` below).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tcp_keepalive: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tcp_keepalive_idle: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tcp_keepalive_interval: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tcp_keepalive_probes: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tcp_idle_timeout: Option<u64>,
    // Captured explicitly to emit targeted misplacement warnings (these belong on `listeners:`/`tun:`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub firewall: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub udp: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub udp_timeout: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub keep_alive_idle: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub keep_alive_interval: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub disable_keep_alive: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub profile: Option<RawProfile>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ntp: Option<RawNtp>,
    /// Forward-compat capture (`BTreeMap` for deterministic save order); warned by validation.
    #[serde(flatten)]
    pub extra: BTreeMap<String, UnknownYamlValue>,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize, PartialEq)]
#[serde(default, rename_all = "kebab-case")]
pub struct RawProfile {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub store_selected: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub store_fake_ip: Option<bool>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, UnknownYamlValue>,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize, PartialEq)]
#[serde(default, rename_all = "kebab-case")]
pub struct RawNtp {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub enable: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub server: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub interval: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dialer_proxy: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub write_to_system: Option<bool>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, UnknownYamlValue>,
}

impl RawConfig {
    pub fn fake_ip_range(&self) -> Option<&str> {
        self.dns.as_ref()?.fake_ip_range.as_deref()
    }
}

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

/// Preserves YAML document order (collision winner); trap: `IndexMap::PartialEq` is order-insensitive, so order-sensitive callers must compare `iter()` pairwise.
pub type RawHosts = IndexMap<String, HostsValue>;

/// `PartialEq` backs config-commit TUN reconcile fallback when parsed `TunConfig` fails.
#[derive(Serialize, Deserialize, Debug, Clone, Default, PartialEq)]
#[serde(rename_all = "kebab-case")]
pub struct RawTun {
    #[serde(default)]
    pub enable: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub device: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mtu: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub inet4_address: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub auto_route: Option<RawAutoRoute>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub outbound_interface: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dns_hijack: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub udp_timeout: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub inet6_address: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stack: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub route_exclude_address: Option<serde_json::Value>,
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
    #[serde(flatten)]
    pub extra: BTreeMap<String, UnknownYamlValue>,
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
#[serde(untagged)]
pub enum RawAutoRoute {
    Enabled(bool),
    Mode(String),
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
#[serde(rename_all = "kebab-case")]
pub struct RawListener {
    pub name: String,
    #[serde(rename = "type")]
    pub listener_type: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub listen: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tproxy_sni: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub firewall: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub udp_timeout: Option<u64>,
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
    #[serde(skip_serializing_if = "Option::is_none")]
    pub proxy: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rule: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub routing_mark: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cipher: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub udp: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub simple_obfs: Option<RawSimpleObfs>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub transparent: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub private_key: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mtu: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub peers: Option<Vec<RawWgPeer>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub device: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stack: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dns_hijack: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub auto_route: Option<RawAutoRoute>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub outbound_interface: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub inet4_address: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub inet6_address: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub route_exclude_address: Option<serde_json::Value>,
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub users: Option<RawListenerUsers>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub certificate: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_auth_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_auth_cert: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ech_key: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub allow_insecure: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub padding_scheme: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub enable: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub decryption: Option<String>,
    /// Captured raw so shape errors include listener name instead of failing the whole config.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub alpn: Option<FiniteYamlValue>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reality_config: Option<FiniteYamlValue>,
    // Recognized upstream blocks captured to emit unsupported-feature warnings instead of landing in extra.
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
    #[serde(flatten)]
    pub extra: BTreeMap<String, UnknownYamlValue>,
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
#[serde(rename_all = "kebab-case")]
pub struct RawWgPeer {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub public_key: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub preshared_key: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub allowed_ips: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reserved: Option<serde_json::Value>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, UnknownYamlValue>,
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
#[serde(rename_all = "kebab-case")]
pub struct RawSimpleObfs {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enable: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mode: Option<String>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, UnknownYamlValue>,
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Default)]
#[serde(rename_all = "kebab-case")]
pub struct RawNftset {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ipv4: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ipv6: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub timeout: Option<u64>,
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
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ipv6: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nftset: Option<RawNftset>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub listen: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub enhanced_mode: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fake_ip_range: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fake_ip_range6: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fake_ip_filter_mode: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub store_fake_ip: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub default_nameserver: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub nameserver: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fallback: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub proxy_server_nameserver: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub proxy_server_nameserver_policy: Option<RawNameserverPolicy>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub direct_nameserver: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub direct_nameserver_follow_policy: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub respect_rules: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fake_ip_filter: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub use_hosts: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub use_system_hosts: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub nameserver_policy: Option<RawNameserverPolicy>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub response_rules: Option<Vec<RawDnsResponseRule>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub nameserver_policy_exclusive: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fallback_filter: Option<RawFallbackFilter>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub prefer_h3: Option<bool>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, UnknownYamlValue>,
}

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

/// Preserves YAML document order (first match wins); trap: `IndexMap::PartialEq` is order-insensitive, so compare `iter()` pairwise.
pub type RawNameserverPolicy = IndexMap<String, RawNspValue>;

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
    #[serde(skip_serializing_if = "Option::is_none")]
    pub include_all_providers: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hidden: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub icon: Option<String>,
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
    /// Security: opt-in only (off by default); remote `plugin:` reaches `Command::new`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub allow_external_plugin: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub proxy: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dialer_proxy: Option<String>,
    #[serde(rename = "override", skip_serializing_if = "Option::is_none")]
    pub override_: Option<HashMap<String, serde_json::Value>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub payload: Option<Vec<HashMap<String, serde_json::Value>>>,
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
    #[serde(flatten)]
    pub extra: BTreeMap<String, UnknownYamlValue>,
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
#[serde(rename_all = "kebab-case")]
pub struct RawRuleProvider {
    #[serde(rename = "type")]
    pub provider_type: String,
    pub behavior: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub format: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub interval: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub proxy: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub header: Option<HashMap<String, StringOrList>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub payload: Option<Vec<String>>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, UnknownYamlValue>,
}

#[derive(Serialize, Deserialize, Debug, Clone, Default, PartialEq)]
#[serde(rename_all = "kebab-case")]
pub struct RawTrafficLedger {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub enable: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hosts: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub apps: Option<bool>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, UnknownYamlValue>,
}

// Sound: serde_json::Value never holds NaN, so PartialEq is reflexive.
impl Eq for RawTrafficLedger {}

impl RawTrafficLedger {
    pub fn enabled(raw: Option<&Self>) -> bool {
        raw.and_then(|ledger| ledger.enable).unwrap_or(true)
    }

    pub fn options(raw: Option<&Self>) -> meow_common::traffic_ledger::Options {
        meow_common::traffic_ledger::Options {
            hosts: raw.and_then(|ledger| ledger.hosts).unwrap_or(true),
            apps: raw.and_then(|ledger| ledger.apps).unwrap_or(true),
        }
    }
}

#[derive(Serialize, Deserialize, Debug, Clone, Default, PartialEq)]
#[serde(rename_all = "kebab-case")]
pub struct RawLogbook {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub enable: Option<bool>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, UnknownYamlValue>,
}

// Sound: serde_json::Value never holds NaN, so PartialEq is reflexive.
impl Eq for RawLogbook {}

impl RawLogbook {
    pub fn enabled(raw: Option<&Self>) -> bool {
        raw.and_then(|logbook| logbook.enable).unwrap_or(true)
    }
}

#[derive(Serialize, Deserialize, Debug, Clone, Default, PartialEq)]
#[serde(rename_all = "kebab-case")]
pub struct RawSniffer {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub enable: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub timeout: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parse_pure_ip: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub override_destination: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub force_dns_mapping: Option<bool>,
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
    #[serde(flatten)]
    pub extra: BTreeMap<String, UnknownYamlValue>,
}

/// Cap expanded port lists at u16 space (65536) to prevent OOM DoS before validation.
const MAX_SNIFF_PORT_ENTRIES: usize = u16::MAX as usize + 1;

/// Cap sniff map keys before materializing 128 KiB port lists per key.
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
            // Count iterations, not distinct keys, so repeated YAML keys can't bypass the bound.
            for _ in 0..MAX_SNIFF_MAP_ENTRIES {
                let Some(key) = map.next_key::<String>()? else {
                    return Ok(Some(out));
                };
                out.insert(key, map.next_value::<RawSniffProtocol>()?);
            }
            // Check key limit before deserializing the (N+1)th value.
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
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_subscription_proxy"
    )]
    pub proxy: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prepend_rules: Option<bool>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub applied_proxies: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub applied_groups: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub applied_rules: Vec<String>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, UnknownYamlValue>,
}

/// Maps `""` to `None` while rejecting whitespace-only strings unconditionally (serde cannot see `strict` mode).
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
        let err = serde_saphyr::from_str::<RawConfig>(
            "sniffer:\n  sniff:\n    TLS:\n      ports: [\"0-65535\", \"0-1\"]\n",
        )
        .unwrap_err();
        assert!(err.to_string().contains("expands beyond"), "msg: {err}");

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
