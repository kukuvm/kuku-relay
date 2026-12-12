#![forbid(unsafe_code)]
//! Security-bounded forward-compatible KRP extension containers (`RelayExtBag` & `RelayExtPayload`).
//!
//! Enforces streaming depth, key-count, array-length, byte-budget, prototype-pollution, and
//! reserved-key anti-shadowing invariants during deserialization before allocating unbounded trees.

use std::fmt;

use serde::de::{self, DeserializeSeed, Deserializer, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Serialize, Serializer};

pub const MAX_EXT_DEPTH: usize = 6;
pub const MAX_EXT_KEYS_PER_MAP: usize = 64;
pub const MAX_EXT_ARRAY_LEN: usize = 128;
pub const MAX_EXT_KEY_LEN: usize = 64;
pub const MAX_SIGNAL_EXT_BYTES: usize = 16 * 1024;
pub const MAX_DIRECTORY_EXT_BYTES: usize = 4 * 1024;
pub const MAX_TARGETS_JSON_BYTES: usize = 32 * 1024;

pub const FORBIDDEN_PROTO_KEYS: &[&str] = &["__proto__", "constructor", "prototype"];

pub const RESERVED_AUTHORITATIVE_KEYS: &[&str] = &[
    "device_id",
    "peer_code",
    "observed_ip",
    "observed_wan_ip",
    "online",
    "last_seen_ms",
    "from_device_id",
    "target_device_id",
    "type",
    "payload",
    "role",
    "token",
    "ok",
    "punched",
];

#[inline]
pub fn is_forbidden_proto_key(key: &str) -> bool {
    FORBIDDEN_PROTO_KEYS.contains(&key)
}

#[inline]
pub fn is_reserved_authoritative_key(key: &str) -> bool {
    RESERVED_AUTHORITATIVE_KEYS.contains(&key)
}

#[inline]
pub fn validate_ext_map_key(key: &str) -> Result<(), &'static str> {
    if key.is_empty() || key.len() > MAX_EXT_KEY_LEN {
        return Err("extension key length must be 1..=64 bytes");
    }
    if key.chars().any(|c| c.is_control()) {
        return Err("extension key must not contain control characters");
    }
    if is_forbidden_proto_key(key) {
        return Err("forbidden prototype-pollution key in extension payload");
    }
    Ok(())
}

#[inline]
pub fn is_valid_ext_schema(schema: &str) -> bool {
    !schema.is_empty()
        && schema.len() <= 96
        && schema
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'-'))
}

#[inline]
fn charge_budget(used: &mut usize, add: usize, max_bytes: usize) -> Result<(), &'static str> {
    *used = used.saturating_add(add);
    if *used > max_bytes {
        Err("extension payload exceeds maximum byte budget")
    } else {
        Ok(())
    }
}

struct BoundedKeySeed<'a> {
    used_bytes: &'a mut usize,
    max_bytes: usize,
}

impl<'de> DeserializeSeed<'de> for BoundedKeySeed<'_> {
    type Value = String;

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct KeyVisitor<'a> {
            used_bytes: &'a mut usize,
            max_bytes: usize,
        }

        impl Visitor<'_> for KeyVisitor<'_> {
            type Value = String;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a bounded string object key (1..=64 bytes, no control chars)")
            }

            fn visit_str<E>(self, v: &str) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                validate_ext_map_key(v).map_err(E::custom)?;
                charge_budget(self.used_bytes, v.len() + 3, self.max_bytes).map_err(E::custom)?;
                Ok(v.to_owned())
            }

            fn visit_string<E>(self, v: String) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                validate_ext_map_key(&v).map_err(E::custom)?;
                charge_budget(self.used_bytes, v.len() + 3, self.max_bytes).map_err(E::custom)?;
                Ok(v)
            }
        }

        deserializer.deserialize_str(KeyVisitor {
            used_bytes: self.used_bytes,
            max_bytes: self.max_bytes,
        })
    }
}

struct BoundedValueSeed<'a> {
    depth: usize,
    used_bytes: &'a mut usize,
    max_bytes: usize,
}

impl<'de> DeserializeSeed<'de> for BoundedValueSeed<'_> {
    type Value = serde_json::Value;

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct ValueVisitor<'a> {
            depth: usize,
            used_bytes: &'a mut usize,
            max_bytes: usize,
        }

        impl<'de> Visitor<'de> for ValueVisitor<'_> {
            type Value = serde_json::Value;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a security-bounded JSON value")
            }

            fn visit_bool<E>(self, v: bool) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                charge_budget(self.used_bytes, if v { 4 } else { 5 }, self.max_bytes)
                    .map_err(E::custom)?;
                Ok(serde_json::Value::Bool(v))
            }

            fn visit_i64<E>(self, v: i64) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                charge_budget(self.used_bytes, 8, self.max_bytes).map_err(E::custom)?;
                Ok(serde_json::Value::Number(v.into()))
            }

            fn visit_i128<E>(self, v: i128) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                let i = i64::try_from(v).map_err(|_| E::custom("integer out of 64-bit range"))?;
                self.visit_i64(i)
            }

            fn visit_u64<E>(self, v: u64) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                charge_budget(self.used_bytes, 8, self.max_bytes).map_err(E::custom)?;
                Ok(serde_json::Value::Number(v.into()))
            }

            fn visit_u128<E>(self, v: u128) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                let u = u64::try_from(v).map_err(|_| E::custom("integer out of 64-bit range"))?;
                self.visit_u64(u)
            }

            fn visit_f64<E>(self, v: f64) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                charge_budget(self.used_bytes, 12, self.max_bytes).map_err(E::custom)?;
                let n = serde_json::Number::from_f64(v)
                    .ok_or_else(|| E::custom("non-finite float in extension payload"))?;
                Ok(serde_json::Value::Number(n))
            }

            fn visit_char<E>(self, v: char) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                let mut buf = [0u8; 4];
                self.visit_str(v.encode_utf8(&mut buf))
            }

            fn visit_str<E>(self, v: &str) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                charge_budget(self.used_bytes, v.len() + 2, self.max_bytes).map_err(E::custom)?;
                Ok(serde_json::Value::String(v.to_owned()))
            }

            fn visit_string<E>(self, v: String) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                charge_budget(self.used_bytes, v.len() + 2, self.max_bytes).map_err(E::custom)?;
                Ok(serde_json::Value::String(v))
            }

            fn visit_none<E>(self) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                charge_budget(self.used_bytes, 4, self.max_bytes).map_err(E::custom)?;
                Ok(serde_json::Value::Null)
            }

            fn visit_unit<E>(self) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                charge_budget(self.used_bytes, 4, self.max_bytes).map_err(E::custom)?;
                Ok(serde_json::Value::Null)
            }

            fn visit_some<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
            where
                D: Deserializer<'de>,
            {
                BoundedValueSeed {
                    depth: self.depth,
                    used_bytes: self.used_bytes,
                    max_bytes: self.max_bytes,
                }
                .deserialize(deserializer)
            }

            fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
            where
                A: SeqAccess<'de>,
            {
                let next_depth = self.depth + 1;
                if next_depth > MAX_EXT_DEPTH {
                    return Err(de::Error::custom(
                        "extension payload exceeds maximum nesting depth (6)",
                    ));
                }
                charge_budget(self.used_bytes, 2, self.max_bytes).map_err(de::Error::custom)?;
                let mut vec = Vec::with_capacity(seq.size_hint().unwrap_or(0).min(16));
                while let Some(elem) = seq.next_element_seed(BoundedValueSeed {
                    depth: next_depth,
                    used_bytes: self.used_bytes,
                    max_bytes: self.max_bytes,
                })? {
                    if vec.len() >= MAX_EXT_ARRAY_LEN {
                        return Err(de::Error::custom(
                            "extension array exceeds maximum length (128)",
                        ));
                    }
                    if !vec.is_empty() {
                        charge_budget(self.used_bytes, 1, self.max_bytes)
                            .map_err(de::Error::custom)?;
                    }
                    vec.push(elem);
                }
                Ok(serde_json::Value::Array(vec))
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: MapAccess<'de>,
            {
                let next_depth = self.depth + 1;
                if next_depth > MAX_EXT_DEPTH {
                    return Err(de::Error::custom(
                        "extension payload exceeds maximum nesting depth (6)",
                    ));
                }
                charge_budget(self.used_bytes, 2, self.max_bytes).map_err(de::Error::custom)?;
                let mut out = serde_json::Map::new();
                let mut seen_keys = 0usize;
                while let Some(key) = map.next_key_seed(BoundedKeySeed {
                    used_bytes: self.used_bytes,
                    max_bytes: self.max_bytes,
                })? {
                    seen_keys += 1;
                    if seen_keys > MAX_EXT_KEYS_PER_MAP {
                        return Err(de::Error::custom(
                            "extension object exceeds maximum keys per map (64)",
                        ));
                    }
                    if seen_keys > 1 {
                        charge_budget(self.used_bytes, 1, self.max_bytes)
                            .map_err(de::Error::custom)?;
                    }
                    let val = map.next_value_seed(BoundedValueSeed {
                        depth: next_depth,
                        used_bytes: self.used_bytes,
                        max_bytes: self.max_bytes,
                    })?;
                    out.insert(key, val);
                }
                Ok(serde_json::Value::Object(out))
            }
        }

        deserializer.deserialize_any(ValueVisitor {
            depth: self.depth,
            used_bytes: self.used_bytes,
            max_bytes: self.max_bytes,
        })
    }
}

/// Flattenable forward-compatible key-value extension bag with anti-shadowing & prototype-pollution guards.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RelayExtBag(serde_json::Map<String, serde_json::Value>);

impl RelayExtBag {
    pub fn new() -> Self {
        Self(serde_json::Map::new())
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.0.len()
    }

    #[inline]
    pub fn get(&self, key: &str) -> Option<&serde_json::Value> {
        self.0.get(key)
    }

    #[inline]
    pub fn contains_key(&self, key: &str) -> bool {
        self.0.contains_key(key)
    }

    #[inline]
    pub fn as_map(&self) -> &serde_json::Map<String, serde_json::Value> {
        &self.0
    }

    pub fn remove_keys(&mut self, keys: &[&str]) {
        for k in keys {
            self.0.remove(*k);
        }
    }

    pub fn strip_reserved_keys(&mut self) {
        self.0.retain(|k, _| !is_reserved_authoritative_key(k));
    }

    /// Clamps stored peer directory extension attributes to `<= MAX_DIRECTORY_EXT_BYTES` (4 KiB).
    pub fn clamp_to_directory_budget(&mut self) {
        self.strip_reserved_keys();
        if self.0.is_empty() {
            return;
        }
        if serde_json::to_vec(&self.0)
            .map(|b| b.len() <= MAX_DIRECTORY_EXT_BYTES)
            .unwrap_or(false)
        {
            return;
        }
        let mut kept = serde_json::Map::new();
        let mut total_bytes = 2usize; // `{}`
        let old = std::mem::take(&mut self.0);
        for (k, v) in old {
            let Ok(kb) = serde_json::to_vec(&k) else {
                continue;
            };
            let Ok(vb) = serde_json::to_vec(&v) else {
                continue;
            };
            let sep = usize::from(!kept.is_empty());
            let entry_len = sep + kb.len() + 1 + vb.len();
            if total_bytes.saturating_add(entry_len) <= MAX_DIRECTORY_EXT_BYTES {
                total_bytes += entry_len;
                kept.insert(k, v);
            }
        }
        self.0 = kept;
    }
}

impl Serialize for RelayExtBag {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        use serde::ser::SerializeMap;
        let count = self
            .0
            .keys()
            .filter(|k| !is_reserved_authoritative_key(k))
            .count();
        let mut map = serializer.serialize_map(Some(count))?;
        for (k, v) in &self.0 {
            if !is_reserved_authoritative_key(k) {
                map.serialize_entry(k, v)?;
            }
        }
        map.end()
    }
}

impl<'de> Deserialize<'de> for RelayExtBag {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct BagVisitor;

        impl<'de> Visitor<'de> for BagVisitor {
            type Value = RelayExtBag;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a security-bounded extension map")
            }

            fn visit_unit<E>(self) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                Ok(RelayExtBag::new())
            }

            fn visit_none<E>(self) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                Ok(RelayExtBag::new())
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: MapAccess<'de>,
            {
                let mut used_bytes = 2usize;
                let mut out = serde_json::Map::new();
                let mut seen_keys = 0usize;
                while let Some(key) = map.next_key_seed(BoundedKeySeed {
                    used_bytes: &mut used_bytes,
                    max_bytes: MAX_SIGNAL_EXT_BYTES,
                })? {
                    seen_keys += 1;
                    if seen_keys > MAX_EXT_KEYS_PER_MAP {
                        return Err(de::Error::custom(
                            "extension bag exceeds maximum keys per map (64)",
                        ));
                    }
                    if seen_keys > 1 {
                        charge_budget(&mut used_bytes, 1, MAX_SIGNAL_EXT_BYTES)
                            .map_err(de::Error::custom)?;
                    }
                    let val = map.next_value_seed(BoundedValueSeed {
                        depth: 1,
                        used_bytes: &mut used_bytes,
                        max_bytes: MAX_SIGNAL_EXT_BYTES,
                    })?;
                    if !is_reserved_authoritative_key(&key) {
                        out.insert(key, val);
                    }
                }
                Ok(RelayExtBag(out))
            }
        }

        deserializer.deserialize_map(BagVisitor)
    }
}

/// Security-bounded arbitrary JSON payload for `SelfHostedSignalEnvelope::KrpExtension`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelayExtPayload(pub serde_json::Value);

impl Default for RelayExtPayload {
    fn default() -> Self {
        Self(serde_json::Value::Object(serde_json::Map::new()))
    }
}

impl RelayExtPayload {
    #[inline]
    pub fn as_value(&self) -> &serde_json::Value {
        &self.0
    }

    #[inline]
    pub fn into_inner(self) -> serde_json::Value {
        self.0
    }
}

impl Serialize for RelayExtPayload {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        self.0.serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for RelayExtPayload {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let mut used_bytes = 0usize;
        let val = BoundedValueSeed {
            depth: 0,
            used_bytes: &mut used_bytes,
            max_bytes: MAX_SIGNAL_EXT_BYTES,
        }
        .deserialize(deserializer)?;
        Ok(Self(val))
    }
}

fn validate_value_tree(val: &serde_json::Value, depth: usize) -> Result<(), &'static str> {
    if depth > MAX_EXT_DEPTH {
        return Err("targets entry exceeds maximum nesting depth (6)");
    }
    match val {
        serde_json::Value::Null
        | serde_json::Value::Bool(_)
        | serde_json::Value::Number(_)
        | serde_json::Value::String(_) => Ok(()),
        serde_json::Value::Array(arr) => {
            if arr.len() > MAX_EXT_ARRAY_LEN {
                return Err("targets array exceeds maximum length (128)");
            }
            for item in arr {
                validate_value_tree(item, depth + 1)?;
            }
            Ok(())
        }
        serde_json::Value::Object(map) => {
            if map.len() > MAX_EXT_KEYS_PER_MAP {
                return Err("targets object exceeds maximum keys per map (64)");
            }
            for (k, v) in map {
                validate_ext_map_key(k)?;
                validate_value_tree(v, depth + 1)?;
            }
            Ok(())
        }
    }
}

/// Enforces `<= 64` items, `<= 32 KiB` serialized JSON budget, depth/collection bounds,
/// and prototype-pollution rejection on `targets: Vec<serde_json::Value>`.
pub fn validate_targets_bounded(targets: &[serde_json::Value]) -> Result<(), &'static str> {
    if targets.len() > 64 {
        return Err("targets count exceeds maximum bound (64)");
    }
    for item in targets {
        validate_value_tree(item, 1)?;
    }
    let encoded_len = serde_json::to_vec(targets)
        .map(|b| b.len())
        .map_err(|_| "failed to serialize targets")?;
    if encoded_len > MAX_TARGETS_JSON_BYTES {
        return Err("targets payload exceeds 32 KiB maximum budget");
    }
    Ok(())
}
