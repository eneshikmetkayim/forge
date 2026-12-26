//! Serde deserializer over flattened configuration trees.
//!
//! Converts layered string configuration values into strongly-typed Rust structs
//! on demand (parsing booleans, integers, floats, enums, sequences, and nested
//! structs) while preserving string fields as raw strings.

use core::fmt;
use std::collections::BTreeMap;

use serde::de::{
    self, DeserializeOwned, DeserializeSeed, EnumAccess, IntoDeserializer, MapAccess, SeqAccess,
    VariantAccess, Visitor,
};

/// Internal error type used while deserializing a [`ConfigNode`] tree.
#[derive(Debug, Clone)]
pub(crate) struct DeError {
    message: String,
}

impl DeError {
    fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }

    pub(crate) fn into_message(self) -> String {
        self.message
    }
}

impl fmt::Display for DeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for DeError {}

impl de::Error for DeError {
    fn custom<T: fmt::Display>(msg: T) -> Self {
        Self::new(msg.to_string())
    }
}

/// Hierarchical representation rebuilt from flattened `:`-delimited keys.
#[derive(Debug, Clone)]
pub(crate) enum ConfigNode {
    /// A nested section or array indexed by segment name.
    Map(BTreeMap<String, Self>),
    /// A leaf scalar value stored as text.
    Scalar(String),
}

impl ConfigNode {
    /// Builds a root [`ConfigNode::Map`] from `(canonical_key, value)` pairs.
    pub(crate) fn from_entries<'a, I>(entries: I) -> Self
    where
        I: IntoIterator<Item = (&'a str, &'a str)>,
    {
        let mut root = Self::Map(BTreeMap::new());
        for (key, value) in entries {
            let segments: Vec<&str> = key.split(':').filter(|s| !s.is_empty()).collect();
            if !segments.is_empty() {
                root.insert_path(&segments, value.to_owned());
            }
        }
        root
    }

    fn insert_path(&mut self, segments: &[&str], value: String) {
        let Some((&first, rest)) = segments.split_first() else {
            return;
        };

        if !matches!(self, Self::Map(_)) {
            *self = Self::Map(BTreeMap::new());
        }

        if let Self::Map(map) = self {
            if rest.is_empty() {
                map.insert(first.to_owned(), Self::Scalar(value));
            } else {
                let child = map
                    .entry(first.to_owned())
                    .or_insert_with(|| Self::Map(BTreeMap::new()));
                child.insert_path(rest, value);
            }
        }
    }

    fn expect_scalar(&self, expected: &str) -> Result<&str, DeError> {
        match self {
            Self::Scalar(value) => Ok(value.as_str()),
            Self::Map(_) => Err(DeError::new(format!(
                "expected {expected}, found nested configuration section"
            ))),
        }
    }
}

/// Deserializes a [`ConfigNode`] tree into a target type `T`.
pub(crate) fn deserialize_node<T: DeserializeOwned>(node: ConfigNode) -> Result<T, DeError> {
    T::deserialize(node)
}

macro_rules! parse_number_method {
    ($fn_name:ident, $ty:ty, $visit_method:ident, $label:literal) => {
        fn $fn_name<V>(self, visitor: V) -> Result<V::Value, Self::Error>
        where
            V: Visitor<'de>,
        {
            let raw = self.expect_scalar($label)?;
            let parsed: $ty = raw.trim().parse().map_err(|err| {
                DeError::new(format!("failed to parse '{raw}' as {}: {err}", $label))
            })?;
            visitor.$visit_method(parsed)
        }
    };
}

impl<'de> de::Deserializer<'de> for ConfigNode {
    type Error = DeError;

    fn deserialize_any<V>(self, visitor: V) -> Result<V::Value, Self::Error>
    where
        V: Visitor<'de>,
    {
        match self {
            Self::Scalar(value) => visitor.visit_string(value),
            Self::Map(map) => visitor.visit_map(ConfigMapAccess::new(map)),
        }
    }

    fn deserialize_bool<V>(self, visitor: V) -> Result<V::Value, Self::Error>
    where
        V: Visitor<'de>,
    {
        let raw = self.expect_scalar("bool")?;
        let normalized = raw.trim().to_ascii_lowercase();
        let value = match normalized.as_str() {
            "true" => true,
            "false" => false,
            _ => {
                return Err(DeError::new(format!(
                    "failed to parse '{raw}' as bool (expected 'true' or 'false')"
                )));
            }
        };
        visitor.visit_bool(value)
    }

    parse_number_method!(deserialize_i8, i8, visit_i8, "i8");
    parse_number_method!(deserialize_i16, i16, visit_i16, "i16");
    parse_number_method!(deserialize_i32, i32, visit_i32, "i32");
    parse_number_method!(deserialize_i64, i64, visit_i64, "i64");
    parse_number_method!(deserialize_i128, i128, visit_i128, "i128");
    parse_number_method!(deserialize_u8, u8, visit_u8, "u8");
    parse_number_method!(deserialize_u16, u16, visit_u16, "u16");
    parse_number_method!(deserialize_u32, u32, visit_u32, "u32");
    parse_number_method!(deserialize_u64, u64, visit_u64, "u64");
    parse_number_method!(deserialize_u128, u128, visit_u128, "u128");
    parse_number_method!(deserialize_f32, f32, visit_f32, "f32");
    parse_number_method!(deserialize_f64, f64, visit_f64, "f64");

    fn deserialize_char<V>(self, visitor: V) -> Result<V::Value, Self::Error>
    where
        V: Visitor<'de>,
    {
        let raw = self.expect_scalar("char")?;
        let mut chars = raw.chars();
        match (chars.next(), chars.next()) {
            (Some(ch), None) => visitor.visit_char(ch),
            _ => Err(DeError::new(format!(
                "failed to parse '{raw}' as a single char"
            ))),
        }
    }

    fn deserialize_str<V>(self, visitor: V) -> Result<V::Value, Self::Error>
    where
        V: Visitor<'de>,
    {
        let raw = self.expect_scalar("string")?;
        visitor.visit_str(raw)
    }

    fn deserialize_string<V>(self, visitor: V) -> Result<V::Value, Self::Error>
    where
        V: Visitor<'de>,
    {
        match self {
            Self::Scalar(value) => visitor.visit_string(value),
            Self::Map(_) => Err(DeError::new(
                "expected string, found nested configuration section",
            )),
        }
    }

    fn deserialize_bytes<V>(self, visitor: V) -> Result<V::Value, Self::Error>
    where
        V: Visitor<'de>,
    {
        let raw = self.expect_scalar("bytes")?;
        visitor.visit_bytes(raw.as_bytes())
    }

    fn deserialize_byte_buf<V>(self, visitor: V) -> Result<V::Value, Self::Error>
    where
        V: Visitor<'de>,
    {
        match self {
            Self::Scalar(value) => visitor.visit_byte_buf(value.into_bytes()),
            Self::Map(_) => Err(DeError::new(
                "expected byte buffer, found nested configuration section",
            )),
        }
    }

    fn deserialize_option<V>(self, visitor: V) -> Result<V::Value, Self::Error>
    where
        V: Visitor<'de>,
    {
        visitor.visit_some(self)
    }

    fn deserialize_unit<V>(self, visitor: V) -> Result<V::Value, Self::Error>
    where
        V: Visitor<'de>,
    {
        visitor.visit_unit()
    }

    fn deserialize_unit_struct<V>(
        self,
        _name: &'static str,
        visitor: V,
    ) -> Result<V::Value, Self::Error>
    where
        V: Visitor<'de>,
    {
        visitor.visit_unit()
    }

    fn deserialize_newtype_struct<V>(
        self,
        _name: &'static str,
        visitor: V,
    ) -> Result<V::Value, Self::Error>
    where
        V: Visitor<'de>,
    {
        visitor.visit_newtype_struct(self)
    }

    fn deserialize_seq<V>(self, visitor: V) -> Result<V::Value, Self::Error>
    where
        V: Visitor<'de>,
    {
        let items = match self {
            Self::Map(map) => {
                let mut indexed = Vec::with_capacity(map.len());
                for (key, value) in map {
                    let index = key.parse::<usize>().map_err(|_| {
                        DeError::new(format!(
                            "expected numeric sequence index, found key '{key}'"
                        ))
                    })?;
                    indexed.push((index, value));
                }
                indexed.sort_by_key(|(index, _)| *index);
                indexed.into_iter().map(|(_, value)| value).collect()
            }
            Self::Scalar(raw) => {
                if raw.trim().is_empty() {
                    Vec::new()
                } else {
                    raw.split(',')
                        .map(|part| Self::Scalar(part.trim().to_owned()))
                        .collect()
                }
            }
        };
        visitor.visit_seq(ConfigSeqAccess::new(items))
    }

    fn deserialize_tuple<V>(self, _len: usize, visitor: V) -> Result<V::Value, Self::Error>
    where
        V: Visitor<'de>,
    {
        self.deserialize_seq(visitor)
    }

    fn deserialize_tuple_struct<V>(
        self,
        _name: &'static str,
        _len: usize,
        visitor: V,
    ) -> Result<V::Value, Self::Error>
    where
        V: Visitor<'de>,
    {
        self.deserialize_seq(visitor)
    }

    fn deserialize_map<V>(self, visitor: V) -> Result<V::Value, Self::Error>
    where
        V: Visitor<'de>,
    {
        match self {
            Self::Map(map) => visitor.visit_map(ConfigMapAccess::new(map)),
            Self::Scalar(value) => Err(DeError::new(format!(
                "expected configuration section/map, found scalar value '{value}'"
            ))),
        }
    }

    fn deserialize_struct<V>(
        self,
        _name: &'static str,
        _fields: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, Self::Error>
    where
        V: Visitor<'de>,
    {
        self.deserialize_map(visitor)
    }

    fn deserialize_enum<V>(
        self,
        _name: &'static str,
        _variants: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, Self::Error>
    where
        V: Visitor<'de>,
    {
        match self {
            Self::Scalar(variant) => visitor.visit_enum(variant.into_deserializer()),
            Self::Map(map) => {
                if map.len() != 1 {
                    return Err(DeError::new(format!(
                        "expected single-entry map for enum variant, found {} entries",
                        map.len()
                    )));
                }
                let mut iter = map.into_iter();
                let Some((variant, payload)) = iter.next() else {
                    return Err(DeError::new("expected enum variant entry"));
                };
                visitor.visit_enum(ConfigEnumAccess { variant, payload })
            }
        }
    }

    fn deserialize_identifier<V>(self, visitor: V) -> Result<V::Value, Self::Error>
    where
        V: Visitor<'de>,
    {
        self.deserialize_string(visitor)
    }

    fn deserialize_ignored_any<V>(self, visitor: V) -> Result<V::Value, Self::Error>
    where
        V: Visitor<'de>,
    {
        visitor.visit_unit()
    }
}

struct ConfigMapAccess {
    iter: std::collections::btree_map::IntoIter<String, ConfigNode>,
    pending_value: Option<ConfigNode>,
}

impl ConfigMapAccess {
    fn new(map: BTreeMap<String, ConfigNode>) -> Self {
        Self {
            iter: map.into_iter(),
            pending_value: None,
        }
    }
}

impl<'de> MapAccess<'de> for ConfigMapAccess {
    type Error = DeError;

    fn next_key_seed<K>(&mut self, seed: K) -> Result<Option<K::Value>, Self::Error>
    where
        K: DeserializeSeed<'de>,
    {
        match self.iter.next() {
            Some((key, value)) => {
                self.pending_value = Some(value);
                seed.deserialize(ConfigNode::Scalar(key)).map(Some)
            }
            None => Ok(None),
        }
    }

    fn next_value_seed<V>(&mut self, seed: V) -> Result<V::Value, Self::Error>
    where
        V: DeserializeSeed<'de>,
    {
        let value = self
            .pending_value
            .take()
            .ok_or_else(|| DeError::new("missing value for configuration key"))?;
        seed.deserialize(value)
    }
}

struct ConfigSeqAccess {
    iter: std::vec::IntoIter<ConfigNode>,
}

impl ConfigSeqAccess {
    fn new(items: Vec<ConfigNode>) -> Self {
        Self {
            iter: items.into_iter(),
        }
    }
}

impl<'de> SeqAccess<'de> for ConfigSeqAccess {
    type Error = DeError;

    fn next_element_seed<T>(&mut self, seed: T) -> Result<Option<T::Value>, Self::Error>
    where
        T: DeserializeSeed<'de>,
    {
        match self.iter.next() {
            Some(item) => seed.deserialize(item).map(Some),
            None => Ok(None),
        }
    }
}

struct ConfigEnumAccess {
    variant: String,
    payload: ConfigNode,
}

impl<'de> EnumAccess<'de> for ConfigEnumAccess {
    type Error = DeError;
    type Variant = ConfigVariantAccess;

    fn variant_seed<V>(self, seed: V) -> Result<(V::Value, Self::Variant), Self::Error>
    where
        V: DeserializeSeed<'de>,
    {
        let variant = seed.deserialize(ConfigNode::Scalar(self.variant))?;
        Ok((
            variant,
            ConfigVariantAccess {
                payload: self.payload,
            },
        ))
    }
}

struct ConfigVariantAccess {
    payload: ConfigNode,
}

impl<'de> VariantAccess<'de> for ConfigVariantAccess {
    type Error = DeError;

    fn unit_variant(self) -> Result<(), Self::Error> {
        Ok(())
    }

    fn newtype_variant_seed<T>(self, seed: T) -> Result<T::Value, Self::Error>
    where
        T: DeserializeSeed<'de>,
    {
        seed.deserialize(self.payload)
    }

    fn tuple_variant<V>(self, _len: usize, visitor: V) -> Result<V::Value, Self::Error>
    where
        V: Visitor<'de>,
    {
        de::Deserializer::deserialize_seq(self.payload, visitor)
    }

    fn struct_variant<V>(
        self,
        _fields: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, Self::Error>
    where
        V: Visitor<'de>,
    {
        de::Deserializer::deserialize_map(self.payload, visitor)
    }
}
