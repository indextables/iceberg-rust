// Licensed to the Apache Software Foundation (ASF) under one
// or more contributor license agreements.  See the NOTICE file
// distributed with this work for additional information
// regarding copyright ownership.  The ASF licenses this file
// to you under the Apache License, Version 2.0 (the
// "License"); you may not use this file except in compliance
// with the License.  You may obtain a copy of the License at
//
//   http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing,
// software distributed under the License is distributed on an
// "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
// KIND, either express or implied.  See the License for the
// specific language governing permissions and limitations
// under the License.

//! The metrics configuration of a table: which columns of its data files carry statistics, and
//! in which mode, resolved from its `write.metadata.metrics.*` properties, current schema and
//! default sort order as iceberg-java's `MetricsConfig.forTable` resolves them (releases 1.10 to
//! 1.12).
//!
//! The configuration is keyed by field id. Every name it looks up, a field's canonical name and
//! a column key's name, is taken from the schema's own name index or from the properties and
//! borrowed: no column path is built.

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::str::FromStr;

use crate::spec::{Schema, SortOrder, StructType, TableMetadata, Type};
use crate::{Error, ErrorKind, Result};

/// The property that sets the mode of every column no other rule names.
pub const METRICS_MODE_DEFAULT_PROPERTY: &str = "write.metadata.metrics.default";
/// The prefix of the properties that set one column's mode: the rest of the key is the column's
/// canonical name.
pub const METRICS_MODE_COLUMN_PROPERTY_PREFIX: &str = "write.metadata.metrics.column.";
/// The property that limits how many columns get the default mode when no default is set.
pub const METRICS_MAX_INFERRED_COLUMN_DEFAULTS_PROPERTY: &str =
    "write.metadata.metrics.max-inferred-column-defaults";
/// The inference limit where the property is unset or negative.
pub const METRICS_MAX_INFERRED_COLUMN_DEFAULTS_DEFAULT: i32 = 100;
/// The default mode: `truncate(16)`.
pub const METRICS_MODE_DEFAULT: MetricsMode = MetricsMode::Truncate(16);

/// How a column's statistics are collected (iceberg-java's `MetricsModes`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MetricsMode {
    /// No counts and no bounds.
    None,
    /// Value, null and NaN counts, no bounds.
    Counts,
    /// Counts, and string and binary bounds truncated to this many characters or bytes; other
    /// types' bounds whole. Always from 1 to `i32::MAX`.
    Truncate(u32),
    /// Counts and whole bounds.
    Full,
}

impl fmt::Display for MetricsMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            MetricsMode::None => f.write_str("none"),
            MetricsMode::Counts => f.write_str("counts"),
            MetricsMode::Truncate(n) => write!(f, "truncate({n})"),
            MetricsMode::Full => f.write_str("full"),
        }
    }
}

impl FromStr for MetricsMode {
    type Err = Error;

    /// Parses a mode as iceberg-java's `MetricsModes.fromString` does: `none`, `counts` and `full`
    /// compared as Java's `String.equalsIgnoreCase` compares, and `truncate(N)` in any letter case
    /// with N one or more ASCII digits whose value is from 1 to `i32::MAX`.
    fn from_str(mode: &str) -> Result<Self> {
        parse_mode(mode).ok_or_else(|| {
            Error::new(
                ErrorKind::DataInvalid,
                format!("Invalid metrics mode: {mode}"),
            )
        })
    }
}

/// A `write.metadata.metrics.default` or `write.metadata.metrics.column.<name>` property whose
/// value is not a mode. iceberg-java logs a warning for each and falls back: the default key to
/// `truncate(16)`, a column key to the default.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InvalidMetricsMode<'a> {
    /// The property key.
    pub key: &'a str,
    /// Its value, which is not a mode.
    pub value: &'a str,
}

/// Why the creation check refuses a new table's metrics properties (iceberg-java 1.12's
/// `MetricsConfig.validate`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MetricsConfigRefusal<'a> {
    /// The inference limit is not an integer: the resolution fails before any mode is read.
    InvalidLimit {
        /// The limit property's value.
        value: &'a str,
    },
    /// A column key whose name no field has, the empty name included, or whose field another
    /// name the configuration holds a mode under also finds: the first such key in byte order.
    Column {
        /// The property key.
        key: &'a str,
    },
    /// No column key offends, and the canonical name of a field the inference chose does: a
    /// top-level field whose name is empty.
    InferredField {
        /// The field's id.
        field_id: i32,
        /// Its position among the schema's top-level fields, where it is one.
        position: Option<usize>,
    },
}

/// A table's metrics configuration: the mode of every field id of its schema, and the
/// properties whose value is not a mode.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MetricsConfig<'a> {
    modes: HashMap<i32, MetricsMode>,
    default_mode: MetricsMode,
    invalid_entries: Vec<InvalidMetricsMode<'a>>,
}

impl<'a> MetricsConfig<'a> {
    /// The configuration of a table: its properties, current schema and default sort order
    /// (iceberg-java's `MetricsConfig.forTable`). Fails where the inference limit is not an
    /// integer, naming the property and its value.
    pub fn for_table(metadata: &'a TableMetadata) -> Result<Self> {
        Self::resolve(
            metadata.properties(),
            metadata.current_schema(),
            Some(metadata.default_sort_order()),
        )
    }

    /// The configuration of `properties` resolved against `schema` and, where given, a sort
    /// order over that schema.
    pub fn resolve(
        properties: &'a HashMap<String, String>,
        schema: &'a Schema,
        sort_order: Option<&SortOrder>,
    ) -> Result<Self> {
        let resolution = Resolution::of(properties, schema, sort_order)?;
        let modes = schema
            .field_id_to_fields()
            .keys()
            .map(|id| {
                let mode = schema
                    .name_by_field_id(*id)
                    .and_then(|name| resolution.column_modes.get(name).copied())
                    .unwrap_or(resolution.default_mode);
                (*id, mode)
            })
            .collect();
        let mut invalid_entries = resolution.invalid_entries;
        invalid_entries.sort_unstable_by(|a, b| a.key.cmp(b.key));
        Ok(Self {
            modes,
            default_mode: resolution.default_mode,
            invalid_entries,
        })
    }

    /// The creation check of a new table's properties against its schema, iceberg-java 1.12's
    /// `MetricsConfig.validate`: the properties resolved with no sort order, and every name the
    /// resolution holds a mode under found by the schema's name lookup (`Schema.findField`, which
    /// never finds the empty name), no two of them finding one field.
    pub fn validate(
        properties: &'a HashMap<String, String>,
        schema: &'a Schema,
    ) -> std::result::Result<(), MetricsConfigRefusal<'a>> {
        let resolution = Resolution::of(properties, schema, None).map_err(|_| {
            MetricsConfigRefusal::InvalidLimit {
                value: properties
                    .get(METRICS_MAX_INFERRED_COLUMN_DEFAULTS_PROPERTY)
                    .map_or("", String::as_str),
            }
        })?;
        // Every name the resolution holds a mode under, with the field `Schema.findField` finds
        // for it; a name that is both a column key's and an inferred one is the key's.
        let find = |name: &str| {
            (!name.is_empty())
                .then(|| schema.field_by_name(name))
                .flatten()
                .map(|f| f.id)
        };
        let keys: Vec<(&'a str, &'a str, Option<i32>)> = resolution
            .column_keys
            .iter()
            .map(|(key, name)| (*key, *name, find(name)))
            .collect();
        let key_names: HashSet<&str> = keys.iter().map(|(_, name, _)| *name).collect();
        let inferred: Vec<(i32, &'a str, Option<i32>)> = resolution
            .inferred
            .iter()
            .filter(|(_, name)| !key_names.contains(name))
            .map(|(id, name)| (*id, *name, find(name)))
            .collect();
        let mut finders: HashMap<i32, usize> = HashMap::new();
        for found in keys
            .iter()
            .map(|k| k.2)
            .chain(inferred.iter().map(|i| i.2))
            .flatten()
        {
            *finders.entry(found).or_default() += 1;
        }
        let offends = |found: Option<i32>| found.is_none_or(|id| finders[&id] > 1);
        if let Some((key, _, _)) = keys
            .iter()
            .filter(|(_, _, found)| offends(*found))
            .min_by_key(|(key, _, _)| *key)
        {
            return Err(MetricsConfigRefusal::Column { key });
        }
        if let Some((field_id, _, _)) = inferred
            .iter()
            .filter(|(_, _, found)| offends(*found))
            .min_by_key(|(id, _, _)| *id)
        {
            let position = schema
                .as_struct()
                .fields()
                .iter()
                .position(|f| f.id == *field_id);
            return Err(MetricsConfigRefusal::InferredField {
                field_id: *field_id,
                position,
            });
        }
        Ok(())
    }

    /// The mode of a field: the mode the configuration holds under the field's canonical name,
    /// else the default (the lookup of iceberg-java's Parquet writer, `MetricsUtil.metricsMode`).
    pub fn column_mode(&self, field_id: i32) -> MetricsMode {
        self.modes
            .get(&field_id)
            .copied()
            .unwrap_or(self.default_mode)
    }

    /// The mode of every field id of the schema.
    pub fn modes(&self) -> &HashMap<i32, MetricsMode> {
        &self.modes
    }

    /// The default mode.
    pub fn default_mode(&self) -> MetricsMode {
        self.default_mode
    }

    /// The properties whose value is not a mode, in byte order of their keys.
    pub fn invalid_entries(&self) -> &[InvalidMetricsMode<'a>] {
        &self.invalid_entries
    }
}

/// What iceberg-java's `MetricsConfig.from` builds, every name borrowed: the modes held by name,
/// the default, and what the creation check reads.
struct Resolution<'a> {
    column_modes: HashMap<&'a str, MetricsMode>,
    default_mode: MetricsMode,
    invalid_entries: Vec<InvalidMetricsMode<'a>>,
    /// Each column key with its name.
    column_keys: Vec<(&'a str, &'a str)>,
    /// The fields the inference chose above the limit, with their canonical names.
    inferred: Vec<(i32, &'a str)>,
}

impl<'a> Resolution<'a> {
    fn of(
        properties: &'a HashMap<String, String>,
        schema: &'a Schema,
        sort_order: Option<&SortOrder>,
    ) -> Result<Self> {
        let limit = max_inferred_column_defaults(properties)?;
        let mut column_modes = HashMap::new();
        let mut invalid_entries = Vec::new();
        let mut inferred = Vec::new();
        let default_mode = match properties.get_key_value(METRICS_MODE_DEFAULT_PROPERTY) {
            Some((key, value)) => parse_mode(value).unwrap_or_else(|| {
                invalid_entries.push(InvalidMetricsMode { key, value });
                METRICS_MODE_DEFAULT
            }),
            None if projected_id_count(schema.as_struct()) <= limit => METRICS_MODE_DEFAULT,
            None => {
                let mut ids = Vec::new();
                limit_struct(schema.as_struct(), limit, &mut ids);
                for id in ids {
                    if let Some(name) = schema.name_by_field_id(id) {
                        column_modes.insert(name, METRICS_MODE_DEFAULT);
                        inferred.push((id, name));
                    }
                }
                MetricsMode::None
            }
        };
        let sorted_mode = match default_mode {
            MetricsMode::None | MetricsMode::Counts => METRICS_MODE_DEFAULT,
            mode => mode,
        };
        for field in sort_order.into_iter().flat_map(|o| o.fields.iter()) {
            if field.transform.preserves_order()
                && let Some(name) = schema.name_by_field_id(field.source_id)
            {
                column_modes.insert(name, sorted_mode);
            }
        }
        let mut column_keys = Vec::new();
        for (key, value) in properties {
            if let Some(name) = key.strip_prefix(METRICS_MODE_COLUMN_PROPERTY_PREFIX) {
                let mode = parse_mode(value).unwrap_or_else(|| {
                    invalid_entries.push(InvalidMetricsMode { key, value });
                    default_mode
                });
                column_modes.insert(name, mode);
                column_keys.push((key.as_str(), name));
            }
        }
        Ok(Self {
            column_modes,
            default_mode,
            invalid_entries,
            column_keys,
            inferred,
        })
    }
}

/// `write.metadata.metrics.max-inferred-column-defaults` as iceberg-java reads it: Java's
/// `Integer.parseInt` of the value (ASCII digits), 100 where unset or negative.
fn max_inferred_column_defaults(properties: &HashMap<String, String>) -> Result<usize> {
    let Some(value) = properties.get(METRICS_MAX_INFERRED_COLUMN_DEFAULTS_PROPERTY) else {
        return Ok(METRICS_MAX_INFERRED_COLUMN_DEFAULTS_DEFAULT as usize);
    };
    let limit = java_parse_int(value).ok_or_else(|| {
        Error::new(
            ErrorKind::DataInvalid,
            format!(
                "Invalid value for {METRICS_MAX_INFERRED_COLUMN_DEFAULTS_PROPERTY}: {value:?} is not an integer"
            ),
        )
        .with_context("property", METRICS_MAX_INFERRED_COLUMN_DEFAULTS_PROPERTY)
        .with_context("value", value)
    })?;
    Ok(if limit < 0 {
        METRICS_MAX_INFERRED_COLUMN_DEFAULTS_DEFAULT as usize
    } else {
        limit as usize
    })
}

/// Java's `Integer.parseInt` over ASCII digits: an optional sign, then one or more digits, the
/// value within `i32`.
fn java_parse_int(text: &str) -> Option<i32> {
    let digits = text.strip_prefix(['+', '-']).unwrap_or(text);
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    // i32::from_str takes the same forms
    text.parse().ok()
}

fn parse_mode(mode: &str) -> Option<MetricsMode> {
    for (name, parsed) in [
        ("none", MetricsMode::None),
        ("counts", MetricsMode::Counts),
        ("full", MetricsMode::Full),
    ] {
        if java_equals_ignore_case(mode, name) {
            return Some(parsed);
        }
    }
    // `truncate\((\d+)\)` over the value lower-cased, `\d` being ASCII
    let lower = mode.to_lowercase();
    let digits = lower.strip_prefix("truncate(")?.strip_suffix(')')?;
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    match digits.parse::<i32>() {
        Ok(n) if n > 0 => Some(MetricsMode::Truncate(n as u32)),
        _ => None,
    }
}

/// Java's `String.equalsIgnoreCase` against an ASCII lower-case `expected`: each character equal,
/// or equal once both are upper-cased, or once both are upper- then lower-cased, by the
/// one-character case mappings.
fn java_equals_ignore_case(text: &str, expected: &str) -> bool {
    fn single(mut mapped: impl Iterator<Item = char>, c: char) -> char {
        match (mapped.next(), mapped.next()) {
            (Some(m), None) => m,
            _ => c,
        }
    }
    let upper = |c: char| single(c.to_uppercase(), c);
    let lower = |c: char| single(c.to_lowercase(), c);
    let mut text = text.chars();
    for e in expected.chars() {
        let Some(c) = text.next() else {
            return false;
        };
        if !(c == e || upper(c) == upper(e) || lower(upper(c)) == lower(upper(e))) {
            return false;
        }
    }
    text.next().is_none()
}

fn eligible(ty: &Type) -> bool {
    matches!(ty, Type::Primitive(_) | Type::Variant(_))
}

/// The size of iceberg-java's `TypeUtil.getProjectedIds(schema)`: every struct, primitive or
/// variant field of a struct, a list's element id where the element is a primitive or variant,
/// and a map's key and value ids where the value is; never a list's or a map's own id.
fn projected_id_count(st: &StructType) -> usize {
    st.fields()
        .iter()
        .map(|f| {
            let own = matches!(*f.field_type, Type::Struct(_)) || eligible(&f.field_type);
            usize::from(own) + projected_in_type(&f.field_type)
        })
        .sum()
}

fn projected_in_type(ty: &Type) -> usize {
    match ty {
        Type::Struct(st) => projected_id_count(st),
        Type::List(list) => {
            let element = &list.element_field.field_type;
            usize::from(eligible(element)) + projected_in_type(element)
        }
        Type::Map(map) => {
            let value = &map.value_field.field_type;
            2 * usize::from(eligible(value))
                + projected_in_type(&map.key_field.field_type)
                + projected_in_type(value)
        }
        _ => 0,
    }
}

/// iceberg-java's `MetricsConfig.limitFieldIds`: up to `limit` metrics-eligible field ids, each
/// struct's eligible fields in order, then the fields nested in it; a list's element, then a
/// map's key and value, where eligible.
fn limit_struct(st: &StructType, limit: usize, ids: &mut Vec<i32>) {
    for field in st.fields() {
        if ids.len() >= limit {
            return;
        }
        if eligible(&field.field_type) {
            ids.push(field.id);
        }
    }
    for field in st.fields() {
        if ids.len() >= limit {
            return;
        }
        limit_type(&field.field_type, limit, ids);
    }
}

fn limit_type(ty: &Type, limit: usize, ids: &mut Vec<i32>) {
    match ty {
        Type::Struct(st) => limit_struct(st, limit, ids),
        Type::List(list) => {
            if ids.len() < limit && eligible(&list.element_field.field_type) {
                ids.push(list.element_field.id);
            }
            limit_type(&list.element_field.field_type, limit, ids);
        }
        Type::Map(map) => {
            if ids.len() < limit && eligible(&map.key_field.field_type) {
                ids.push(map.key_field.id);
            }
            if ids.len() < limit && eligible(&map.value_field.field_type) {
                ids.push(map.value_field.id);
            }
            limit_type(&map.key_field.field_type, limit, ids);
            limit_type(&map.value_field.field_type, limit, ids);
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::sync::Arc;

    use super::*;
    use crate::spec::{
        ListType, MapType, NestedField, NullOrder, PrimitiveType, SortDirection, SortField,
        Transform,
    };

    fn int(id: i32, name: &str) -> NestedField {
        NestedField::optional(id, name, Type::Primitive(PrimitiveType::Int))
    }

    fn string(id: i32, name: &str) -> NestedField {
        NestedField::optional(id, name, Type::Primitive(PrimitiveType::String))
    }

    fn strukt(id: i32, name: &str, fields: Vec<NestedField>) -> NestedField {
        NestedField::optional(
            id,
            name,
            Type::Struct(StructType::new(fields.into_iter().map(Arc::new).collect())),
        )
    }

    fn list(id: i32, name: &str, element: NestedField) -> NestedField {
        NestedField::optional(id, name, Type::List(ListType::new(Arc::new(element))))
    }

    fn map(id: i32, name: &str, key: NestedField, value: NestedField) -> NestedField {
        NestedField::optional(
            id,
            name,
            Type::Map(MapType::new(Arc::new(key), Arc::new(value))),
        )
    }

    fn schema(fields: Vec<NestedField>) -> Schema {
        Schema::builder()
            .with_fields(fields.into_iter().map(Arc::new))
            .build()
            .unwrap()
    }

    fn props(entries: &[(&str, &str)]) -> HashMap<String, String> {
        entries
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    fn sorted_by(fields: &[(i32, Transform)]) -> SortOrder {
        SortOrder {
            order_id: 1,
            fields: fields
                .iter()
                .map(|(source_id, transform)| SortField {
                    source_id: *source_id,
                    transform: *transform,
                    direction: SortDirection::Ascending,
                    null_order: NullOrder::First,
                })
                .collect(),
        }
    }

    fn modes(config: &MetricsConfig<'_>) -> Vec<(i32, MetricsMode)> {
        let mut modes: Vec<_> = config.modes().iter().map(|(k, v)| (*k, *v)).collect();
        modes.sort_by_key(|(id, _)| *id);
        modes
    }

    use MetricsMode::{Counts, Full, None as Off, Truncate};
    const T16: MetricsMode = Truncate(16);

    #[test]
    fn mode_strings_parse_as_java_parses_them() {
        for (text, mode) in [
            ("none", Off),
            ("NONE", Off),
            ("nOnE", Off),
            ("counts", Counts),
            ("Counts", Counts),
            // Java's equalsIgnoreCase: the long s upper-cases to S
            ("count\u{17f}", Counts),
            ("full", Full),
            ("FULL", Full),
            ("truncate(16)", T16),
            ("TRUNCATE(1)", Truncate(1)),
            ("Truncate(2147483647)", Truncate(2147483647)),
            ("truncate(016)", T16),
        ] {
            assert_eq!(text.parse::<MetricsMode>().unwrap(), mode, "{text}");
        }
        for text in [
            "",
            "truncate(0)",
            "truncate(2147483648)",
            "truncate(99999999999999999999)",
            "truncate( 16)",
            "truncate(16) ",
            " full",
            "truncate(-1)",
            "truncate(+1)",
            "truncate()",
            "truncate(\u{661})",
            "truncate",
            "fulll",
        ] {
            assert!(text.parse::<MetricsMode>().is_err(), "{text:?}");
        }
    }

    #[test]
    fn the_default_is_truncate_16_at_or_under_the_limit_and_invalid_entries_fall_back() {
        let s = schema(vec![int(1, "a"), string(2, "b")]);
        let p = props(&[]);
        let c = MetricsConfig::resolve(&p, &s, None).unwrap();
        assert_eq!(modes(&c), vec![(1, T16), (2, T16)]);
        assert!(c.invalid_entries().is_empty());

        let p = props(&[
            (METRICS_MODE_DEFAULT_PROPERTY, "counts"),
            ("write.metadata.metrics.column.b", "full"),
        ]);
        let c = MetricsConfig::resolve(&p, &s, None).unwrap();
        assert_eq!(modes(&c), vec![(1, Counts), (2, Full)]);

        // an invalid default gives truncate(16); an invalid column value gives the default
        let p = props(&[
            (METRICS_MODE_DEFAULT_PROPERTY, "bogus"),
            ("write.metadata.metrics.column.b", "nope"),
            ("write.metadata.metrics.column.zz", "also bad"),
        ]);
        let c = MetricsConfig::resolve(&p, &s, None).unwrap();
        assert_eq!(modes(&c), vec![(1, T16), (2, T16)]);
        assert_eq!(c.invalid_entries(), &[
            InvalidMetricsMode {
                key: "write.metadata.metrics.column.b",
                value: "nope"
            },
            InvalidMetricsMode {
                key: "write.metadata.metrics.column.zz",
                value: "also bad"
            },
            InvalidMetricsMode {
                key: METRICS_MODE_DEFAULT_PROPERTY,
                value: "bogus"
            },
        ]);
    }

    #[test]
    fn the_limit_is_read_first_and_an_unparseable_one_fails_naming_property_and_value() {
        let s = schema(vec![int(1, "a"), int(2, "b"), int(3, "c")]);
        // at the projected count: every column truncate(16)
        let p = props(&[(METRICS_MAX_INFERRED_COLUMN_DEFAULTS_PROPERTY, "3")]);
        let c = MetricsConfig::resolve(&p, &s, None).unwrap();
        assert_eq!(modes(&c), vec![(1, T16), (2, T16), (3, T16)]);
        // under it: the first two inferred, the rest none
        let p = props(&[(METRICS_MAX_INFERRED_COLUMN_DEFAULTS_PROPERTY, "2")]);
        let c = MetricsConfig::resolve(&p, &s, None).unwrap();
        assert_eq!(modes(&c), vec![(1, T16), (2, T16), (3, Off)]);
        assert_eq!(c.default_mode(), Off);
        // 0: every field none; negative: 100; "+2" parses as Java's parseInt parses it
        let p = props(&[(METRICS_MAX_INFERRED_COLUMN_DEFAULTS_PROPERTY, "0")]);
        let c = MetricsConfig::resolve(&p, &s, None).unwrap();
        assert_eq!(modes(&c), vec![(1, Off), (2, Off), (3, Off)]);
        let p = props(&[(METRICS_MAX_INFERRED_COLUMN_DEFAULTS_PROPERTY, "-5")]);
        let c = MetricsConfig::resolve(&p, &s, None).unwrap();
        assert_eq!(modes(&c), vec![(1, T16), (2, T16), (3, T16)]);
        let p = props(&[(METRICS_MAX_INFERRED_COLUMN_DEFAULTS_PROPERTY, "+2")]);
        let c = MetricsConfig::resolve(&p, &s, None).unwrap();
        assert_eq!(modes(&c), vec![(1, T16), (2, T16), (3, Off)]);
        // unparseable, even while the default is set and beside an invalid mode
        for value in ["x", "", " 2", "2147483648", "1.0", "+", "-"] {
            let p = props(&[
                (METRICS_MAX_INFERRED_COLUMN_DEFAULTS_PROPERTY, value),
                (METRICS_MODE_DEFAULT_PROPERTY, "full"),
                ("write.metadata.metrics.column.a", "bad"),
            ]);
            let e = MetricsConfig::resolve(&p, &s, None).unwrap_err();
            assert_eq!(e.kind(), ErrorKind::DataInvalid, "{value:?}");
            assert!(
                e.to_string()
                    .contains(METRICS_MAX_INFERRED_COLUMN_DEFAULTS_PROPERTY),
                "{e}"
            );
            assert!(e.to_string().contains(&format!("{value:?}")), "{e}");
            assert!(matches!(
                MetricsConfig::validate(&p, &s),
                Err(MetricsConfigRefusal::InvalidLimit { value: v }) if v == value
            ));
        }
    }

    #[test]
    fn the_projected_count_holds_struct_and_eligible_ids_but_no_list_or_map_own_id() {
        // m map<string, struct<x: int>> counts one id, x
        let s = schema(vec![map(
            1,
            "m",
            NestedField::map_key_element(2, Type::Primitive(PrimitiveType::String)),
            NestedField::map_value_element(
                3,
                Type::Struct(StructType::new(vec![Arc::new(int(4, "x"))])),
                false,
            ),
        )]);
        let p = props(&[(METRICS_MAX_INFERRED_COLUMN_DEFAULTS_PROPERTY, "1")]);
        let c = MetricsConfig::resolve(&p, &s, None).unwrap();
        assert!(modes(&c).iter().all(|(_, m)| *m == T16), "{c:?}");

        // l list<int> and m map<string, int>: element, key and value ids count (3), plus s
        // struct<y: int> (2): five, so a limit of 4 infers
        let s = schema(vec![
            list(
                1,
                "l",
                NestedField::list_element(2, Type::Primitive(PrimitiveType::Int), false),
            ),
            map(
                3,
                "m",
                NestedField::map_key_element(4, Type::Primitive(PrimitiveType::String)),
                NestedField::map_value_element(5, Type::Primitive(PrimitiveType::Int), false),
            ),
            strukt(6, "s", vec![int(7, "y")]),
        ]);
        let p = props(&[(METRICS_MAX_INFERRED_COLUMN_DEFAULTS_PROPERTY, "6")]);
        let c = MetricsConfig::resolve(&p, &s, None).unwrap();
        assert!(modes(&c).iter().all(|(_, m)| *m == T16), "{c:?}");
        let p = props(&[(METRICS_MAX_INFERRED_COLUMN_DEFAULTS_PROPERTY, "5")]);
        let c = MetricsConfig::resolve(&p, &s, None).unwrap();
        assert!(modes(&c).iter().all(|(_, m)| *m == T16), "{c:?}");
        let p = props(&[(METRICS_MAX_INFERRED_COLUMN_DEFAULTS_PROPERTY, "4")]);
        let c = MetricsConfig::resolve(&p, &s, None).unwrap();
        // limitFieldIds: no eligible top-level field; then l's element 2, m's key 4 and value 5,
        // s's y 7: the first four
        assert_eq!(modes(&c), vec![
            (1, Off),
            (2, T16),
            (3, Off),
            (4, T16),
            (5, T16),
            (6, Off),
            (7, T16)
        ]);
        let p = props(&[(METRICS_MAX_INFERRED_COLUMN_DEFAULTS_PROPERTY, "2")]);
        let c = MetricsConfig::resolve(&p, &s, None).unwrap();
        assert_eq!(modes(&c), vec![
            (1, Off),
            (2, T16),
            (3, Off),
            (4, T16),
            (5, Off),
            (6, Off),
            (7, Off)
        ]);
    }

    #[test]
    fn the_inference_visits_each_structs_eligible_fields_then_the_fields_nested_in_it() {
        // a int, n struct<b int, o struct<c int>, d int>, e int
        let s = schema(vec![
            int(1, "a"),
            strukt(2, "n", vec![
                int(3, "b"),
                strukt(4, "o", vec![int(5, "c")]),
                int(6, "d"),
            ]),
            int(7, "e"),
        ]);
        // order: a, e (top level), then n's b, d, then o's c
        for (limit, inferred) in [
            ("1", vec![1]),
            ("2", vec![1, 7]),
            ("3", vec![1, 7, 3]),
            ("4", vec![1, 7, 3, 6]),
            ("5", vec![1, 7, 3, 6, 5]),
        ] {
            let p = props(&[(METRICS_MAX_INFERRED_COLUMN_DEFAULTS_PROPERTY, limit)]);
            let c = MetricsConfig::resolve(&p, &s, None).unwrap();
            for id in 1..=7 {
                let expected = if inferred.contains(&id) { T16 } else { Off };
                assert_eq!(c.column_mode(id), expected, "limit {limit}, id {id}");
            }
        }
    }

    #[test]
    fn order_preserving_sort_columns_take_truncate_16_over_none_or_counts() {
        let s = schema(vec![int(1, "a"), int(2, "b"), int(3, "c")]);
        let order = sorted_by(&[(1, Transform::Identity), (2, Transform::Bucket(4))]);
        for (default, sorted, other) in [
            ("none", T16, Off),
            ("counts", T16, Counts),
            ("full", Full, Full),
            ("truncate(4)", Truncate(4), Truncate(4)),
        ] {
            let p = props(&[(METRICS_MODE_DEFAULT_PROPERTY, default)]);
            let c = MetricsConfig::resolve(&p, &s, Some(&order)).unwrap();
            assert_eq!(
                modes(&c),
                vec![(1, sorted), (2, other), (3, other)],
                "{default}"
            );
        }
        // a wide table: a is inferred and sorted; column.a=none wins, column.a invalid takes
        // the default, none
        let p = props(&[
            (METRICS_MAX_INFERRED_COLUMN_DEFAULTS_PROPERTY, "1"),
            ("write.metadata.metrics.column.a", "none"),
        ]);
        let c = MetricsConfig::resolve(&p, &s, Some(&order)).unwrap();
        assert_eq!(modes(&c), vec![(1, Off), (2, Off), (3, Off)]);
        let p = props(&[
            (METRICS_MAX_INFERRED_COLUMN_DEFAULTS_PROPERTY, "1"),
            ("write.metadata.metrics.column.a", "nonsense"),
        ]);
        let c = MetricsConfig::resolve(&p, &s, Some(&order)).unwrap();
        assert_eq!(modes(&c), vec![(1, Off), (2, Off), (3, Off)]);
    }

    fn items_schema() -> Schema {
        // items list<struct<x: int, y: int>>
        schema(vec![list(
            1,
            "items",
            NestedField::list_element(
                2,
                Type::Struct(StructType::new(vec![
                    Arc::new(int(3, "x")),
                    Arc::new(int(4, "y")),
                ])),
                false,
            ),
        )])
    }

    #[test]
    fn a_column_key_names_a_canonical_name_and_an_alias_unknown_or_empty_name_is_inert() {
        let s = items_schema();
        let p = props(&[
            ("write.metadata.metrics.column.items.element.y", "full"),
            ("write.metadata.metrics.column.items.x", "none"),
            ("write.metadata.metrics.column.nope", "none"),
            ("write.metadata.metrics.column.", "none"),
        ]);
        let c = MetricsConfig::resolve(&p, &s, None).unwrap();
        assert_eq!(modes(&c), vec![(1, T16), (2, T16), (3, T16), (4, Full)]);
        // the alias stays inert above the limit too
        let p = props(&[
            (METRICS_MAX_INFERRED_COLUMN_DEFAULTS_PROPERTY, "1"),
            ("write.metadata.metrics.column.items.x", "none"),
        ]);
        let c = MetricsConfig::resolve(&p, &s, None).unwrap();
        assert_eq!(c.column_mode(3), T16);
        assert_eq!(c.column_mode(4), Off);
    }

    #[test]
    fn the_creation_check_refuses_unknown_empty_and_colliding_names() {
        let s = schema(vec![int(1, "a"), int(2, "b")]);
        let ok = props(&[("write.metadata.metrics.column.a", "none")]);
        assert_eq!(MetricsConfig::validate(&ok, &s), Ok(()));
        let unknown = props(&[
            ("write.metadata.metrics.column.zz", "none"),
            ("write.metadata.metrics.column.a", "none"),
        ]);
        assert_eq!(
            MetricsConfig::validate(&unknown, &s),
            Err(MetricsConfigRefusal::Column {
                key: "write.metadata.metrics.column.zz"
            })
        );
        let empty = props(&[("write.metadata.metrics.column.", "none")]);
        assert_eq!(
            MetricsConfig::validate(&empty, &s),
            Err(MetricsConfigRefusal::Column {
                key: "write.metadata.metrics.column."
            })
        );

        let s = items_schema();
        let two = props(&[
            ("write.metadata.metrics.column.items.x", "none"),
            ("write.metadata.metrics.column.items.element.x", "full"),
        ]);
        assert_eq!(
            MetricsConfig::validate(&two, &s),
            Err(MetricsConfigRefusal::Column {
                key: "write.metadata.metrics.column.items.element.x"
            })
        );
        // the alias against the inferred canonical name: refused under a limit of 1 only
        let mut alias = props(&[
            ("write.metadata.metrics.column.items.x", "none"),
            (METRICS_MAX_INFERRED_COLUMN_DEFAULTS_PROPERTY, "1"),
        ]);
        assert_eq!(
            MetricsConfig::validate(&alias, &s),
            Err(MetricsConfigRefusal::Column {
                key: "write.metadata.metrics.column.items.x"
            })
        );
        alias.insert(
            METRICS_MAX_INFERRED_COLUMN_DEFAULTS_PROPERTY.to_string(),
            "2".to_string(),
        );
        assert_eq!(MetricsConfig::validate(&alias, &s), Ok(()));
        // a set default infers nothing, so the alias alone is checked
        alias.insert(
            METRICS_MAX_INFERRED_COLUMN_DEFAULTS_PROPERTY.to_string(),
            "1".to_string(),
        );
        alias.insert(
            METRICS_MODE_DEFAULT_PROPERTY.to_string(),
            "full".to_string(),
        );
        assert_eq!(MetricsConfig::validate(&alias, &s), Ok(()));
    }

    #[test]
    fn the_creation_check_refuses_an_inferred_top_level_field_with_the_empty_name() {
        let s = schema(vec![int(1, ""), int(2, "x")]);
        let p = props(&[(METRICS_MAX_INFERRED_COLUMN_DEFAULTS_PROPERTY, "1")]);
        assert_eq!(
            MetricsConfig::validate(&p, &s),
            Err(MetricsConfigRefusal::InferredField {
                field_id: 1,
                position: Some(0)
            })
        );
        let c = MetricsConfig::resolve(&p, &s, None).unwrap();
        assert_eq!(modes(&c), vec![(1, T16), (2, Off)]);
        // under the limit nothing is inferred into the configuration, so nothing is checked
        let p = props(&[(METRICS_MAX_INFERRED_COLUMN_DEFAULTS_PROPERTY, "2")]);
        assert_eq!(MetricsConfig::validate(&p, &s), Ok(()));
    }
}
