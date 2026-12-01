use crate::protocol;
use crate::wire::CollectionEncoding;
use serde::{Deserialize, Serialize};

pub const WIRE_ORDER_SOURCE: &str =
    "wrapper __name__ property metadata order (confirmed = native Deserialize call order)";

pub const ORDER_NOTE: &str = "wire_order / members_from_wrapper_props is the canonical binary \
member order (GameAssembly Deserialize matches these setters, often alphabetical). \
members_from_target_fields is declaration/layout order only — NOT wire order.";

pub const TARGET_FIELD_NOTE: &str =
    "reference only — instance field declaration / offset layout; NOT MemoryPack wire order";

pub const PURPOSE: &str = "Beyond.MemoryPack offline schema for packed config decryption";

pub const CUSTOM_ATTRIBUTES_NOTE: &str =
    "not used — AttributeDataRange is MethodDef index lists, not classic CA blobs";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemberProp {
    pub name: String,
    pub raw_property: String,
    #[serde(rename = "type")]
    pub ty: String,
    pub property_index: usize,
    pub has_getter: bool,
    pub has_setter: bool,
    /// Native `T[]` / `List<T>` encoding for this field. `memcpy` = i32 count then
    /// `count * payload_size` with no per-element object header.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub collection_encoding: Option<CollectionEncoding>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MemberField {
    pub name: String,
    #[serde(rename = "type")]
    pub ty: String,
    pub field_index: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub offset: Option<i32>,
    pub is_public: bool,
    pub note: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WrapperSchema {
    pub wrapper_type: String,
    pub typedef_index: usize,
    pub assembly: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_typedef_index: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_assembly: Option<String>,
    pub interfaces: Vec<String>,
    /// Canonical wire / binary member order (= wrapper `__prop__` metadata order).
    pub wire_order: Vec<MemberProp>,
    /// Alias of `wire_order`. Populated at finalization so enrichment only mutates `wire_order`.
    pub members_from_wrapper_props: Vec<MemberProp>,
    /// Target instance fields in declaration order. Not wire order.
    pub members_from_target_fields: Vec<MemberField>,
    pub orders_differ: bool,
    pub has_formatter: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub formatter_typedef: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub formatter_type: Option<String>,
    pub has_deserialize: bool,
    pub has_register_formatter: bool,
    pub wire_order_source: String,
    pub order_note: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_typedef_index: Option<usize>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub wire_includes_base: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub native_member_count: Option<i32>,
    /// `has_deserialize` is false and at least one wrapper lists this target as `parent_type`.
    #[serde(default, skip_serializing_if = "is_false")]
    pub is_union_base: bool,
    /// Canonical key in `union-map` / `bundle.unions` when this type has a recovered union table.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub union_key: Option<String>,
    /// Nested `T+TFormatter` MemoryPack wire (UTF-8 strings). Used when a
    /// wrapper field is native `ReadValue<T>` rather than the Beyond wrapper.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memorypack_wire: Option<Vec<MemberProp>>,
}

fn is_false(v: &bool) -> bool {
    !*v
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MarkerSchema {
    pub type_name: String,
    pub typedef_index: usize,
    pub assembly: String,
    pub interfaces: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub matching_wrapper: Option<String>,
    pub instance_field_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Counts {
    pub wrappers: usize,
    pub serialize_markers: usize,
    pub wrappers_orders_differ_from_target_fields: usize,
    pub wrappers_with_formatter: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RelatedExports {
    pub type_index: String,
    #[serde(default)]
    pub type_cs: String,
    pub readme: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub protocol: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub enums: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub unmanaged: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub unions: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub union_map: String,
    pub note: String,
}

impl RelatedExports {
    pub fn for_extension(ext: &str) -> Self {
        Self {
            type_index: format!("type_index.{ext}"),
            type_cs: "type.cs".into(),
            readme: "README.md".into(),
            protocol: format!("protocol.{ext}"),
            enums: format!("enums.{ext}"),
            unmanaged: format!("unmanaged.{ext}"),
            unions: format!("unions.{ext}"),
            union_map: format!("union-map.{ext}"),
            note: "protocol is the read contract. schemas wire_order is the binary member order including inherited and underscore members. Field collection_encoding is memcpy / formatter / memorypack / utf8. enums / unmanaged / unions / union-map are required to decode without type-name branches. missing lists referenced types with no declared rule.".into(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SchemaDocument {
    pub generated_by: String,
    pub purpose: String,
    pub wire_order_rule: String,
    pub order_caveat: String,
    pub custom_attributes: String,
    pub related_exports: RelatedExports,
    pub counts: Counts,
    pub wrappers: Vec<WrapperSchema>,
    pub serialize_markers: Vec<MarkerSchema>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub protocol_ops: Vec<protocol::ProtocolOp>,
}
