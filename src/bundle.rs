use crate::layout::{inner_memcpy_size_align, TypeLayouts, UnmanagedField, UnmanagedStatus};
use crate::native::RootRules;
use crate::protocol::StringPoolProtocol;
use crate::schema::{MemberProp, SchemaDocument, WrapperSchema};
use crate::type_index::TypeIndexDocument;
use crate::wire::{self, CollectionEncoding, WireKind};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};

pub const BUNDLE_FORMAT: &str = "beyond-mp-bundle/1";
pub const BUNDLE_SCHEMA_VERSION: u32 = 1;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuntimeBundle {
    pub format: String,
    pub schema_version: u32,
    pub generated_by: String,
    pub protocol: BundleProtocol,
    pub types: Vec<BundleType>,
    pub unmanaged: Vec<BundleUnmanaged>,
    pub enums: BTreeMap<String, u8>,
    pub unions: BTreeMap<String, BTreeMap<String, String>>,
    pub by_basename: BTreeMap<String, Vec<String>>,
    #[serde(default, skip_serializing_if = "RootRules::is_empty")]
    pub root_rules: RootRules,
    pub kinds: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BundleProtocol {
    pub null_header: u8,
    pub wide_header: u8,
    pub null_collection: i32,
    pub string_pool_magic: String,
    pub string_pool_empty: i32,
    pub string_pool_null: i32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BundleType {
    pub wrapper_type: String,
    pub target_type: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_type: Option<String>,
    pub has_deserialize: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub serialize_marker: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub is_union_base: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub union_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub native_member_count: Option<i32>,
    pub wire: Vec<BundleMember>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memorypack_wire: Option<Vec<BundleMember>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BundleMember {
    pub name: String,
    #[serde(rename = "type")]
    pub ty: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub collection_encoding: Option<CollectionEncoding>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pair_mid_pad: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pair_end_pad: Option<i32>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum BundleWrapperKind {
    #[default]
    None,
    Nullable,
    Optional,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BundleUnmanaged {
    pub type_name: String,
    pub payload_size: i32,
    pub alignment: i32,
    #[serde(default, skip_serializing_if = "is_wrapper_none")]
    pub wrapper_kind: BundleWrapperKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub flag_field: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value_field: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub collection_encoding: Option<CollectionEncoding>,
    pub fields: Vec<UnmanagedField>,
}

fn is_false(v: &bool) -> bool {
    !*v
}

fn is_wrapper_none(v: &BundleWrapperKind) -> bool {
    *v == BundleWrapperKind::None
}

pub fn build_runtime_bundle(
    schemas: &SchemaDocument,
    type_index: &TypeIndexDocument,
    layouts: &TypeLayouts,
    union_map: &BTreeMap<String, BTreeMap<String, String>>,
    root_rules: &RootRules,
    string_pool: &StringPoolProtocol,
) -> RuntimeBundle {
    let marker_set: HashSet<&str> = schemas
        .serialize_markers
        .iter()
        .map(|m| m.type_name.as_str())
        .collect();
    let wrapper_targets: HashSet<&str> = schemas
        .wrappers
        .iter()
        .filter_map(|w| w.target_type.as_deref())
        .collect();

    let mut kinds: BTreeMap<String, String> = BTreeMap::new();
    for target in type_index.by_type.values() {
        for entry in &target.entries {
            for w in &entry.wire {
                if !w.kind.is_empty() && w.kind != "unresolved" && w.kind != "object" {
                    kinds.entry(w.ty.clone()).or_insert_with(|| w.kind.clone());
                }
            }
        }
    }

    let mut types: Vec<BundleType> = schemas
        .wrappers
        .iter()
        .filter_map(|w| build_bundle_type(w, &marker_set, &wrapper_targets, layouts))
        .collect();

    // Emit UnityEngine.AnimationCurve as a first-class schema object whenever it is
    // referenced and UnityEngine.Keyframe was extracted into unmanaged layouts.
    let refs_anim_curve = schemas.wrappers.iter().any(|w| {
        w.wire_order
            .iter()
            .any(|m| m.ty.contains("UnityEngine.AnimationCurve"))
    });
    if refs_anim_curve
        && !wrapper_targets.contains("UnityEngine.AnimationCurve")
        && layouts.unmanaged.contains_key("UnityEngine.Keyframe")
    {
        let wrap_ty = if layouts.enums.contains_key("UnityEngine.WrapMode") {
            "UnityEngine.WrapMode"
        } else {
            "int"
        };
        types.push(BundleType {
            wrapper_type: "UnityEngine.AnimationCurve".into(),
            target_type: "UnityEngine.AnimationCurve".into(),
            parent_type: None,
            has_deserialize: true,
            serialize_marker: false,
            is_union_base: false,
            union_key: None,
            native_member_count: Some(3),
            wire: vec![
                BundleMember {
                    name: "preWrapMode".into(),
                    ty: wrap_ty.into(),
                    collection_encoding: None,
                    pair_mid_pad: None,
                    pair_end_pad: None,
                },
                BundleMember {
                    name: "postWrapMode".into(),
                    ty: wrap_ty.into(),
                    collection_encoding: None,
                    pair_mid_pad: None,
                    pair_end_pad: None,
                },
                BundleMember {
                    name: "keys".into(),
                    ty: "UnityEngine.Keyframe[]".into(),
                    collection_encoding: Some(CollectionEncoding::Memcpy),
                    pair_mid_pad: None,
                    pair_end_pad: None,
                },
            ],
            memorypack_wire: None,
        });
    }

    let unmanaged = layouts
        .unmanaged
        .values()
        .map(|u| {
            let wrapper_kind = match u.status {
                UnmanagedStatus::Il2cppNullableUnmanaged => BundleWrapperKind::Nullable,
                UnmanagedStatus::Il2cppOptionalUnmanaged => BundleWrapperKind::Optional,
                UnmanagedStatus::Il2cppNativeValuetype
                | UnmanagedStatus::Il2cppValuetupleUnmanaged => BundleWrapperKind::None,
            };
            let (flag_field, value_field) = match wrapper_kind {
                BundleWrapperKind::None => (None, None),
                BundleWrapperKind::Nullable => (
                    u.fields.iter().position(|f| f.name == "hasValue"),
                    u.fields.iter().position(|f| f.name == "value"),
                ),
                BundleWrapperKind::Optional => (
                    u.fields.iter().position(|f| f.name == "enabled"),
                    u.fields.iter().position(|f| f.name == "value"),
                ),
            };
            BundleUnmanaged {
                type_name: u.type_name.clone(),
                payload_size: u.payload_size,
                alignment: u.alignment.unwrap_or(1).max(1),
                wrapper_kind,
                flag_field,
                value_field,
                collection_encoding: u.collection_encoding,
                fields: u.fields.clone(),
            }
        })
        .collect();

    let enums = layouts
        .enums
        .iter()
        .map(|(name, e)| (name.clone(), e.width))
        .collect();

    RuntimeBundle {
        format: BUNDLE_FORMAT.into(),
        schema_version: BUNDLE_SCHEMA_VERSION,
        generated_by: "beyond-schema-dumper".into(),
        protocol: BundleProtocol {
            null_header: 255,
            wide_header: 250,
            null_collection: -1,
            string_pool_magic: string_pool.magic.clone(),
            string_pool_empty: string_pool.empty,
            string_pool_null: string_pool.null,
        },
        types,
        unmanaged,
        enums,
        unions: union_map.clone(),
        by_basename: type_index.by_basename.clone(),
        root_rules: root_rules.clone(),
        kinds,
    }
}

fn build_bundle_type(
    w: &WrapperSchema,
    markers: &HashSet<&str>,
    wrapper_targets: &HashSet<&str>,
    layouts: &TypeLayouts,
) -> Option<BundleType> {
    let target_type = w.target_type.as_deref()?.to_string();
    let wire = w
        .wire_order
        .iter()
        .map(|m| build_bundle_member(m, wrapper_targets, layouts))
        .collect();
    let memorypack_wire = w.memorypack_wire.as_ref().map(|members| {
        members
            .iter()
            .map(|m| build_bundle_member(m, wrapper_targets, layouts))
            .collect()
    });
    Some(BundleType {
        wrapper_type: w.wrapper_type.clone(),
        serialize_marker: markers.contains(target_type.as_str()),
        target_type,
        parent_type: w.parent_type.clone(),
        has_deserialize: w.has_deserialize,
        is_union_base: w.is_union_base,
        union_key: w.union_key.clone(),
        native_member_count: w.native_member_count,
        wire,
        memorypack_wire,
    })
}

fn build_bundle_member(
    m: &MemberProp,
    wrapper_targets: &HashSet<&str>,
    layouts: &TypeLayouts,
) -> BundleMember {
    let (pair_mid_pad, pair_end_pad) = compute_dict_pair_padding(&m.ty, wrapper_targets, layouts);
    BundleMember {
        name: m.name.clone(),
        ty: m.ty.clone(),
        collection_encoding: m.collection_encoding,
        pair_mid_pad,
        pair_end_pad,
    }
}

fn compute_dict_pair_padding(
    ty: &str,
    wrapper_targets: &HashSet<&str>,
    layouts: &TypeLayouts,
) -> (Option<i32>, Option<i32>) {
    let WireKind::Dictionary { key, value } = wire::classify(ty) else {
        return (None, None);
    };
    if layouts.enums.contains_key(&key) || wrapper_targets.contains(value.as_str()) {
        return (None, None);
    }
    let Some((key_size, key_align)) =
        inner_memcpy_size_align(&key, &layouts.enums, &layouts.unmanaged)
    else {
        return (None, None);
    };
    let Some((val_size, val_align)) =
        inner_memcpy_size_align(&value, &layouts.enums, &layouts.unmanaged)
    else {
        return (None, None);
    };
    let pair_align = key_align.max(val_align).max(1);
    let mid_pad = align_up(key_size, val_align.max(1)) - key_size;
    let total = key_size + mid_pad + val_size;
    let end_pad = align_up(total, pair_align) - total;
    if mid_pad > 0 || end_pad > 0 {
        (Some(mid_pad), Some(end_pad))
    } else {
        (None, None)
    }
}

fn align_up(value: i32, align: i32) -> i32 {
    if align <= 1 {
        value
    } else {
        (value + align - 1) / align * align
    }
}
