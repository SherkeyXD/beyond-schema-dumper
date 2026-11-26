use crate::layout::TypeLayouts;
use crate::schema::{MarkerSchema, WrapperSchema};
use crate::wire::{self, basename_of};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashSet};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TypeIndexDocument {
    pub generated_by: String,
    pub usage: String,
    pub identity: TypeIndexIdentity,
    pub by_type: BTreeMap<String, TypeIndexTarget>,
    pub by_basename: BTreeMap<String, Vec<String>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TypeIndexIdentity {
    pub file_basename: String,
    pub path_segments: String,
    pub path_tokens: String,
    pub polymorphic_base: String,
    pub hashset: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TypeIndexTarget {
    pub serialize_marker: bool,
    pub entries: Vec<TypeIndexEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TypeIndexEntry {
    pub wrapper_type: String,
    pub typedef_index: usize,
    pub target_typedef_index: Option<usize>,
    pub assembly: String,
    pub target_assembly: Option<String>,
    pub orders_differ: bool,
    pub has_formatter: bool,
    pub formatter_type: Option<String>,
    pub wire: Vec<TypeIndexWire>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TypeIndexWire {
    pub name: String,
    #[serde(rename = "type")]
    pub ty: String,
    pub kind: String,
}

pub fn build_type_index(
    wrappers: &[WrapperSchema],
    markers: &[MarkerSchema],
    layouts: &TypeLayouts,
) -> TypeIndexDocument {
    let marker_types: HashSet<&str> = markers.iter().map(|m| m.type_name.as_str()).collect();
    let targets: HashSet<&str> = wrappers
        .iter()
        .filter_map(|w| w.target_type.as_deref())
        .collect();

    let mut by_type_groups: BTreeMap<&str, Vec<&WrapperSchema>> = BTreeMap::new();
    for w in wrappers {
        let Some(target) = w.target_type.as_deref() else {
            continue;
        };
        by_type_groups.entry(target).or_default().push(w);
    }

    let mut by_type = BTreeMap::new();
    for (target, group) in &by_type_groups {
        let entries = group
            .iter()
            .map(|w| {
                let wire = w
                    .wire_order
                    .iter()
                    .map(|m| {
                        let mut kind = wire::classify(&m.ty).label().to_string();
                        if kind == "named" {
                            kind = if layouts.unmanaged.contains_key(&m.ty) {
                                "unmanaged".into()
                            } else if layouts.enums.contains_key(&m.ty) {
                                "enum".into()
                            } else if targets.contains(m.ty.as_str()) {
                                "object".into()
                            } else if m.ty.contains("SerializeFieldDictionary") {
                                "dictionary_v2".into()
                            } else {
                                "unresolved".into()
                            };
                        }
                        TypeIndexWire {
                            name: m.name.clone(),
                            ty: m.ty.clone(),
                            kind,
                        }
                    })
                    .collect();
                TypeIndexEntry {
                    wrapper_type: w.wrapper_type.clone(),
                    typedef_index: w.typedef_index,
                    target_typedef_index: w.target_typedef_index,
                    assembly: w.assembly.clone(),
                    target_assembly: w.target_assembly.clone(),
                    orders_differ: w.orders_differ,
                    has_formatter: w.has_formatter,
                    formatter_type: w.formatter_type.clone(),
                    wire,
                }
            })
            .collect();
        by_type.insert(
            (*target).to_string(),
            TypeIndexTarget {
                serialize_marker: marker_types.contains(target),
                entries,
            },
        );
    }

    let mut by_base: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for target in by_type.keys() {
        by_base
            .entry(basename_of(target))
            .or_default()
            .insert(target.clone());
    }
    let mut by_basename = BTreeMap::new();
    for (base, set) in by_base {
        let mut names: Vec<String> = set.into_iter().collect();
        names.sort_by(|a, b| {
            let am = marker_types.contains(a.as_str());
            let bm = marker_types.contains(b.as_str());
            bm.cmp(&am).then(a.cmp(b))
        });
        by_basename.insert(base, names);
    }

    TypeIndexDocument {
        generated_by: "beyond-schema-dumper".into(),
        usage: "When deserializing VFS JsonData, map Data/Json/**/{Basename}.json to by_basename[Basename]. Each string is a key in by_type. Prefer serialize_marker=true when several entries match. Deserialize with entries[].wire (wire_order), not target field declaration order. kind=string is a Beyond StringPool int32.".into(),
        identity: TypeIndexIdentity {
            file_basename: "by_basename[file stem]. If missing and the stem ends with Table, try {stem minus Table}DataTable.".into(),
            path_segments: "Each JsonData folder name is tried as a basename, then {folder}Data and {folder}Json (SpawnerConfig→SpawnerConfigData, AnimationConfig→AnimationConfigJson).".into(),
            path_tokens: "If several types remain, pick the unique type whose wire length equals the root object header and whose name tokens overlap the JsonData path. Ignore stopwords data/json/config/table/system. Prefer serialize_marker.".into(),
            polymorphic_base: "A wrapper with has_deserialize=false and derived wrappers (parent_type / is_union_base) is polymorphic. The payload is either a union tag then the unique child memberCount, or the child object header alone.".into(),
            hashset: "System.Collections.Generic.HashSet`1<T> uses the same int32-count layout as List`1<T>.".into(),
        },
        by_type,
        by_basename,
    }
}
