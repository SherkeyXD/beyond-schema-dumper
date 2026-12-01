pub mod collections;
pub mod disasm;
pub mod formatter_wire;
pub mod roots;
pub mod runtime_symbols;
pub mod typeinfo;
pub mod unions;

use crate::codegen::{CodeMap, MethodVa};
use crate::context::Il2CppContext;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashSet};

pub use formatter_wire::MemorypackMember;
pub use roots::RootRules;
pub use runtime_symbols::ReaderOffsets;
pub use unions::{decoder_union_map, UnionTable, UnionTag};

#[derive(Debug, Default)]
pub struct WrapperLookup {
    pub wrapper_by_target_td: BTreeMap<usize, String>,
    pub target_name_by_td: BTreeMap<usize, String>,
    pub target_name_by_wrapper_td: BTreeMap<usize, String>,
    pub union_base_wrapper_tds: BTreeSet<usize>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct NativeFacts {
    pub unions: Vec<UnionTable>,
    pub member_counts: BTreeMap<String, i32>,
    /// Wrapper type -> native `T[]` memcpy strides recovered from callees.
    pub array_strides: BTreeMap<String, BTreeSet<i32>>,
    /// Wrapper/formatter declaring name -> element types passed to `ReadUnmanagedArray<T>`.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub unmanaged_array_elems: BTreeMap<String, BTreeSet<String>>,
    /// Wrapper/formatter declaring name -> collection/field types passed to `ReadPackable<T>`, `ReadArray<Elem>`, or `ReadValue<T>`.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub non_memcpy_collections: BTreeMap<String, BTreeSet<String>>,
    /// Wrapper/formatter declaring name -> element types read via non-memcpy collection readers (`ReadArray`, `ReadList`, `ListFormatter`).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub formatter_collection_elems: BTreeMap<String, BTreeSet<String>>,
    /// Wrapper type -> count of inline/helper `Advance` unmanaged copies.
    pub struct_memcpy: BTreeMap<String, BTreeMap<i32, usize>>,
    /// Wrapper/formatter declaring name -> types passed to `ReadUnmanaged<T>` via MethodSpec.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub read_unmanaged_types: BTreeMap<String, BTreeSet<String>>,
    /// Target type -> members of the nested `T+TFormatter` MemoryPack formatter.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub memorypack_wires: BTreeMap<String, Vec<MemorypackMember>>,
    /// Parent ForMemoryPack declaring name -> unmanaged targets whose
    /// `*ForMemoryPack.Deserialize` is called directly from that parent.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub nested_formatters: BTreeMap<String, BTreeSet<String>>,
    /// Element types whose closed collection formatters (`HashSetFormatter<T>`,
    /// `ListFormatter<T>`, `CollectionFormatter<T>`, `ArrayFormatter<T>`) read via Formatter.
    #[serde(skip)]
    pub generic_formatter_elems: BTreeSet<String>,
    /// Element types whose closed collection formatters read via `ReadUnmanagedArray`.
    #[serde(skip)]
    pub generic_memcpy_elems: BTreeSet<String>,
    /// `(key_type, val_type)` dictionary pairs whose closed `DictionaryFormatter<K, V>.Deserialize`
    /// reads unmanaged `val_type` via `*ForMemoryPack` / `ReadPackable<V>` instead of `ReadUnmanaged<V>`.
    #[serde(skip)]
    pub dict_formatter_pairs: BTreeSet<(String, String)>,
    /// Dynamically resolved MemoryPackReader offsets (diagnostic visibility).
    #[serde(default)]
    pub reader_offsets: ReaderOffsetsSummary,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ReaderOffsetsSummary {
    pub remaining: Option<u32>,
    pub advance: Option<u32>,
    pub type_klass: Option<u32>,
}

pub fn analyze(
    ctx: &mut Il2CppContext<'_>,
    code: &CodeMap,
    wrappers: &WrapperLookup,
) -> NativeFacts {
    let pdata = disasm::PdataIndex::load(ctx.pe);
    let syms = runtime_symbols::RuntimeSymbols::resolve(ctx, code);
    let known_entries: BTreeSet<u64> = code.methods.iter().map(|m| m.va).collect();
    let method_by_va: BTreeMap<u64, &MethodVa> = code.methods.iter().map(|m| (m.va, m)).collect();
    let declaring_to_target =
        collections::build_declaring_to_target(ctx, &wrappers.target_name_by_wrapper_td);
    let method_owner_td = build_method_owner_table(ctx);
    let wrapper_td_to_target = build_wrapper_td_to_target(ctx, &wrappers.target_name_by_wrapper_td);

    let mut facts = NativeFacts {
        reader_offsets: ReaderOffsetsSummary {
            remaining: syms.offsets.remaining,
            advance: syms.offsets.advance,
            type_klass: syms.offsets.type_klass,
        },
        ..Default::default()
    };

    let mut raw_unions = Vec::new();
    let mut seen_va = HashSet::new();
    for method in &code.methods {
        if (method.name != "Deserialize" && method.name != ".cctor")
            || !method.declaring_name.contains("ForMemoryPack")
        {
            continue;
        }
        if !seen_va.insert(method.va) {
            continue;
        }
        let regions = disasm::collect_function_regions_bounded(
            ctx.pe,
            &pdata,
            method.va,
            64,
            Some(&known_entries),
        );

        if method.name == "Deserialize" {
            let td = &ctx.meta.type_defs[method.typedef_index];
            let owner_td = ctx
                .ts
                .typedef_index_of(td.declaring_type_index)
                .map(|i| i as usize)
                .unwrap_or(method.typedef_index);
            let allow_single_tag = wrappers.union_base_wrapper_tds.contains(&owner_td);
            if let Some(u) =
                unions::analyze_method_unions(ctx, wrappers, method, &regions, allow_single_tag)
            {
                raw_unions.push(u);
            }
        }

        for region in &regions {
            if region.bytes.len() < 16 {
                continue;
            }
            if let Some(n) = collections::find_inline_member_count(&region.instrs) {
                facts
                    .member_counts
                    .entry(method.declaring_name.clone())
                    .and_modify(|cur| *cur = (*cur).max(n))
                    .or_insert(n);
            }
            collections::record_array_strides(
                ctx.pe,
                &pdata,
                syms.offsets,
                Some(&known_entries),
                &mut facts.array_strides,
                &method.declaring_name,
                &region.instrs,
            );
            collections::record_struct_memcpy(
                ctx.pe,
                &syms,
                &mut facts.struct_memcpy,
                &method.declaring_name,
                &region.instrs,
            );
            collections::record_nested_formatters_in_region(
                ctx.pe,
                &method.declaring_name,
                &region.instrs,
                &method_by_va,
                &declaring_to_target,
                &mut facts.nested_formatters,
            );
            let specs = typeinfo::scan_region_methodspecs(ctx, &region.instrs, &method_owner_td);
            let parent_target = declaring_to_target.get(&method.declaring_name);
            if !specs.unmanaged_array_elems.is_empty() {
                facts
                    .unmanaged_array_elems
                    .entry(method.declaring_name.clone())
                    .or_default()
                    .extend(specs.unmanaged_array_elems);
            }
            if !specs.non_memcpy_collections.is_empty() {
                let entry = facts
                    .non_memcpy_collections
                    .entry(method.declaring_name.clone())
                    .or_default();
                for ty in specs.non_memcpy_collections {
                    let normalized = normalize_wrapper_type(&ty, &declaring_to_target);
                    entry.insert(ty);
                    entry.insert(normalized);
                }
            }
            if !specs.formatter_collection_elems.is_empty() {
                let entry = facts
                    .formatter_collection_elems
                    .entry(method.declaring_name.clone())
                    .or_default();
                for ty in specs.formatter_collection_elems {
                    entry.insert(normalize_wrapper_type(&ty, &declaring_to_target));
                }
            }
            if !specs.read_unmanaged_types.is_empty() {
                facts
                    .read_unmanaged_types
                    .entry(method.declaring_name.clone())
                    .or_default()
                    .extend(specs.read_unmanaged_types);
            }
            if method.name == "Deserialize" {
                let mut nested_targets = BTreeSet::new();
                for ty in specs.read_value_types {
                    let mapped = normalize_wrapper_type(&ty, &declaring_to_target);
                    if !mapped.starts_with("System.Nullable")
                        && !mapped.starts_with("Beyond.Optional")
                        && parent_target != Some(&mapped)
                    {
                        nested_targets.insert(mapped);
                    }
                }
                for td in specs.referenced_typeinfo_tds {
                    if let Some(tgt) = wrapper_td_to_target.get(&td) {
                        if !tgt.starts_with("System.Nullable")
                            && !tgt.starts_with("Beyond.Optional")
                            && parent_target != Some(tgt)
                        {
                            nested_targets.insert(tgt.clone());
                        }
                    }
                }
                if !nested_targets.is_empty() {
                    facts
                        .nested_formatters
                        .entry(method.declaring_name.clone())
                        .or_default()
                        .extend(nested_targets);
                }
            }
        }
    }

    let wrapper_targets: HashSet<String> = wrapper_td_to_target.values().cloned().collect();
    let generic_vas: BTreeSet<u64> = code
        .generic_methods
        .iter()
        .map(|gm| gm.va)
        .chain(known_entries.iter().copied())
        .collect();
    for gm in &code.generic_methods {
        if gm.method_name != "Deserialize" {
            continue;
        }
        if let Some(elem) = generic_collection_elem(gm) {
            if !wrapper_targets.contains(&elem) || !seen_va.insert(gm.va) {
                continue;
            }
            let (used_memcpy, used_formatter) = probe_generic_formatter_va(
                ctx,
                &pdata,
                &generic_vas,
                &method_owner_td,
                &method_by_va,
                &declaring_to_target,
                &wrapper_td_to_target,
                gm.va,
                &gm.declaring_type,
                &elem,
            );
            if used_memcpy {
                facts.generic_memcpy_elems.insert(elem.clone());
            }
            if used_formatter && !used_memcpy {
                facts.generic_formatter_elems.insert(elem);
            }
        } else if let Some((key, val)) = generic_dict_pair(gm) {
            if !wrapper_targets.contains(&val) || !seen_va.insert(gm.va) {
                continue;
            }
            let (used_memcpy, used_formatter) = probe_generic_formatter_va(
                ctx,
                &pdata,
                &generic_vas,
                &method_owner_td,
                &method_by_va,
                &declaring_to_target,
                &wrapper_td_to_target,
                gm.va,
                &gm.declaring_type,
                &val,
            );
            if used_formatter && !used_memcpy {
                facts.dict_formatter_pairs.insert((key, val));
            }
        }
    }

    facts.unions = unions::finalize_unions(raw_unions);
    facts.memorypack_wires =
        formatter_wire::recover_memorypack_wires(ctx, code, &pdata, &syms, &method_by_va);
    facts
}

#[allow(clippy::too_many_arguments)]
fn probe_generic_formatter_va(
    ctx: &mut Il2CppContext<'_>,
    pdata: &disasm::PdataIndex,
    known_entries: &BTreeSet<u64>,
    method_owner_td: &[usize],
    method_by_va: &BTreeMap<u64, &MethodVa>,
    declaring_to_target: &BTreeMap<String, String>,
    wrapper_td_to_target: &BTreeMap<usize, String>,
    va: u64,
    declaring_type: &str,
    elem: &str,
) -> (bool, bool) {
    let regions =
        disasm::collect_function_regions_bounded(ctx.pe, pdata, va, 32, Some(known_entries));
    let mut used_memcpy = false;
    let mut used_formatter = false;
    let mut nested_tmp: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for region in &regions {
        if region.bytes.len() < 16 {
            continue;
        }
        let specs = typeinfo::scan_region_methodspecs(ctx, &region.instrs, method_owner_td);
        if specs.unmanaged_array_elems.contains(elem) || specs.read_unmanaged_types.contains(elem) {
            used_memcpy = true;
        }
        for ty in &specs.read_value_types {
            if normalize_wrapper_type(ty, declaring_to_target) == elem {
                used_formatter = true;
            }
        }
        for td in &specs.referenced_typeinfo_tds {
            if wrapper_td_to_target.get(td).is_some_and(|t| t == elem) {
                used_formatter = true;
            }
        }
        collections::record_nested_formatters_in_region(
            ctx.pe,
            declaring_type,
            &region.instrs,
            method_by_va,
            declaring_to_target,
            &mut nested_tmp,
        );
        if nested_tmp
            .get(declaring_type)
            .is_some_and(|s| s.contains(elem))
        {
            used_formatter = true;
        }
    }
    (used_memcpy, used_formatter)
}

fn generic_collection_elem(gm: &crate::codegen::GenericMethodVa) -> Option<String> {
    if gm.class_args.len() != 1 {
        return None;
    }
    let leaf = gm
        .declaring_type
        .rsplit(['.', '+'])
        .next()
        .unwrap_or(&gm.declaring_type);
    if matches!(
        leaf,
        "HashSetFormatter`1"
            | "ListFormatter`1"
            | "CollectionFormatter`1"
            | "ArrayFormatter`1"
            | "ReadOnlyListFormatter`1"
            | "ReadOnlyCollectionFormatter`1"
    ) {
        Some(gm.class_args[0].trim().to_string())
    } else {
        None
    }
}

fn generic_dict_pair(gm: &crate::codegen::GenericMethodVa) -> Option<(String, String)> {
    if gm.class_args.len() != 2 {
        return None;
    }
    let leaf = gm
        .declaring_type
        .rsplit(['.', '+'])
        .next()
        .unwrap_or(&gm.declaring_type);
    if matches!(
        leaf,
        "DictionaryFormatter`2"
            | "ReadOnlyDictionaryFormatter`2"
            | "ConcurrentDictionaryFormatter`2"
            | "SerializeFieldDictionaryFormatter`2"
            | "KeyValuePairFormatter`2"
    ) {
        Some((
            gm.class_args[0].trim().to_string(),
            gm.class_args[1].trim().to_string(),
        ))
    } else {
        None
    }
}

pub fn build_method_owner_table(ctx: &Il2CppContext<'_>) -> Vec<usize> {
    let mut owner = vec![usize::MAX; ctx.meta.methods.len()];
    for (ti, td) in ctx.meta.type_defs.iter().enumerate() {
        if td.method_count == 0 || td.method_index < 0 {
            continue;
        }
        let start = td.method_index as usize;
        let end = (start + td.method_count as usize).min(owner.len());
        for slot in &mut owner[start..end] {
            *slot = ti;
        }
    }
    owner
}

fn build_wrapper_td_to_target(
    ctx: &Il2CppContext<'_>,
    target_name_by_wrapper_td: &BTreeMap<usize, String>,
) -> BTreeMap<usize, String> {
    let mut map = BTreeMap::new();
    for (&wrapper_td, target) in target_name_by_wrapper_td {
        map.insert(wrapper_td, target.clone());
        if let Some(td) = ctx.meta.type_defs.get(wrapper_td) {
            for child in ctx.meta.nested_children(td) {
                map.insert(child, target.clone());
            }
        }
    }
    map
}

fn normalize_wrapper_type(ty: &str, declaring_to_target: &BTreeMap<String, String>) -> String {
    let trimmed = ty.trim();
    if let Some(target) = declaring_to_target.get(trimmed) {
        return target.clone();
    }
    if let Some(elem) = trimmed.strip_suffix("[]") {
        if let Some(target) = declaring_to_target.get(elem.trim()) {
            return format!("{target}[]");
        }
    }
    if let Some((head, args)) = crate::wire::split_generic(trimmed) {
        if args.len() == 1 {
            if let Some(target) = declaring_to_target.get(args[0].trim()) {
                return format!("{head}<{target}>");
            }
        }
    }
    trimmed.to_string()
}
