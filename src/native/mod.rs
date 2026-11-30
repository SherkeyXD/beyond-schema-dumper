pub mod collections;
pub mod disasm;
pub mod formatter_wire;
pub mod runtime_symbols;
pub mod typeinfo;
pub mod unions;

use crate::codegen::{CodeMap, MethodVa};
use crate::context::Il2CppContext;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashSet};

pub use formatter_wire::MemorypackMember;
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
            16,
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
            let specs = typeinfo::scan_region_methodspecs(ctx, &region.instrs);
            if !specs.unmanaged_array_elems.is_empty() {
                facts
                    .unmanaged_array_elems
                    .entry(method.declaring_name.clone())
                    .or_default()
                    .extend(specs.unmanaged_array_elems);
            }
            if !specs.non_memcpy_collections.is_empty() {
                facts
                    .non_memcpy_collections
                    .entry(method.declaring_name.clone())
                    .or_default()
                    .extend(specs.non_memcpy_collections);
            }
            if !specs.read_unmanaged_types.is_empty() {
                facts
                    .read_unmanaged_types
                    .entry(method.declaring_name.clone())
                    .or_default()
                    .extend(specs.read_unmanaged_types);
            }
            if method.name == "Deserialize" && !specs.read_value_types.is_empty() {
                let entry = facts
                    .nested_formatters
                    .entry(method.declaring_name.clone())
                    .or_default();
                for ty in specs.read_value_types {
                    if !ty.starts_with("System.Nullable") && !ty.starts_with("Beyond.Optional") {
                        entry.insert(ty);
                    }
                }
            }
        }
    }

    facts.unions = unions::finalize_unions(raw_unions);
    facts.memorypack_wires =
        formatter_wire::recover_memorypack_wires(ctx, code, &pdata, &syms, &method_by_va);
    facts
}
