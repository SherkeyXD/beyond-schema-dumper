use crate::codegen::{CodeMap, MethodVa};
use crate::context::Il2CppContext;
use crate::native::disasm::{
    collect_function_regions, decode_slice, find_call_targets, find_cmp_qword_zero_disp,
    follow_jmps, has_remaining_cmp, mem_base_disp, near_branch_target, stores_length_out,
    PdataIndex,
};
use crate::native::runtime_symbols::RuntimeSymbols;
use crate::pe::PeImage;
use crate::wire::{type_leaf, CollectionEncoding};
use iced_x86::{Instruction, Mnemonic, OpKind};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};

/// One member of a nested MemoryPack `TFormatter` (UTF-8 strings, not StringPool).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MemorypackMember {
    pub name: String,
    #[serde(rename = "type")]
    pub ty: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub collection_encoding: Option<CollectionEncoding>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum MpRead {
    Header,
    Bool,
    Byte,
    Short,
    Int,
    UInt,
    Long,
    ULong,
    Float,
    Double,
    Utf8,
    Value,
}

impl MpRead {
    fn type_name(self) -> &'static str {
        match self {
            Self::Bool => "bool",
            Self::Byte => "byte",
            Self::Short => "short",
            Self::Int => "int",
            Self::UInt => "uint",
            Self::Long => "long",
            Self::ULong => "ulong",
            Self::Float => "float",
            Self::Double => "double",
            Self::Utf8 => "string",
            Self::Value | Self::Header => "object",
        }
    }
}

struct TargetFieldInfo {
    name: String,
    ty: String,
    offset: Option<i32>,
}

/// Nested `T+TFormatter` (not Beyond `*ForMemoryPack`) is MemoryPack's generated
/// formatter used by `ReadValue<T>`. Recovers wire members from `Deserialize`
/// calls and maps stored field offsets back to target metadata fields.
pub fn recover_memorypack_wires(
    ctx: &mut Il2CppContext<'_>,
    code: &CodeMap,
    pdata: &PdataIndex,
    syms: &RuntimeSymbols,
    method_by_va: &BTreeMap<u64, &MethodVa>,
) -> BTreeMap<String, Vec<MemorypackMember>> {
    let full_name_index = ctx.ts.build_full_name_index();
    let mut parent_of_formatter: BTreeMap<String, (String, usize)> = BTreeMap::new();
    for ti in 0..ctx.meta.type_defs.len() {
        let name = ctx.ts.typedef_full_name(ti as i32);
        let Some((parent, leaf)) = name.rsplit_once('+') else {
            continue;
        };
        if leaf.contains("ForMemoryPack") {
            continue;
        }
        let parent_leaf = type_leaf(parent);
        if leaf != format!("{parent_leaf}Formatter") {
            continue;
        }
        let Some(&parent_td) = full_name_index.get(parent) else {
            continue;
        };
        parent_of_formatter.insert(leaf.to_string(), (parent.to_string(), parent_td));
        parent_of_formatter.insert(name.clone(), (parent.to_string(), parent_td));
        if let Some((_, short)) = parent.rsplit_once('.') {
            parent_of_formatter.insert(format!("{short}+{leaf}"), (parent.to_string(), parent_td));
        }
    }

    let mut out: BTreeMap<String, Vec<MemorypackMember>> = BTreeMap::new();
    for m in &code.methods {
        let Some((target, target_td)) = parent_of_formatter.get(&m.declaring_name) else {
            continue;
        };
        if m.name != "Deserialize" && m.name != "Register" && m.name != ".cctor" {
            continue;
        }

        let target_fields = collect_inherited_fields(ctx, *target_td);
        let field_by_offset: HashMap<i32, &TargetFieldInfo> = target_fields
            .iter()
            .filter_map(|f| f.offset.map(|off| (off, f)))
            .collect();

        let regions = collect_function_regions(ctx.pe, pdata, m.va, 8);
        let mut events: Vec<(MpRead, Option<i32>)> = Vec::new();
        let mut seen_header = false;
        let mut gap = 0usize;

        for region in regions {
            for (idx, instr) in region.instrs.iter().enumerate() {
                let Some(call_target) = (match instr.mnemonic() {
                    Mnemonic::Call => near_branch_target(instr),
                    _ => None,
                }) else {
                    continue;
                };
                if method_by_va.get(&call_target).map(|x| x.name.as_str()) == Some(".ctor") {
                    continue;
                }
                match classify_mp_callee(ctx.pe, call_target, syms) {
                    Some(MpRead::Header) => {
                        if seen_header && !events.is_empty() {
                            break;
                        }
                        seen_header = true;
                        gap = 0;
                    }
                    Some(other) if seen_header => {
                        let stored_off = find_next_store_offset(
                            ctx.pe,
                            syms,
                            &region.instrs[idx + 1..],
                            &field_by_offset,
                        );
                        events.push((other, stored_off));
                        gap = 0;
                    }
                    Some(_) => {}
                    None => {
                        if seen_header && !events.is_empty() {
                            gap += 1;
                            if gap >= 6 {
                                break;
                            }
                        }
                    }
                }
                if events.len() >= 32 {
                    break;
                }
            }
        }

        if !seen_header || events.is_empty() {
            continue;
        }
        let members = build_members_from_events(&events, &target_fields, &field_by_offset);
        let entry = out.entry(target.clone()).or_default();
        if members.len() > entry.len() {
            *entry = members;
        }
    }
    out
}

fn collect_inherited_fields(ctx: &mut Il2CppContext<'_>, target_td: usize) -> Vec<TargetFieldInfo> {
    let mut chain = Vec::new();
    let mut cur = Some(target_td as i32);
    for _ in 0..16 {
        let Some(td_idx) = cur else {
            break;
        };
        chain.push(td_idx as usize);
        cur = ctx.ts.next_parent_typedef(td_idx);
    }
    chain.reverse();

    let mut out = Vec::new();
    for ti in chain {
        for f in ctx.ts.instance_fields(ti) {
            let offset = ctx.field_offs.get(&(ti, f.field_index)).copied();
            out.push(TargetFieldInfo {
                name: f.name,
                ty: f.ty,
                offset,
            });
        }
    }
    out
}

/// Look ahead between the current reader call and the next MemoryPackReader call
/// for a memory store whose displacement matches one of the target type's instance field offsets.
fn find_next_store_offset(
    pe: &PeImage,
    syms: &RuntimeSymbols,
    window: &[Instruction],
    field_by_offset: &HashMap<i32, &TargetFieldInfo>,
) -> Option<i32> {
    for instr in window.iter().take(24) {
        if instr.mnemonic() == Mnemonic::Call {
            if let Some(target) = near_branch_target(instr) {
                if classify_mp_callee(pe, target, syms).is_some() {
                    break;
                }
            }
            continue;
        }
        if instr.mnemonic() == Mnemonic::Mov {
            if let Some(disp) = mem_base_disp(instr, 0) {
                let disp = disp as i32;
                if field_by_offset.contains_key(&disp) {
                    return Some(disp);
                }
            }
        }
    }
    None
}

fn build_members_from_events(
    events: &[(MpRead, Option<i32>)],
    target_fields: &[TargetFieldInfo],
    field_by_offset: &HashMap<i32, &TargetFieldInfo>,
) -> Vec<MemorypackMember> {
    let mut remaining_strings: VecDeque<&TargetFieldInfo> = target_fields
        .iter()
        .filter(|f| f.ty == "string" || f.ty == "System.String")
        .collect();
    let mut remaining_params: VecDeque<&TargetFieldInfo> = target_fields
        .iter()
        .filter(|f| f.ty.contains("Param`1"))
        .collect();

    let mut counters: HashMap<&'static str, u32> = HashMap::new();
    let mut out = Vec::with_capacity(events.len());

    for (idx, &(read_kind, stored_off)) in events.iter().enumerate() {
        let matched = stored_off.and_then(|off| field_by_offset.get(&off).copied());
        if let Some(f) = matched {
            remaining_strings.retain(|s| s.name != f.name);
            remaining_params.retain(|p| p.name != f.name);
            if matches!(read_kind, MpRead::Int | MpRead::Utf8)
                && (f.ty == "string" || f.ty == "System.String")
            {
                out.push(MemorypackMember {
                    name: f.name.clone(),
                    ty: "string".into(),
                    collection_encoding: Some(CollectionEncoding::Utf8),
                });
                continue;
            }
            if read_kind == MpRead::Value {
                out.push(MemorypackMember {
                    name: f.name.clone(),
                    ty: f.ty.clone(),
                    collection_encoding: None,
                });
                continue;
            }
            out.push(MemorypackMember {
                name: f.name.clone(),
                ty: if read_kind == MpRead::Utf8 {
                    "string".into()
                } else {
                    f.ty.clone()
                },
                collection_encoding: (read_kind == MpRead::Utf8)
                    .then_some(CollectionEncoding::Utf8),
            });
            continue;
        }

        // Fallback when store is optimized/hidden inside a helper: match known Param`1 or positional slot.
        let member = match read_kind {
            MpRead::Value => {
                if let Some(p) = remaining_params.pop_front() {
                    MemorypackMember {
                        name: p.name.clone(),
                        ty: p.ty.clone(),
                        collection_encoding: None,
                    }
                } else {
                    MemorypackMember {
                        name: format!("value{idx}"),
                        ty: "object".into(),
                        collection_encoding: None,
                    }
                }
            }
            MpRead::Utf8 => {
                let name = if let Some(s) = remaining_strings.pop_front() {
                    s.name.clone()
                } else if let Some(pos) = remaining_params
                    .iter()
                    .position(|p| p.ty.contains("<object>") || p.ty.contains("<System.Object>"))
                {
                    remaining_params.remove(pos).unwrap().name.clone()
                } else {
                    let c = counters.entry("string").or_insert(0);
                    *c += 1;
                    format!("string{c}")
                };
                MemorypackMember {
                    name,
                    ty: "string".into(),
                    collection_encoding: Some(CollectionEncoding::Utf8),
                }
            }
            MpRead::Int => {
                // Inlined null-string ReadInt32(-1) can appear when a string field's fast path is inlined.
                if let Some(s) = remaining_strings.pop_front() {
                    MemorypackMember {
                        name: s.name.clone(),
                        ty: "string".into(),
                        collection_encoding: Some(CollectionEncoding::Utf8),
                    }
                } else {
                    let c = counters.entry("int").or_insert(0);
                    *c += 1;
                    let name = target_fields
                        .iter()
                        .find(|f| (f.ty == "int" || f.ty == "System.Int32") && *c == 1)
                        .map(|f| f.name.clone())
                        .unwrap_or_else(|| format!("int{c}"));
                    MemorypackMember {
                        name,
                        ty: "int".into(),
                        collection_encoding: None,
                    }
                }
            }
            other => {
                let label = other.type_name();
                let c = counters.entry(label).or_insert(0);
                *c += 1;
                MemorypackMember {
                    name: format!("{label}{c}"),
                    ty: label.into(),
                    collection_encoding: None,
                }
            }
        };
        out.push(member);
    }

    out
}

fn classify_mp_callee(pe: &PeImage, va: u64, syms: &RuntimeSymbols) -> Option<MpRead> {
    let resolved = follow_jmps(pe, va, 3);
    for cand in [va, resolved] {
        if syms.bool_vas.contains(&cand) {
            return Some(MpRead::Bool);
        }
        if syms.header_vas.contains(&cand) {
            return Some(MpRead::Header);
        }
        if syms.string_vas.contains(&cand) || call_thunks_to(pe, cand, &syms.string_vas) {
            return Some(MpRead::Utf8);
        }
        if syms.byte_vas.contains(&cand) {
            return Some(MpRead::Byte);
        }
        if syms.short_vas.contains(&cand) {
            return Some(MpRead::Short);
        }
        if syms.int_vas.contains(&cand) || call_thunks_to(pe, cand, &syms.int_vas) {
            return Some(MpRead::Int);
        }
        if syms.uint_vas.contains(&cand) {
            return Some(MpRead::UInt);
        }
        if syms.long_vas.contains(&cand) {
            return Some(MpRead::Long);
        }
        if syms.ulong_vas.contains(&cand) {
            return Some(MpRead::ULong);
        }
        if syms.float_vas.contains(&cand) {
            return Some(MpRead::Float);
        }
        if syms.double_vas.contains(&cand) {
            return Some(MpRead::Double);
        }
        if syms.value_vas.contains(&cand) || call_thunks_to(pe, cand, &syms.value_vas) {
            return Some(MpRead::Value);
        }
    }

    let bytes = pe.slice_va(resolved, 96)?;
    let instrs = decode_slice(resolved, bytes);
    let rem = syms.offsets.remaining;
    if has_remaining_cmp(&instrs, rem, 1) && has_cmp_imm8_ff(&instrs) {
        return Some(MpRead::Header);
    }
    if has_remaining_cmp(&instrs, rem, 4) && !stores_length_out(&instrs) {
        return Some(MpRead::Int);
    }
    if find_cmp_qword_zero_disp(&instrs, Some(syms.offsets.type_klass.unwrap_or(0x38))).is_some() {
        return Some(MpRead::Value);
    }
    None
}

fn call_thunks_to(pe: &PeImage, va: u64, targets: &BTreeSet<u64>) -> bool {
    let Some(bytes) = pe.slice_va(va, 96) else {
        return false;
    };
    let instrs = decode_slice(va, bytes);
    find_call_targets(&instrs)
        .iter()
        .any(|(_, c)| targets.contains(c))
}

fn has_cmp_imm8_ff(instrs: &[Instruction]) -> bool {
    instrs.iter().any(|instr| {
        instr.mnemonic() == Mnemonic::Cmp
            && instr.op_count() >= 2
            && instr.op1_kind() == OpKind::Immediate8
            && instr.immediate8() == 0xFF
    })
}
