use crate::codegen::MethodVa;
use crate::context::Il2CppContext;
use crate::native::disasm::{
    cmp_imm_value, decode_slice, follow_jmps, immediate_i32, near_branch_target, DecodedRegion,
};
use crate::native::typeinfo::find_typeinfo_index;
use crate::native::WrapperLookup;
use crate::pe::PeImage;
use crate::wire::type_leaf;
use iced_x86::{ConditionCode, Instruction, MemorySize, Mnemonic, OpKind, Register};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UnionTag {
    pub tag: i32,
    pub type_name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub wrapper_type: Option<String>,
    pub typedef_index: usize,
    pub case_va: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UnionTable {
    pub static_type: String,
    pub wrapper_type: String,
    pub formatter_type: String,
    pub deserialize_va: String,
    pub max_tag: i32,
    pub jumptable_rva: String,
    pub tags: BTreeMap<String, String>,
    pub evidence: Vec<UnionTag>,
    pub skipped: Vec<i32>,
    pub status: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum JumpTableMode {
    /// Table entries are 32-bit RVAs relative to PE `image_base`.
    ImageBaseRelative,
    /// Table entries are signed 32-bit offsets relative to `table_va`.
    TableBaseRelative,
}

#[derive(Debug, Clone, Copy)]
struct JumpTableCandidate {
    max_tag: i32,
    table_rva: u32,
    mode: JumpTableMode,
}

pub fn analyze_method_unions(
    ctx: &Il2CppContext<'_>,
    wrappers: &WrapperLookup,
    method: &MethodVa,
    regions: &[DecodedRegion<'_>],
    allow_single_tag: bool,
) -> Option<UnionTable> {
    let mut best: Option<UnionTable> = None;
    for region in regions {
        if region.bytes.len() < 16 {
            continue;
        }
        for cand in find_jumptables(ctx.pe, &region.instrs) {
            if !jumptable_is_code(ctx.pe, cand.table_rva, cand.max_tag, cand.mode) {
                continue;
            }
            let Some(union) = build_union(ctx, wrappers, cand, method) else {
                continue;
            };
            if union_is_plausible(&union, false) {
                best = Some(better_union(best, union));
            }
        }

        // Split switch: `cmp tag, N; jne cold` -> cold `ja/jae fail; jumptable` for 0..N-1.
        for (imm, target, fallthrough) in find_cmp_jne_targets(&region.instrs) {
            let Some(cold) = ctx.pe.slice_va(target, 128) else {
                continue;
            };
            let Some((table_rva, mode)) = find_ja_jumptable(ctx.pe, cold, target) else {
                continue;
            };
            let table_max = imm - 1;
            if table_max < 1 || !jumptable_is_code(ctx.pe, table_rva, table_max, mode) {
                continue;
            }
            let cand = JumpTableCandidate {
                max_tag: table_max,
                table_rva,
                mode,
            };
            let Some(mut union) = build_union(ctx, wrappers, cand, method) else {
                continue;
            };
            if let Some((_, type_name, wrapper, td)) =
                resolve_tag_target(ctx, wrappers, fallthrough, true)
            {
                union.tags.insert(imm.to_string(), type_name.clone());
                union.max_tag = union.max_tag.max(imm);
                union.evidence.push(UnionTag {
                    tag: imm,
                    type_name,
                    wrapper_type: wrapper,
                    typedef_index: td,
                    case_va: format!("{fallthrough:#x}"),
                });
                union.status = "native_split_jumptable".into();
            }
            if union_is_plausible(&union, false) {
                best = Some(better_union(best, union));
            }
        }

        let min_cases = if allow_single_tag { 1 } else { 2 };
        for cases in find_ifeq_tag_groups(Some(ctx.pe), &region.instrs, min_cases) {
            let Some(union) = build_union_from_cases(ctx, wrappers, &cases, method, min_cases)
            else {
                continue;
            };
            if union_is_plausible(&union, allow_single_tag) {
                best = Some(better_union(best, union));
            }
        }
    }
    best
}

pub fn finalize_unions(tables: Vec<UnionTable>) -> Vec<UnionTable> {
    let mut by_table: BTreeMap<String, UnionTable> = BTreeMap::new();
    for union in tables {
        let key = union.jumptable_rva.clone();
        merge_union_entry(&mut by_table, key, union);
    }
    let mut by_type: BTreeMap<String, UnionTable> = BTreeMap::new();
    for union in by_table.into_values() {
        let key = union.static_type.clone();
        merge_union_entry(&mut by_type, key, union);
    }
    let mut unions: Vec<UnionTable> = by_type.into_values().collect();
    unions.sort_by(|a, b| a.static_type.cmp(&b.static_type));
    unions
}

fn merge_union_entry(map: &mut BTreeMap<String, UnionTable>, key: String, candidate: UnionTable) {
    match map.remove(&key) {
        None => {
            map.insert(key, candidate);
        }
        Some(cur) => {
            map.insert(key, pick_union(cur, candidate));
        }
    }
}

/// Decoder-facing `{ "TypeName": { "tag": "Concrete" } }`.
pub fn decoder_union_map(unions: &[UnionTable]) -> BTreeMap<String, BTreeMap<String, String>> {
    let mut alias_count: BTreeMap<String, usize> = BTreeMap::new();
    for u in unions {
        for alias in union_aliases(&u.static_type) {
            *alias_count.entry(alias).or_insert(0) += 1;
        }
    }
    let mut map = BTreeMap::new();
    for u in unions {
        map.insert(u.static_type.clone(), u.tags.clone());
        if !u.wrapper_type.is_empty() && u.wrapper_type != u.static_type {
            map.entry(u.wrapper_type.clone())
                .or_insert_with(|| u.tags.clone());
        }
        for alias in union_aliases(&u.static_type) {
            if alias_count.get(&alias).copied().unwrap_or(0) == 1
                && alias != u.static_type
                && alias != u.wrapper_type
            {
                map.entry(alias).or_insert_with(|| u.tags.clone());
            }
        }
    }
    map
}

fn union_aliases(static_type: &str) -> Vec<String> {
    let mut out = vec![type_leaf(static_type).to_string()];
    if let Some((_, nested)) = static_type.rsplit_once('.') {
        if nested.contains('+') {
            let parts: Vec<&str> = nested.split('+').collect();
            if parts.len() >= 2 {
                out.push(format!(
                    "{}+{}",
                    parts[parts.len() - 2],
                    parts[parts.len() - 1]
                ));
            }
        }
    }
    out
}

fn resolve_tag_target(
    ctx: &Il2CppContext<'_>,
    wrappers: &WrapperLookup,
    case_va: u64,
    filter_system: bool,
) -> Option<(u64, String, Option<String>, usize)> {
    let resolved_va = follow_jmps(ctx.pe, case_va, 6);
    let type_index = find_typeinfo_index(ctx.pe, resolved_va)?;
    let td = ctx.ts.typedef_index_of(type_index).map(|i| i as usize)?;
    let type_name = wrappers
        .target_name_by_td
        .get(&td)
        .cloned()
        .or_else(|| wrappers.target_name_by_wrapper_td.get(&td).cloned())
        .unwrap_or_else(|| ctx.ts.typedef_full_name(td as i32));
    if filter_system && (type_name == "System.Type" || type_name.starts_with("System.")) {
        return None;
    }
    let wrapper = wrappers.wrapper_by_target_td.get(&td).cloned().or_else(|| {
        wrappers
            .target_name_by_wrapper_td
            .contains_key(&td)
            .then(|| ctx.ts.typedef_full_name(td as i32))
    });
    Some((resolved_va, type_name, wrapper, td))
}

fn read_jumptable_target(
    pe: &PeImage,
    table_va: u64,
    tag: i32,
    mode: JumpTableMode,
) -> Option<u64> {
    let raw = pe.read_u32_va(table_va + (tag as u64) * 4)?;
    match mode {
        JumpTableMode::ImageBaseRelative => Some(pe.image_base.wrapping_add(raw as u64)),
        JumpTableMode::TableBaseRelative => Some(table_va.wrapping_add((raw as i32) as i64 as u64)),
    }
}

fn build_union(
    ctx: &Il2CppContext<'_>,
    wrappers: &WrapperLookup,
    cand: JumpTableCandidate,
    method: &MethodVa,
) -> Option<UnionTable> {
    let max_tag = cand.max_tag;
    let table_rva = cand.table_rva;
    if !(1..=4096).contains(&max_tag) {
        return None;
    }
    let table_va = ctx.pe.image_base + table_rva as u64;
    let mut tags = BTreeMap::new();
    let mut evidence = Vec::new();
    let mut skipped = Vec::new();
    for tag in 0..=max_tag {
        let Some(raw_va) = read_jumptable_target(ctx.pe, table_va, tag, cand.mode) else {
            skipped.push(tag);
            continue;
        };
        let Some((case_va, type_name, wrapper, td)) =
            resolve_tag_target(ctx, wrappers, raw_va, false)
        else {
            skipped.push(tag);
            continue;
        };
        tags.insert(tag.to_string(), type_name.clone());
        evidence.push(UnionTag {
            tag,
            type_name,
            wrapper_type: wrapper,
            typedef_index: td,
            case_va: format!("{case_va:#x}"),
        });
    }
    if tags.len() < 2 {
        return None;
    }
    let (static_type, wrapper_type) = union_owner(
        ctx,
        method.typedef_index,
        &wrappers.target_name_by_wrapper_td,
    );
    Some(UnionTable {
        static_type,
        wrapper_type,
        formatter_type: method.declaring_name.clone(),
        deserialize_va: format!("{:#x}", method.va),
        max_tag,
        jumptable_rva: format!("{table_rva:#x}"),
        tags,
        evidence,
        skipped,
        status: match cand.mode {
            JumpTableMode::ImageBaseRelative => "native_jumptable".into(),
            JumpTableMode::TableBaseRelative => "native_table_rel_jumptable".into(),
        },
    })
}

fn union_owner(
    ctx: &Il2CppContext<'_>,
    formatter_td: usize,
    target_by_typedef: &BTreeMap<usize, String>,
) -> (String, String) {
    let td = &ctx.meta.type_defs[formatter_td];
    let wrapper_td = ctx
        .ts
        .typedef_index_of(td.declaring_type_index)
        .map(|i| i as usize)
        .unwrap_or(formatter_td);
    let wrapper_name = ctx.ts.typedef_full_name(wrapper_td as i32);
    let static_type = target_by_typedef
        .get(&wrapper_td)
        .cloned()
        .unwrap_or_else(|| wrapper_name.clone());
    (static_type, wrapper_name)
}

fn union_is_plausible(table: &UnionTable, allow_single_tag: bool) -> bool {
    let unique = table.tags.values().collect::<HashSet<_>>().len();
    if unique == 1 && allow_single_tag && table.tags.len() == 1 {
        return table.evidence.iter().all(|e| {
            e.wrapper_type.is_some()
                && e.type_name != table.static_type
                && !e.type_name.starts_with("System.")
        });
    }
    unique >= 2 && unique * 5 >= table.tags.len() * 4
}

fn better_union(best: Option<UnionTable>, candidate: UnionTable) -> UnionTable {
    match best {
        None => candidate,
        Some(cur) => pick_union(cur, candidate),
    }
}

fn pick_union(cur: UnionTable, candidate: UnionTable) -> UnionTable {
    let cu = cur.tags.values().collect::<HashSet<_>>().len();
    let nu = candidate.tags.values().collect::<HashSet<_>>().len();
    if nu > cu || (nu == cu && candidate.tags.len() > cur.tags.len()) {
        candidate
    } else {
        cur
    }
}

fn build_union_from_cases(
    ctx: &Il2CppContext<'_>,
    wrappers: &WrapperLookup,
    cases: &[(i32, u64)],
    method: &MethodVa,
    min_cases: usize,
) -> Option<UnionTable> {
    if cases.len() < min_cases {
        return None;
    }
    let max_tag = cases.iter().map(|(tag, _)| *tag).max()?;
    if !(0..=4096).contains(&max_tag) {
        return None;
    }
    if min_cases >= 2 && max_tag < 1 {
        return None;
    }
    let mut tags = BTreeMap::new();
    let mut evidence = Vec::new();
    let mut seen = HashSet::new();
    for &(tag, case_va) in cases {
        if !seen.insert(tag) {
            continue;
        }
        let Some((_, type_name, wrapper, td)) = resolve_tag_target(ctx, wrappers, case_va, true)
        else {
            continue;
        };
        tags.insert(tag.to_string(), type_name.clone());
        evidence.push(UnionTag {
            tag,
            type_name,
            wrapper_type: wrapper,
            typedef_index: td,
            case_va: format!("{case_va:#x}"),
        });
    }
    if tags.len() < min_cases {
        return None;
    }
    let (static_type, wrapper_type) = union_owner(
        ctx,
        method.typedef_index,
        &wrappers.target_name_by_wrapper_td,
    );
    let recovered: HashSet<i32> = tags.keys().filter_map(|k| k.parse().ok()).collect();
    let skipped = (0..=max_tag).filter(|t| !recovered.contains(t)).collect();
    let status = if tags.len() == 1 {
        "native_single_tag".into()
    } else {
        "native_ifeq".into()
    };
    Some(UnionTable {
        static_type,
        wrapper_type,
        formatter_type: method.declaring_name.clone(),
        deserialize_va: format!("{:#x}", method.va),
        max_tag,
        jumptable_rva: format!("ifeq:{:#x}", method.va),
        tags,
        evidence,
        skipped,
        status,
    })
}

fn jumptable_is_code(pe: &PeImage, table_rva: u32, max_tag: i32, mode: JumpTableMode) -> bool {
    let n = (max_tag as u64).saturating_add(1);
    if n == 0 {
        return false;
    }
    let table_va = pe.image_base + table_rva as u64;
    let mut exec = 0u64;
    for tag in 0..n {
        let Some(target) = read_jumptable_target(pe, table_va, tag as i32, mode) else {
            continue;
        };
        if pe.is_executable_va(target) {
            exec += 1;
        }
    }
    exec * 2 >= n
}

fn find_jumptables(pe: &PeImage, instrs: &[Instruction]) -> Vec<JumpTableCandidate> {
    let mut out = Vec::new();
    for i in 0..instrs.len() {
        let Some(imm) = cmp_imm_value(&instrs[i]) else {
            continue;
        };
        if !(1..=4096).contains(&imm) {
            continue;
        }
        let Some(j_instr) = instrs.get(i + 1) else {
            continue;
        };
        let is_jae = match j_instr.mnemonic() {
            Mnemonic::Ja => false,
            Mnemonic::Jae => true,
            _ => continue,
        };
        let max_tag = if is_jae { imm - 1 } else { imm };
        if max_tag < 1 {
            continue;
        }
        let end = instrs.len().min(i + 16);
        if let Some((table_rva, mode)) = find_table_dispatch(pe, &instrs[i + 2..end]) {
            out.push(JumpTableCandidate {
                max_tag,
                table_rva,
                mode,
            });
        }
    }
    out
}

pub fn find_cmp_jne_targets(instrs: &[Instruction]) -> Vec<(i32, u64, u64)> {
    let mut out = Vec::new();
    for i in 0..instrs.len() {
        let Some(imm) = cmp_imm_value(&instrs[i]) else {
            continue;
        };
        if !(2..=4096).contains(&imm) {
            continue;
        }
        let Some(j_instr) = instrs.get(i + 1) else {
            continue;
        };
        if j_instr.mnemonic() != Mnemonic::Jne {
            continue;
        }
        let Some(target) = near_branch_target(j_instr) else {
            continue;
        };
        out.push((imm, target, j_instr.next_ip()));
    }
    out
}

fn find_ja_jumptable(pe: &PeImage, bytes: &[u8], ip: u64) -> Option<(u32, JumpTableMode)> {
    let instrs = decode_slice(ip, bytes);
    let first = instrs.first()?;
    if !matches!(first.mnemonic(), Mnemonic::Ja | Mnemonic::Jae) {
        return None;
    }
    let end = instrs.len().min(16);
    find_table_dispatch(pe, &instrs[1..end])
}

fn find_table_dispatch(pe: &PeImage, window: &[Instruction]) -> Option<(u32, JumpTableMode)> {
    let mut lea_bases: Vec<(Register, u64)> = Vec::new();
    for (k, instr) in window.iter().enumerate() {
        if instr.mnemonic() == Mnemonic::Lea
            && instr.op0_kind() == OpKind::Register
            && instr.is_ip_rel_memory_operand()
        {
            lea_bases.push((instr.op0_register(), instr.ip_rel_memory_address()));
        }
        if let Some(rva) = scaled_index_table_rva(instr) {
            if has_index_dispatch_instrs(&window[k + 1..]) {
                return Some((rva, JumpTableMode::ImageBaseRelative));
            }
        }
        if let Some(base_reg) = scaled_index_zero_disp_base(instr) {
            if has_index_dispatch_instrs(&window[k + 1..]) {
                if let Some(&(_, table_va)) =
                    lea_bases.iter().rev().find(|&&(reg, _)| reg == base_reg)
                {
                    if let Some(rva) = table_va
                        .checked_sub(pe.image_base)
                        .and_then(|v| u32::try_from(v).ok())
                    {
                        if rva != 0 {
                            let mode = if pe
                                .read_u32_va(table_va)
                                .is_some_and(|e| pe.is_executable_va(pe.image_base + e as u64))
                            {
                                JumpTableMode::ImageBaseRelative
                            } else {
                                JumpTableMode::TableBaseRelative
                            };
                            return Some((rva, mode));
                        }
                    }
                }
            }
        }
    }
    None
}

fn scaled_index_table_rva(instr: &Instruction) -> Option<u32> {
    if !matches!(instr.mnemonic(), Mnemonic::Mov | Mnemonic::Movsxd)
        || instr.op0_kind() != OpKind::Register
        || instr.op1_kind() != OpKind::Memory
        || instr.is_ip_rel_memory_operand()
    {
        return None;
    }
    if instr.memory_index_scale() != 4 || instr.memory_index() == Register::None {
        return None;
    }
    let disp = instr.memory_displacement32();
    (disp != 0).then_some(disp)
}

fn scaled_index_zero_disp_base(instr: &Instruction) -> Option<Register> {
    if !matches!(instr.mnemonic(), Mnemonic::Mov | Mnemonic::Movsxd)
        || instr.op0_kind() != OpKind::Register
        || instr.op1_kind() != OpKind::Memory
        || instr.is_ip_rel_memory_operand()
    {
        return None;
    }
    if instr.memory_index_scale() != 4
        || instr.memory_index() == Register::None
        || instr.memory_base() == Register::None
        || instr.memory_displacement32() != 0
    {
        return None;
    }
    Some(instr.memory_base())
}

fn has_index_dispatch_instrs(window: &[Instruction]) -> bool {
    let mut has_add = false;
    let mut has_jmp = false;
    for instr in window.iter().take(6) {
        if instr.mnemonic() == Mnemonic::Add {
            has_add = true;
        }
        if instr.mnemonic() == Mnemonic::Jmp && instr.op0_kind() == OpKind::Register {
            has_jmp = true;
            break;
        }
    }
    has_add && has_jmp
}

pub fn find_ifeq_tag_groups(
    pe: Option<&PeImage>,
    instrs: &[Instruction],
    min_cases: usize,
) -> Vec<Vec<(i32, u64)>> {
    let mut out = Vec::new();
    for (i, instr) in instrs.iter().enumerate() {
        if is_tag_movzx(instr) {
            let mut visited = HashSet::new();
            if let Some(cases) = parse_ifeq_dispatch(pe, instrs, i + 1, 0, 0, &mut visited) {
                if cases.len() >= min_cases {
                    out.push(cases);
                }
            }
        }
    }
    out
}

fn is_tag_movzx(instr: &Instruction) -> bool {
    if instr.mnemonic() != Mnemonic::Movzx || instr.op_count() < 2 {
        return false;
    }
    match instr.op1_kind() {
        OpKind::Memory => matches!(instr.memory_size(), MemorySize::UInt8 | MemorySize::UInt16),
        OpKind::Register => matches!(instr.op1_register().size(), 1 | 2),
        _ => false,
    }
}

fn is_benign_dispatch_gap(instr: &Instruction) -> bool {
    matches!(
        instr.mnemonic(),
        Mnemonic::Mov | Mnemonic::Movzx | Mnemonic::Movsxd | Mnemonic::Lea | Mnemonic::Nop
    ) || (instr.mnemonic() == Mnemonic::Xor
        && instr.op_count() >= 2
        && instr.op0_kind() == OpKind::Register
        && instr.op1_kind() == OpKind::Register
        && instr.op0_register() == instr.op1_register())
}

fn parse_ifeq_dispatch(
    pe: Option<&PeImage>,
    instrs: &[Instruction],
    mut idx: usize,
    mut acc: i32,
    depth: u32,
    visited: &mut HashSet<(u64, i32)>,
) -> Option<Vec<(i32, u64)>> {
    if depth > 24 {
        return None;
    }
    if let Some(first) = instrs.get(idx) {
        if !visited.insert((first.ip(), acc)) {
            return None;
        }
    }
    let mut cases = Vec::new();
    let mut guard = 0usize;
    let mut consecutive_gaps = 0usize;
    while idx < instrs.len() && guard < 64 {
        guard += 1;
        let cur = &instrs[idx];
        if cur.mnemonic() == Mnemonic::Test
            && cur.op_count() >= 2
            && cur.op0_kind() == OpKind::Register
            && cur.op1_kind() == OpKind::Register
            && cur.op0_register() == cur.op1_register()
        {
            let Some((eq, target, next_ip)) = instrs.get(idx + 1).and_then(jcc_eq_target) else {
                break;
            };
            consecutive_gaps = 0;
            idx += 2;
            if eq {
                cases.push((acc, target));
                continue;
            }
            cases.push((acc, next_ip));
            if let Some(more) = follow_ifeq_cold(pe, instrs, target, acc, depth, visited) {
                cases.extend(more);
            }
            break;
        }
        if let Some(imm) = cmp_imm_value(cur) {
            if !(0..=128).contains(&imm) {
                break;
            }
            if let Some((eq, target, next_ip)) = instrs.get(idx + 1).and_then(jcc_eq_target) {
                consecutive_gaps = 0;
                idx += 2;
                let tag = acc + imm;
                if !(0..=128).contains(&tag) {
                    break;
                }
                if eq {
                    cases.push((tag, target));
                    continue;
                }
                cases.push((tag, next_ip));
                if let Some(more) = follow_ifeq_cold(pe, instrs, target, acc, depth, visited) {
                    cases.extend(more);
                }
                break;
            }
            // Binary-tree switch split (`cmp tag, K; ja/jae/jb/jbe/jg/jge/jl/jle subtree`).
            if let Some(target) = instrs.get(idx + 1).and_then(jcc_order_target) {
                consecutive_gaps = 0;
                idx += 2;
                if let Some(more) = follow_ifeq_cold(pe, instrs, target, acc, depth, visited) {
                    cases.extend(more);
                }
                continue;
            }
            break;
        }
        if let Some(imm) = sub_imm_value(cur) {
            if !(1..=16).contains(&imm) {
                break;
            }
            let Some((eq, target, next_ip)) = instrs.get(idx + 1).and_then(jcc_eq_target) else {
                break;
            };
            consecutive_gaps = 0;
            idx += 2;
            acc += imm;
            if !(0..=128).contains(&acc) {
                break;
            }
            if eq {
                cases.push((acc, target));
            } else {
                cases.push((acc, next_ip));
                if let Some(more) = follow_ifeq_cold(pe, instrs, target, acc, depth, visited) {
                    cases.extend(more);
                }
            }
            continue;
        }
        if is_benign_dispatch_gap(cur) && consecutive_gaps < 4 {
            consecutive_gaps += 1;
            idx += 1;
            continue;
        }
        break;
    }
    (!cases.is_empty()).then_some(cases)
}

fn follow_ifeq_cold(
    pe: Option<&PeImage>,
    instrs: &[Instruction],
    target: u64,
    acc: i32,
    depth: u32,
    visited: &mut HashSet<(u64, i32)>,
) -> Option<Vec<(i32, u64)>> {
    if let Some(pos) = instrs.iter().position(|ins| ins.ip() == target) {
        return parse_ifeq_dispatch(pe, instrs, pos, acc, depth + 1, visited);
    }
    let pe = pe?;
    let cold = pe.slice_va(target, 256)?;
    let cold_instrs = decode_slice(target, cold);
    parse_ifeq_dispatch(Some(pe), &cold_instrs, 0, acc, depth + 1, visited)
}

fn jcc_eq_target(instr: &Instruction) -> Option<(bool, u64, u64)> {
    let eq = match instr.condition_code() {
        ConditionCode::e => true,
        ConditionCode::ne => false,
        _ => return None,
    };
    let target = near_branch_target(instr)?;
    Some((eq, target, instr.next_ip()))
}

fn jcc_order_target(instr: &Instruction) -> Option<u64> {
    match instr.condition_code() {
        ConditionCode::a
        | ConditionCode::ae
        | ConditionCode::b
        | ConditionCode::be
        | ConditionCode::g
        | ConditionCode::ge
        | ConditionCode::l
        | ConditionCode::le => near_branch_target(instr),
        _ => None,
    }
}

fn sub_imm_value(instr: &Instruction) -> Option<i32> {
    if instr.mnemonic() != Mnemonic::Sub || instr.op_count() < 2 {
        return None;
    }
    immediate_i32(instr, 1)
}
