use crate::codegen::MethodVa;
use crate::context::Il2CppContext;
use crate::native::disasm::{
    collect_function_regions_bounded, find_call_targets, follow_jmps, has_remaining_cmp,
    immediate_i32, mem_base_disp, near_branch_target, PdataIndex,
};
use crate::native::runtime_symbols::{ReaderOffsets, RuntimeSymbols};
use crate::pe::PeImage;
use iced_x86::{FlowControl, Instruction, MemorySize, Mnemonic, OpKind, Register};
use std::collections::{BTreeMap, BTreeSet};

/// Object-header byte compare: `movzx r32, r/m8` then `cmp r8, N`.
/// Distinguishes from union tags, which `movzx` a u16.
pub fn find_inline_member_count(instrs: &[Instruction]) -> Option<i32> {
    let mut found = None;
    for (i, instr) in instrs.iter().enumerate() {
        let is_u8_movzx = instr.mnemonic() == Mnemonic::Movzx
            && instr.op_count() >= 2
            && match instr.op1_kind() {
                OpKind::Memory => instr.memory_size() == MemorySize::UInt8,
                OpKind::Register => instr.op1_register().size() == 1,
                _ => false,
            };
        if !is_u8_movzx {
            continue;
        }
        let window_limit = instr.next_ip() + 192;
        let mut saw_null = false;
        for cmp in &instrs[i + 1..] {
            if cmp.ip() >= window_limit {
                break;
            }
            if cmp.mnemonic() != Mnemonic::Cmp || cmp.op_count() < 2 {
                continue;
            }
            let is_r8 = cmp.op0_kind() == OpKind::Register && cmp.op0_register().size() == 1;
            let is_m8 = cmp.op0_kind() == OpKind::Memory && cmp.memory_size() == MemorySize::UInt8;
            if (!is_r8 && !is_m8) || cmp.op1_kind() != OpKind::Immediate8 {
                continue;
            }
            let imm = cmp.immediate8() as i32;
            if imm == 0xFF {
                saw_null = true;
            } else if (1..=128).contains(&imm) && (saw_null || found.is_none()) {
                found = Some(imm);
            }
        }
    }
    found
}

pub fn record_struct_memcpy(
    pe: &PeImage,
    syms: &RuntimeSymbols,
    struct_memcpy: &mut BTreeMap<String, BTreeMap<i32, usize>>,
    declaring: &str,
    instrs: &[Instruction],
) {
    let mut counts = find_struct_memcpy_counts(instrs, syms.offsets.advance);
    for (width, n) in find_helper_struct_memcpy_counts(pe, syms, instrs) {
        let slot = counts.entry(width).or_insert(0);
        *slot = (*slot).max(n);
    }
    if counts.is_empty() {
        return;
    }
    let entry = struct_memcpy.entry(declaring.to_string()).or_default();
    for (width, n) in counts {
        let slot = entry.entry(width).or_insert(0);
        *slot = (*slot).max(n);
    }
}

/// Inline unmanaged struct copies: `add [reader + advance_off], N`.
pub fn find_struct_memcpy_counts(
    instrs: &[Instruction],
    advance_off: Option<u32>,
) -> BTreeMap<i32, usize> {
    let mut counts = BTreeMap::new();
    let Some(adv) = advance_off else {
        return counts;
    };
    for instr in instrs {
        if instr.mnemonic() != Mnemonic::Add || instr.op_count() < 2 {
            continue;
        }
        if mem_base_disp(instr, 0) != Some(adv) {
            continue;
        }
        let Some(imm) = immediate_i32(instr, 1) else {
            continue;
        };
        if (1..=512).contains(&imm) {
            *counts.entry(imm).or_insert(0) += 1;
        }
    }
    counts
}

fn find_helper_struct_memcpy_counts(
    pe: &PeImage,
    syms: &RuntimeSymbols,
    instrs: &[Instruction],
) -> BTreeMap<i32, usize> {
    let mut counts = BTreeMap::new();
    let mut i = 0usize;
    while i < instrs.len() {
        let Some(width) = match_mov_struct_width(&instrs[i]) else {
            i += 1;
            continue;
        };
        let end = instrs.len().min(i + 8);
        let mut matched_call = None;
        for (j, call_instr) in instrs[i + 1..end].iter().enumerate() {
            if call_instr.mnemonic() == Mnemonic::Call {
                if let Some(target) = near_branch_target(call_instr) {
                    if syms.advance_vas.contains(&target)
                        || callee_advances_reader(pe, target, syms.offsets.advance)
                    {
                        *counts.entry(width).or_insert(0) += 1;
                        matched_call = Some(i + 1 + j);
                    }
                }
                break;
            }
        }
        i = matched_call.map_or(i + 1, |c| c + 1);
    }
    counts
}

fn match_mov_struct_width(instr: &Instruction) -> Option<i32> {
    if instr.mnemonic() != Mnemonic::Mov
        || instr.op_count() < 2
        || instr.op0_kind() != OpKind::Register
    {
        return None;
    }
    let reg = instr.op0_register();
    if !matches!(
        reg,
        Register::ECX
            | Register::EDX
            | Register::R8D
            | Register::R9D
            | Register::CL
            | Register::DL
            | Register::R8L
            | Register::R9L
    ) {
        return None;
    }
    let imm = immediate_i32(instr, 1)?;
    (1..=512).contains(&imm).then_some(imm)
}

fn callee_advances_reader(pe: &PeImage, va: u64, advance_off: Option<u32>) -> bool {
    let Some(adv) = advance_off else {
        return false;
    };
    let Some(bytes) = pe.slice_va(va, 96) else {
        return false;
    };
    let instrs = crate::native::disasm::decode_slice(va, bytes);
    callee_has_reader_advance(&instrs, adv)
}

/// `add [reg + advance_off], r64/r32` — MemoryPackReader.Advance.
pub fn callee_has_reader_advance(instrs: &[Instruction], advance_off: u32) -> bool {
    instrs.iter().any(|instr| {
        instr.mnemonic() == Mnemonic::Add
            && instr.op_count() >= 2
            && instr.op1_kind() == OpKind::Register
            && mem_base_disp(instr, 0) == Some(advance_off)
    })
}

pub fn record_array_strides(
    pe: &PeImage,
    pdata: &PdataIndex,
    offsets: ReaderOffsets,
    known_entries: Option<&BTreeSet<u64>>,
    array_strides: &mut BTreeMap<String, BTreeSet<i32>>,
    declaring: &str,
    instrs: &[Instruction],
) {
    for (_, target) in find_call_targets(instrs) {
        if !pe.is_executable_va(target) {
            continue;
        }
        let regions = collect_function_regions_bounded(pe, pdata, target, 12, known_entries);
        let mut saw_rem = false;
        let mut saw_neg1 = false;
        let mut strides = BTreeSet::new();
        for region in regions {
            if has_remaining_cmp(&region.instrs, offsets.remaining, 4) {
                saw_rem = true;
            }
            if has_cmp_neg1_instrs(&region.instrs) {
                saw_neg1 = true;
            }
            for instr in &region.instrs {
                if let Some(s) = stride_from_instr(instr) {
                    strides.insert(s);
                }
            }
        }
        if saw_rem && saw_neg1 && strides.len() == 1 {
            if let Some(&stride) = strides.iter().next() {
                array_strides
                    .entry(declaring.to_string())
                    .or_default()
                    .insert(stride);
            }
        }
    }
}

fn stride_from_instr(instr: &Instruction) -> Option<i32> {
    match instr.mnemonic() {
        Mnemonic::Shl if instr.op_count() >= 2 && instr.op1_kind() == OpKind::Immediate8 => {
            let shift = instr.immediate8();
            if (1..=12).contains(&shift) {
                let stride = 1i32 << shift;
                if (2..=4096).contains(&stride) {
                    return Some(stride);
                }
            }
            None
        }
        Mnemonic::Lea
            if instr.op_count() >= 2
                && instr.op1_kind() == OpKind::Memory
                && !instr.is_ip_rel_memory_operand()
                && instr.memory_index() != Register::None
                && instr.memory_index_scale() > 1 =>
        {
            let scale = instr.memory_index_scale() as i32;
            (2..=4096).contains(&scale).then_some(scale)
        }
        Mnemonic::Imul => {
            let imm_op = match instr.op_count() {
                2 => 1,
                3 => 2,
                _ => return None,
            };
            let imm = immediate_i32(instr, imm_op)?;
            (2..=4096).contains(&imm).then_some(imm)
        }
        _ => None,
    }
}

fn has_cmp_neg1_instrs(instrs: &[Instruction]) -> bool {
    instrs.iter().any(is_cmp_reg_neg1)
}

fn is_cmp_reg_neg1(instr: &Instruction) -> bool {
    instr.mnemonic() == Mnemonic::Cmp
        && instr.op_count() >= 2
        && instr.op0_kind() == OpKind::Register
        && immediate_i32(instr, 1) == Some(-1)
}

pub fn build_declaring_to_target(
    ctx: &Il2CppContext<'_>,
    target_name_by_wrapper_td: &BTreeMap<usize, String>,
) -> BTreeMap<String, String> {
    let mut declaring_to_target: BTreeMap<String, String> = BTreeMap::new();
    for (&wrapper_td, target) in target_name_by_wrapper_td {
        let Some(td) = ctx.meta.type_defs.get(wrapper_td) else {
            continue;
        };
        if let Ok(name) = ctx.meta.type_name(td) {
            declaring_to_target.insert(name, target.clone());
        }
        declaring_to_target.insert(ctx.ts.typedef_full_name(wrapper_td as i32), target.clone());
        for child in ctx.meta.nested_children(td) {
            let ctd = &ctx.meta.type_defs[child];
            if let Ok(name) = ctx.meta.type_name(ctd) {
                declaring_to_target.insert(name, target.clone());
            }
            declaring_to_target.insert(ctx.ts.typedef_full_name(child as i32), target.clone());
        }
    }
    declaring_to_target
}

/// Parent wrapper/formatter Deserialize calling another `*ForMemoryPack.Deserialize`
/// within its bounded `.pdata` + CFG regions means that nested valuetype uses the
/// object-header formatter rather than raw `memcpy`.
pub fn record_nested_formatters_in_region(
    pe: &PeImage,
    declaring_name: &str,
    instrs: &[Instruction],
    method_by_va: &BTreeMap<u64, &MethodVa>,
    declaring_to_target: &BTreeMap<String, String>,
    out: &mut BTreeMap<String, BTreeSet<String>>,
) {
    let parent_target = declaring_to_target.get(declaring_name);
    for instr in instrs {
        let target = match instr.flow_control() {
            FlowControl::Call | FlowControl::UnconditionalBranch => near_branch_target(instr),
            _ => None,
        };
        let Some(c) = target else {
            continue;
        };
        let resolved = follow_jmps(pe, c, 6);
        let Some(callee) = method_by_va.get(&c).or_else(|| method_by_va.get(&resolved)) else {
            continue;
        };
        if callee.name != "Deserialize" {
            continue;
        }
        let Some(tgt) = declaring_to_target.get(&callee.declaring_name) else {
            continue;
        };
        if parent_target == Some(tgt) {
            continue;
        }
        out.entry(declaring_name.to_string())
            .or_default()
            .insert(tgt.clone());
    }
}
