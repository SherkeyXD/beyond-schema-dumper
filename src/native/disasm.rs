use crate::pe::PeImage;
use iced_x86::{
    Decoder, DecoderOptions, FlowControl, Instruction, MemorySize, Mnemonic, OpKind, Register,
};
use std::collections::{BTreeSet, VecDeque};

#[derive(Debug, Clone, Copy)]
pub struct PdataFn {
    pub begin_va: u64,
    pub end_va: u64,
}

#[derive(Debug, Default)]
pub struct PdataIndex {
    entries: Vec<(u32, u32)>,
}

impl PdataIndex {
    pub fn load(pe: &PeImage) -> Self {
        let Some(sec) = pe.section_by_name(".pdata") else {
            return Self::default();
        };
        let start = sec.raw_ptr as usize;
        let end = (start + sec.raw_size as usize).min(pe.data.len());
        let mut entries = Vec::new();
        let mut off = start;
        while off + 12 <= end {
            let begin = u32::from_le_bytes(pe.data[off..off + 4].try_into().unwrap());
            let finish = u32::from_le_bytes(pe.data[off + 4..off + 8].try_into().unwrap());
            if finish > begin {
                entries.push((begin, finish));
            }
            off += 12;
        }
        entries.sort_unstable_by_key(|&(b, _)| b);
        Self { entries }
    }

    pub fn bounds(&self, pe: &PeImage, va: u64) -> Option<PdataFn> {
        if va < pe.image_base {
            return None;
        }
        let rva = u32::try_from(va - pe.image_base).ok()?;
        let pos = self.entries.partition_point(|&(b, _)| b <= rva);
        if pos == 0 {
            return None;
        }
        let (begin, finish) = self.entries[pos - 1];
        if rva >= begin && rva < finish {
            Some(PdataFn {
                begin_va: pe.image_base + begin as u64,
                end_va: pe.image_base + finish as u64,
            })
        } else {
            None
        }
    }
}

pub struct DecodedRegion<'a> {
    pub begin: u64,
    pub bytes: &'a [u8],
    pub instrs: Vec<Instruction>,
}

pub fn decode_slice(ip: u64, bytes: &[u8]) -> Vec<Instruction> {
    let mut decoder = Decoder::with_ip(64, bytes, ip, DecoderOptions::NONE);
    let mut out = Vec::new();
    while decoder.can_decode() {
        let instr = decoder.decode();
        if instr.is_invalid() {
            break;
        }
        out.push(instr);
    }
    out
}

/// Follow up to `limit` direct `jmp` instructions (skipping optional `endbr64`).
pub fn follow_jmps(pe: &PeImage, mut va: u64, limit: usize) -> u64 {
    for _ in 0..limit {
        let Some(bytes) = pe.slice_va(va, 16) else {
            return va;
        };
        let mut decoder = Decoder::with_ip(64, bytes, va, DecoderOptions::NONE);
        let Some(instr) = decode_next_non_endbr(&mut decoder) else {
            return va;
        };
        if instr.mnemonic() == Mnemonic::Jmp {
            if let Some(target) = near_branch_target(&instr) {
                va = target;
                continue;
            }
            if instr.is_ip_rel_memory_operand() {
                if let Some(target) = pe.read_u64_va(instr.ip_rel_memory_address()) {
                    if pe.is_executable_va(target) {
                        va = target;
                        continue;
                    }
                }
            }
        }
        // `call rel32` as the only instruction of a tiny stub
        if instr.mnemonic() == Mnemonic::Call {
            if let Some(next) = decode_next_non_endbr(&mut decoder) {
                if next.mnemonic() == Mnemonic::Ret || next.mnemonic() == Mnemonic::Int3 {
                    if let Some(target) = near_branch_target(&instr) {
                        va = target;
                        continue;
                    }
                }
            }
        }
        return va;
    }
    va
}

fn decode_next_non_endbr(decoder: &mut Decoder<'_>) -> Option<Instruction> {
    while decoder.can_decode() {
        let instr = decoder.decode();
        if instr.is_invalid() {
            return None;
        }
        if instr.mnemonic() == Mnemonic::Endbr64 || instr.mnemonic() == Mnemonic::Nop {
            continue;
        }
        return Some(instr);
    }
    None
}

pub fn near_branch_target(instr: &Instruction) -> Option<u64> {
    if instr.op_count() == 0 {
        return None;
    }
    match instr.op0_kind() {
        OpKind::NearBranch16 | OpKind::NearBranch32 | OpKind::NearBranch64 => {
            Some(instr.near_branch_target())
        }
        _ => None,
    }
}

pub fn immediate_i32(instr: &Instruction, op: u32) -> Option<i32> {
    match instr.op_kind(op) {
        OpKind::Immediate8 => Some(instr.immediate8() as i8 as i32),
        OpKind::Immediate8to16 => Some(instr.immediate8to16() as i32),
        OpKind::Immediate8to32 => Some(instr.immediate8to32()),
        OpKind::Immediate8to64 => Some(instr.immediate8to64() as i32),
        OpKind::Immediate16 => Some(instr.immediate16() as i16 as i32),
        OpKind::Immediate32 => Some(instr.immediate32() as i32),
        OpKind::Immediate32to64 => Some(instr.immediate32to64() as i32),
        _ => None,
    }
}

pub fn cmp_imm_value(instr: &Instruction) -> Option<i32> {
    if instr.mnemonic() != Mnemonic::Cmp || instr.op_count() < 2 {
        return None;
    }
    immediate_i32(instr, 1)
}

pub fn mem_base_disp(instr: &Instruction, op: u32) -> Option<u32> {
    if instr.op_kind(op) != OpKind::Memory || instr.is_ip_rel_memory_operand() {
        return None;
    }
    let base = instr.memory_base();
    if base == Register::RSP || base == Register::None {
        return None;
    }
    Some(instr.memory_displacement32())
}

pub fn has_remaining_cmp(
    instrs: &[Instruction],
    remaining_off: Option<u32>,
    expected_imm: u64,
) -> bool {
    for instr in instrs {
        if instr.mnemonic() == Mnemonic::Cmp
            && matches!(
                instr.op1_kind(),
                OpKind::Immediate8 | OpKind::Immediate8to32 | OpKind::Immediate32
            )
            && instr.immediate(1) == expected_imm
        {
            if let Some(disp) = mem_base_disp(instr, 0) {
                if remaining_off.map_or((0x08..=0x200).contains(&disp), |off| disp == off) {
                    return true;
                }
            }
        }
    }
    false
}

pub fn stores_length_out(instrs: &[Instruction]) -> bool {
    for instr in instrs {
        if instr.mnemonic() == Mnemonic::Mov
            && instr.op1_kind() == OpKind::Register
            && instr.memory_index() == Register::None
            && mem_base_disp(instr, 0) == Some(0)
        {
            return true;
        }
    }
    false
}

pub fn find_cmp_qword_zero_disp(instrs: &[Instruction], expected_disp: Option<u32>) -> Option<u32> {
    for instr in instrs {
        if instr.mnemonic() == Mnemonic::Cmp
            && instr.op_count() >= 2
            && instr.memory_size() == MemorySize::UInt64
            && matches!(
                instr.op1_kind(),
                OpKind::Immediate8 | OpKind::Immediate8to64 | OpKind::Immediate32to64
            )
            && instr.immediate(1) == 0
        {
            let Some(disp) = mem_base_disp(instr, 0) else {
                continue;
            };
            match expected_disp {
                Some(exp) if disp == exp => return Some(disp),
                None if (0x08..=0x200).contains(&disp) => return Some(disp),
                _ => {}
            }
        }
    }
    None
}

/// Collect bounded executable regions belonging to `entry_va`, following
/// `.pdata` bounds and cold-split `jmp`/`jcc` chunks without spilling into
/// unrelated adjacent functions.
pub fn collect_function_regions<'a>(
    pe: &'a PeImage,
    pdata: &PdataIndex,
    entry_va: u64,
    max_chunks: usize,
) -> Vec<DecodedRegion<'a>> {
    collect_function_regions_bounded(pe, pdata, entry_va, max_chunks, None)
}

/// Same as `collect_function_regions`, additionally refusing to follow non-entry jumps
/// or fallthrough boundaries that enter a distinct known IL2CPP method entry VA.
pub fn collect_function_regions_bounded<'a>(
    pe: &'a PeImage,
    pdata: &PdataIndex,
    entry_va: u64,
    max_chunks: usize,
    known_entries: Option<&BTreeSet<u64>>,
) -> Vec<DecodedRegion<'a>> {
    let entry = pdata.bounds(pe, entry_va).unwrap_or(PdataFn {
        begin_va: entry_va,
        end_va: entry_va.saturating_add(0x100),
    });

    let mut visited_ranges: Vec<(u64, u64)> = Vec::new();
    let mut queued_starts: BTreeSet<u64> = BTreeSet::new();
    let mut queue: VecDeque<u64> = VecDeque::new();
    let mut regions: Vec<DecodedRegion<'a>> = Vec::new();

    queued_starts.insert(entry.begin_va);
    queue.push_back(entry.begin_va);

    let entry_size = entry.end_va.saturating_sub(entry.begin_va);
    let follow_uncond_as_body = entry_size < 0x100;

    while let Some(chunk_va) = queue.pop_front() {
        if regions.len() >= max_chunks {
            break;
        }
        let real_bounds = pdata.bounds(pe, chunk_va);
        let has_real_pdata = real_bounds.is_some();
        let bounds = real_bounds.unwrap_or(PdataFn {
            begin_va: chunk_va,
            end_va: chunk_va.saturating_add(0x100),
        });
        let begin = if regions.is_empty() {
            entry_va.max(bounds.begin_va)
        } else {
            bounds.begin_va
        };
        let end = bounds.end_va.max(begin);
        if visited_ranges.iter().any(|&(a, b)| begin >= a && begin < b) {
            continue;
        }
        let size = end.saturating_sub(begin) as usize;
        if size == 0 {
            continue;
        }
        let Some(bytes) = pe.slice_va(begin, size) else {
            continue;
        };

        let mut instrs = decode_slice(begin, bytes);
        let mut effective_bytes = bytes;
        let mut effective_end = end;
        if !has_real_pdata {
            // Without `.pdata` unwind bounds we only guessed a 0x100 window; stop at
            // the first unconditional exit past any local forward branch so we never
            // scan into an adjacent function.
            let mut max_local_target = begin;
            let mut cut_at: Option<(usize, u64)> = None;
            for (i, instr) in instrs.iter().enumerate() {
                if matches!(
                    instr.flow_control(),
                    FlowControl::ConditionalBranch | FlowControl::UnconditionalBranch
                ) {
                    if let Some(t) = near_branch_target(instr) {
                        if t >= begin && t < end {
                            max_local_target = max_local_target.max(t);
                        }
                    }
                }
                if matches!(
                    instr.flow_control(),
                    FlowControl::Return | FlowControl::UnconditionalBranch | FlowControl::Exception
                ) && instr.next_ip() >= max_local_target
                {
                    cut_at = Some((i + 1, instr.next_ip()));
                    break;
                }
            }
            if let Some((cnt, cut_ip)) = cut_at {
                instrs.truncate(cnt);
                let cut_len = cut_ip.saturating_sub(begin) as usize;
                if cut_len > 0 && cut_len <= bytes.len() {
                    effective_bytes = &bytes[..cut_len];
                    effective_end = cut_ip;
                }
            }
        }

        visited_ranges.push((begin, effective_end));
        let is_entry = regions.is_empty();
        for (idx, instr) in instrs.iter().enumerate() {
            let target = match instr.flow_control() {
                FlowControl::ConditionalBranch => near_branch_target(instr),
                FlowControl::UnconditionalBranch => {
                    // Leading thunk or intra-function cold split jump, not arbitrary tail calls
                    if (is_entry && (follow_uncond_as_body || idx < 4)) || !is_entry {
                        near_branch_target(instr)
                    } else {
                        None
                    }
                }
                _ => None,
            };
            let Some(target) = target else {
                continue;
            };
            if !pe.is_executable_va(target) {
                continue;
            }
            if visited_ranges
                .iter()
                .any(|&(a, b)| target >= a && target < b)
            {
                continue;
            }
            let tb = pdata
                .bounds(pe, target)
                .map(|b| b.begin_va)
                .unwrap_or(target);
            if tb != entry.begin_va
                && known_entries.is_some_and(|e| e.contains(&target) || e.contains(&tb))
                && ((!is_entry && instr.flow_control() == FlowControl::UnconditionalBranch)
                    || instr.flow_control() == FlowControl::ConditionalBranch)
            {
                continue;
            }
            if queued_starts.insert(tb) {
                queue.push_back(tb);
            }
        }

        // Hot/cold split functions can fall straight through from one `.pdata` entry
        // into the immediately following `.pdata` entry when the last instruction is
        // not a `ret` or unconditional jump. Never fall through out of synthetic windows,
        // and never fall through into another known method's entry point (e.g. past inline jump tables).
        if has_real_pdata {
            if let Some(last) = instrs
                .iter()
                .rev()
                .find(|ins| !matches!(ins.mnemonic(), Mnemonic::Nop | Mnemonic::Int3))
            {
                if !matches!(
                    last.flow_control(),
                    FlowControl::Return | FlowControl::UnconditionalBranch | FlowControl::Exception
                ) && pe.is_executable_va(effective_end)
                    && !visited_ranges
                        .iter()
                        .any(|&(a, b)| effective_end >= a && effective_end < b)
                {
                    if let Some(next_bounds) = pdata.bounds(pe, effective_end) {
                        let crosses_method = next_bounds.begin_va != entry.begin_va
                            && known_entries.is_some_and(|e| {
                                e.contains(&effective_end) || e.contains(&next_bounds.begin_va)
                            });
                        if !crosses_method && queued_starts.insert(next_bounds.begin_va) {
                            queue.push_back(next_bounds.begin_va);
                        }
                    }
                }
            }
        }

        regions.push(DecodedRegion {
            begin,
            bytes: effective_bytes,
            instrs,
        });
    }
    regions
}

/// Extract direct `call rel32` targets using true instruction boundaries.
pub fn find_call_targets(instrs: &[Instruction]) -> Vec<(u64, u64)> {
    let mut out = Vec::new();
    for instr in instrs {
        if instr.mnemonic() == Mnemonic::Call {
            if let Some(target) = near_branch_target(instr) {
                out.push((instr.ip(), target));
            }
        }
    }
    out
}
