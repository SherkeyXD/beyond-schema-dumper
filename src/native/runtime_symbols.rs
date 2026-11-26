use crate::codegen::CodeMap;
use crate::context::Il2CppContext;
use crate::native::disasm::{
    decode_slice, find_call_targets, find_cmp_qword_zero_disp, follow_jmps, has_remaining_cmp,
    mem_base_disp, stores_length_out,
};
use crate::pe::PeImage;
use iced_x86::{Instruction, Mnemonic, OpKind};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Clone, Copy, Default)]
pub struct ReaderOffsets {
    pub remaining: Option<u32>,
    pub advance: Option<u32>,
    pub type_klass: Option<u32>,
}

#[derive(Debug, Default)]
pub struct RuntimeSymbols {
    pub offsets: ReaderOffsets,
    pub header_vas: BTreeSet<u64>,
    pub collection_header_vas: BTreeSet<u64>,
    pub bool_vas: BTreeSet<u64>,
    pub int_vas: BTreeSet<u64>,
    pub uint_vas: BTreeSet<u64>,
    pub long_vas: BTreeSet<u64>,
    pub ulong_vas: BTreeSet<u64>,
    pub float_vas: BTreeSet<u64>,
    pub double_vas: BTreeSet<u64>,
    pub byte_vas: BTreeSet<u64>,
    pub short_vas: BTreeSet<u64>,
    pub string_vas: BTreeSet<u64>,
    pub value_vas: BTreeSet<u64>,
    pub advance_vas: BTreeSet<u64>,
}

impl RuntimeSymbols {
    pub fn resolve(ctx: &Il2CppContext<'_>, code: &CodeMap) -> Self {
        let mut by_name: BTreeMap<String, Vec<u64>> = BTreeMap::new();
        for m in &code.methods {
            if is_reader_or_provider(&m.declaring_name) {
                by_name.entry(m.name.clone()).or_default().push(m.va);
            }
        }

        let header_vas = named_vas(&by_name, &["TryReadObjectHeader", "ReadObjectHeader"]);
        let collection_header_vas = named_vas(&by_name, &["TryReadCollectionHeader"]);
        let bool_vas = named_vas(&by_name, &["ReadBoolean"]);
        let byte_vas = named_vas(&by_name, &["ReadByte", "ReadSByte"]);
        let short_vas = named_vas(&by_name, &["ReadInt16", "ReadUInt16"]);
        let int_vas = named_vas(&by_name, &["ReadInt32", "ReadVarIntInt32"]);
        let uint_vas = named_vas(&by_name, &["ReadUInt32", "ReadVarIntUInt32"]);
        let long_vas = named_vas(&by_name, &["ReadInt64", "ReadVarIntInt64"]);
        let ulong_vas = named_vas(&by_name, &["ReadUInt64", "ReadVarIntUInt64"]);
        let float_vas = named_vas(&by_name, &["ReadSingle"]);
        let double_vas = named_vas(&by_name, &["ReadDouble"]);
        let value_vas = named_vas(&by_name, &["ReadValue", "GetFormatter"]);
        let advance_vas = named_vas(&by_name, &["Advance"]);

        let offsets = resolve_reader_offsets(
            ctx,
            &header_vas,
            &collection_header_vas,
            &advance_vas,
            &int_vas,
            &value_vas,
        );

        let string_vas = expand_string_helpers(
            ctx.pe,
            &named_vas(&by_name, &["ReadString"]),
            offsets.remaining,
        );

        Self {
            offsets,
            header_vas,
            collection_header_vas,
            bool_vas,
            int_vas,
            uint_vas,
            long_vas,
            ulong_vas,
            float_vas,
            double_vas,
            byte_vas,
            short_vas,
            string_vas,
            value_vas,
            advance_vas,
        }
    }
}

fn is_reader_or_provider(declaring_name: &str) -> bool {
    let leaf = crate::wire::type_leaf(declaring_name);
    leaf == "MemoryPackReader" || leaf == "MemoryPackFormatterProvider"
}

fn named_vas(map: &BTreeMap<String, Vec<u64>>, names: &[&str]) -> BTreeSet<u64> {
    names
        .iter()
        .filter_map(|n| map.get(*n))
        .flatten()
        .copied()
        .collect()
}

fn resolve_reader_offsets(
    ctx: &Il2CppContext<'_>,
    header_vas: &BTreeSet<u64>,
    collection_header_vas: &BTreeSet<u64>,
    advance_vas: &BTreeSet<u64>,
    int_vas: &BTreeSet<u64>,
    value_vas: &BTreeSet<u64>,
) -> ReaderOffsets {
    let mut reader_fields: BTreeMap<String, u32> = BTreeMap::new();
    for (ti, td) in ctx.meta.type_defs.iter().enumerate() {
        let full = ctx.ts.typedef_full_name(ti as i32);
        if crate::wire::type_leaf(&full) != "MemoryPackReader" {
            continue;
        }
        if td.field_count == 0 || td.field_index < 0 {
            continue;
        }
        let start = td.field_index as usize;
        for local in 0..td.field_count as usize {
            let Some(f) = ctx.meta.fields.get(start + local) else {
                break;
            };
            let Ok(fname) = ctx.meta.string(f.name_index) else {
                continue;
            };
            if let Some(&off) = ctx.field_offs.get(&(ti, local)) {
                if off >= 0 {
                    reader_fields.insert(fname, off as u32);
                }
            }
        }
        break;
    }

    // 1. Remaining offset: probe TryReadObjectHeader (`cmp [reg+off], 1`) or
    // TryReadCollectionHeader (`cmp [reg+off], 4`), cross-checked with metadata.
    let mut remaining = header_vas
        .iter()
        .find_map(|&va| probe_cmp_mem_imm(ctx.pe, va, 1))
        .or_else(|| {
            collection_header_vas
                .iter()
                .find_map(|&va| probe_cmp_mem_imm(ctx.pe, va, 4))
        })
        .or_else(|| {
            int_vas
                .iter()
                .find_map(|&va| probe_cmp_mem_imm(ctx.pe, va, 4))
        });
    if remaining.is_none() {
        for key in ["remaining", "left", "_remaining", "_left"] {
            if let Some(&off) = reader_fields.get(key) {
                remaining = Some(off);
                break;
            }
        }
    }

    // 2. Advance offset: probe `Advance` or `ReadInt32` (`add [reg+off], ...`),
    // cross-checked with metadata fields (`advancedCount` / `offset`).
    let mut advance = advance_vas
        .iter()
        .find_map(|&va| probe_add_mem_disp(ctx.pe, va))
        .or_else(|| {
            header_vas
                .iter()
                .find_map(|&va| probe_inc_or_add_mem_disp(ctx.pe, va, remaining))
        })
        .or_else(|| {
            int_vas
                .iter()
                .find_map(|&va| probe_inc_or_add_mem_disp(ctx.pe, va, remaining))
        });
    if advance.is_none() {
        for key in ["advancedCount", "offset", "cursor", "_advancedCount"] {
            if let Some(&off) = reader_fields.get(key) {
                advance = Some(off);
                break;
            }
        }
    }

    // 3. Type.klass offset in `GetFormatter` / `ReadValue`: `cmp qword ptr [reg+disp], 0`
    let type_klass = value_vas.iter().find_map(|&va| {
        let instrs = decode_entry(ctx.pe, va, 128)?;
        find_cmp_qword_zero_disp(&instrs, None)
    });

    ReaderOffsets {
        remaining,
        advance,
        type_klass,
    }
}

fn decode_entry(pe: &PeImage, va: u64, max_bytes: usize) -> Option<Vec<Instruction>> {
    let target = follow_jmps(pe, va, 4);
    let bytes = pe.slice_va(target, max_bytes)?;
    Some(decode_slice(target, bytes))
}

fn probe_cmp_mem_imm(pe: &PeImage, va: u64, expected_imm: u64) -> Option<u32> {
    for instr in decode_entry(pe, va, 128)? {
        if instr.mnemonic() == Mnemonic::Cmp
            && matches!(
                instr.op1_kind(),
                OpKind::Immediate8 | OpKind::Immediate8to32 | OpKind::Immediate32
            )
            && instr.immediate(1) == expected_imm
        {
            if let Some(disp) = mem_base_disp(&instr, 0) {
                if (0x08..=0x200).contains(&disp) {
                    return Some(disp);
                }
            }
        }
    }
    None
}

fn probe_add_mem_disp(pe: &PeImage, va: u64) -> Option<u32> {
    for instr in decode_entry(pe, va, 128)? {
        if instr.mnemonic() == Mnemonic::Add {
            if let Some(disp) = mem_base_disp(&instr, 0) {
                if (0x08..=0x200).contains(&disp) {
                    return Some(disp);
                }
            }
        }
    }
    None
}

fn probe_inc_or_add_mem_disp(pe: &PeImage, va: u64, remaining_off: Option<u32>) -> Option<u32> {
    for instr in decode_entry(pe, va, 128)? {
        if !matches!(instr.mnemonic(), Mnemonic::Add | Mnemonic::Inc) {
            continue;
        }
        let Some(disp) = mem_base_disp(&instr, 0) else {
            continue;
        };
        if Some(disp) != remaining_off && (0x08..=0x200).contains(&disp) {
            return Some(disp);
        }
    }
    None
}

/// ReadString thunks call the collection-header helper (`cmp [r+rem], 4` + out-pointer store).
fn expand_string_helpers(
    pe: &PeImage,
    string_vas: &BTreeSet<u64>,
    remaining_off: Option<u32>,
) -> BTreeSet<u64> {
    let mut out = string_vas.clone();
    for &va in string_vas {
        let Some(bytes) = pe.slice_va(va, 128) else {
            continue;
        };
        let instrs = decode_slice(va, bytes);
        for (_, c) in find_call_targets(&instrs) {
            let Some(body) = pe.slice_va(c, 96) else {
                continue;
            };
            let body_instrs = decode_slice(c, body);
            if has_remaining_cmp(&body_instrs, remaining_off, 4) && stores_length_out(&body_instrs)
            {
                out.insert(c);
            }
        }
    }
    out
}
