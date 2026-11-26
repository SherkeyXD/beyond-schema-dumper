use crate::context::Il2CppContext;
use crate::native::disasm::decode_slice;
use crate::pe::PeImage;
use crate::typesys::TypeSystem;
use iced_x86::{FlowControl, Instruction, Mnemonic, OpKind, Register};
use std::collections::BTreeSet;

/// Extract the first IL2CPP metadata TypeInfo token loaded via `mov reg64, [rip+disp32]`.
/// Supports all x64 GPRs (`rax..r15`, covering both `48 8B` and `4C 8B`).
pub fn find_typeinfo_index(pe: &PeImage, start: u64) -> Option<i32> {
    let bytes = pe.slice_va(start, 256)?;
    for instr in decode_slice(start, bytes) {
        if instr.mnemonic() == Mnemonic::Mov
            && instr.op0_kind() == OpKind::Register
            && instr.is_ip_rel_memory_operand()
        {
            let slot = instr.ip_rel_memory_address();
            if let Some(enc) = pe.read_u64_va(slot) {
                if enc & 1 != 0 {
                    let usage = ((enc >> 29) & 7) as u32;
                    if usage == 1 {
                        return Some(((enc >> 1) & 0x0FFF_FFFF) as i32);
                    }
                }
            }
        }
        if matches!(instr.flow_control(), FlowControl::Return) {
            break;
        }
    }
    None
}

#[derive(Debug, Clone)]
pub struct DecodedMethodSpec {
    pub method_name: String,
    pub class_args: Vec<String>,
    pub method_args: Vec<String>,
}

fn decode_generic_inst_names(
    ts: &mut TypeSystem<'_>,
    reg_insts_va: u64,
    reg_insts_count: u64,
    idx: i32,
) -> Vec<String> {
    if idx < 0 || idx as u64 >= reg_insts_count {
        return Vec::new();
    }
    let inst_va = ts
        .pe
        .read_u64_va(reg_insts_va + idx as u64 * 8)
        .unwrap_or(0);
    if inst_va == 0 {
        return Vec::new();
    }
    let Ok((arg_vas, _)) = ts.read_generic_inst_args(inst_va, 16) else {
        return Vec::new();
    };
    let mut out = Vec::with_capacity(arg_vas.len());
    for arg_va in arg_vas {
        let Some(tva) = arg_va else {
            continue;
        };
        if let Ok(t) = ts.read_type_at_va(tva) {
            out.push(ts.name_of_type(t, 0).unwrap_or_else(|_| "?".into()));
        }
    }
    out
}

/// Decode an IL2CPP MethodSpec metadata slot (`usage == 6`).
pub fn decode_methodspec(ctx: &mut Il2CppContext<'_>, slot: u64) -> Option<DecodedMethodSpec> {
    let enc = ctx.pe.read_u64_va(slot)?;
    if enc & 1 == 0 {
        return None;
    }
    let usage = ((enc >> 29) & 7) as u32;
    let idx = ((enc >> 1) & 0x0FFF_FFFF) as i32;
    if usage != 6 || idx < 0 || idx as u64 >= ctx.reg.method_specs_count {
        return None;
    }
    let ms_va = ctx.reg.method_specs + idx as u64 * 12;
    let md_idx = ctx.pe.read_u32_va(ms_va)? as usize;
    let c_idx = ctx.pe.read_u32_va(ms_va + 4)? as i32;
    let m_idx = ctx.pe.read_u32_va(ms_va + 8)? as i32;
    let md = ctx.meta.methods.get(md_idx)?;
    let method_name = ctx.meta.string(md.name_index).unwrap_or_default();
    let insts_va = ctx.reg.generic_insts;
    let insts_count = ctx.reg.generic_insts_count;
    Some(DecodedMethodSpec {
        method_name,
        class_args: decode_generic_inst_names(&mut ctx.ts, insts_va, insts_count, c_idx),
        method_args: decode_generic_inst_names(&mut ctx.ts, insts_va, insts_count, m_idx),
    })
}

/// Call-site MethodSpec usage recovered from a function region:
/// MemoryPack reader/formatter generic instantiations passed in non-`rcx` registers before `call`.
#[derive(Debug, Default)]
pub struct RegionMethodSpecs {
    pub unmanaged_array_elems: BTreeSet<String>,
    pub non_memcpy_collections: BTreeSet<String>,
    pub read_unmanaged_types: BTreeSet<String>,
    pub read_value_types: BTreeSet<String>,
}

pub fn scan_region_methodspecs(
    ctx: &mut Il2CppContext<'_>,
    instrs: &[Instruction],
) -> RegionMethodSpecs {
    let mut out = RegionMethodSpecs::default();
    if ctx.reg.method_specs == 0 || ctx.reg.method_specs_count == 0 {
        return out;
    }
    for (i, ins) in instrs.iter().enumerate() {
        if ins.mnemonic() != Mnemonic::Call {
            continue;
        }
        let mut matched = None;
        for prev in instrs[i.saturating_sub(12)..i].iter().rev() {
            if matches!(
                prev.flow_control(),
                FlowControl::Call | FlowControl::IndirectCall | FlowControl::Return
            ) {
                break;
            }
            if prev.mnemonic() == Mnemonic::Mov
                && prev.op0_kind() == OpKind::Register
                && !matches!(prev.op0_register(), Register::RCX | Register::ECX)
                && prev.is_ip_rel_memory_operand()
            {
                if let Some(ms) = decode_methodspec(ctx, prev.ip_rel_memory_address()) {
                    matched = Some(ms);
                    break;
                }
            }
        }
        let Some(ms) = matched else {
            continue;
        };
        if ms.method_args.len() != 1 {
            continue;
        }
        let arg = &ms.method_args[0];
        match ms.method_name.as_str() {
            "ReadUnmanagedArray" => {
                out.unmanaged_array_elems.insert(arg.clone());
            }
            "ReadUnmanaged" => {
                out.read_unmanaged_types.insert(arg.clone());
            }
            "ReadPackable" => {
                out.non_memcpy_collections.insert(arg.clone());
            }
            "ReadArray" => {
                out.non_memcpy_collections.insert(format!("{arg}[]"));
            }
            "ReadValue" => {
                out.non_memcpy_collections.insert(arg.clone());
                out.read_value_types.insert(arg.clone());
            }
            _ => {}
        }
    }
    out
}
