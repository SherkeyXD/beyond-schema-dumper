use crate::metadata::{ImageDefinition, Metadata};
use crate::pe::PeImage;
use anyhow::{bail, Result};
use std::collections::HashMap;

#[derive(Debug, Clone)]
pub struct MethodVa {
    pub typedef_index: usize,
    pub method_index: usize,
    pub name: String,
    pub declaring_name: String,
    pub va: u64,
}

#[derive(Debug, Default)]
pub struct CodeMap {
    pub methods: Vec<MethodVa>,
    pub va_by_method_index: HashMap<usize, u64>,
    pub modules: Vec<String>,
    pub missing_modules: Vec<String>,
    pub source: &'static str,
}

pub fn load_code_map(pe: &PeImage, meta: &Metadata) -> Result<CodeMap> {
    let mut out = CodeMap::default();
    let by_code_reg = find_code_registration_modules(pe, meta);
    out.source = if by_code_reg.is_empty() {
        "module-scan"
    } else {
        "code-registration"
    };

    for img in &meta.images {
        let name = meta.image_name(img).unwrap_or_default();
        if name.is_empty() {
            continue;
        }
        let Some(module_va) = by_code_reg
            .get(&name)
            .copied()
            .or_else(|| find_codegen_module(pe, &name))
        else {
            out.missing_modules.push(name);
            continue;
        };
        if !read_module_methods(pe, meta, img, &name, module_va, &mut out) {
            out.missing_modules.push(name);
        }
    }

    if pe.has_executable_sections() && out.modules.is_empty() {
        bail!(
            "found 0 IL2CPP CodeGenModules across {} metadata images",
            meta.images.len()
        );
    }
    Ok(out)
}

fn read_module_methods(
    pe: &PeImage,
    meta: &Metadata,
    img: &ImageDefinition,
    name: &str,
    module_va: u64,
    out: &mut CodeMap,
) -> bool {
    let count = pe.read_u32_va(module_va + 8).unwrap_or(0) as usize;
    let ptrs_va = pe.read_u64_va(module_va + 16).unwrap_or(0);
    if count == 0 || ptrs_va == 0 {
        return false;
    }
    let Some(ptrs) = pe.read_u64_array_va(ptrs_va, count) else {
        return false;
    };
    let start = img.type_start.max(0) as usize;
    let end = (start + img.type_count as usize).min(meta.type_defs.len());
    out.modules.push(name.to_string());

    let mut seq = 0usize;
    for ti in start..end {
        let td = &meta.type_defs[ti];
        if td.method_count == 0 || td.method_index < 0 {
            continue;
        }
        let declaring = meta.type_name(td).unwrap_or_else(|_| "?".into());
        let m0 = td.method_index as usize;
        for local in 0..td.method_count as usize {
            let mi = m0 + local;
            let method = meta.methods.get(mi);
            // IL2CPP stores module-local method pointers in `MethodDef` RID order (`token_rid - 1`),
            // which can differ from metadata declaration order when types/methods are reordered.
            let slot = match method {
                Some(m) if (m.token >> 24) == 0x06 && (m.token & 0x00FF_FFFF) >= 1 => {
                    (m.token & 0x00FF_FFFF) as usize - 1
                }
                _ => seq,
            };
            seq += 1;
            let Some(&va) = ptrs.get(slot) else {
                continue;
            };
            let mname = method
                .and_then(|m| meta.string(m.name_index).ok())
                .unwrap_or_default();
            if va == 0 || !pe.is_executable_va(va) {
                continue;
            }
            out.va_by_method_index.insert(mi, va);
            out.methods.push(MethodVa {
                typedef_index: ti,
                method_index: mi,
                name: mname,
                declaring_name: declaring.clone(),
                va,
            });
        }
    }
    true
}

/// Locate `Il2CppCodeRegistration.codeGenModules` (`(u64 count == images.len(), u64 ptr_array)`),
/// where each entry points to an `Il2CppCodeGenModule` whose `+0` points to a metadata image name.
fn find_code_registration_modules(pe: &PeImage, meta: &Metadata) -> HashMap<String, u64> {
    let expected: HashMap<String, ()> = meta
        .images
        .iter()
        .filter_map(|img| meta.image_name(img).ok())
        .filter(|n| !n.is_empty())
        .map(|n| (n, ()))
        .collect();
    if expected.is_empty() {
        return HashMap::new();
    }
    let count_bytes = (meta.images.len() as u64).to_le_bytes();
    for sec_name in [".rdata", ".data", "il2cpp"] {
        let Some(sec) = pe.section_by_name(sec_name) else {
            continue;
        };
        let start = sec.raw_ptr as usize;
        let end = (start + sec.raw_size as usize).min(pe.data.len());
        if end < start + 16 {
            continue;
        }
        let mut off = start;
        while off + 16 <= end {
            if pe.data[off..off + 8] == count_bytes {
                let ptrs_va = u64::from_le_bytes(pe.data[off + 8..off + 16].try_into().unwrap());
                if let Some(map) =
                    try_read_codegen_modules(pe, ptrs_va, meta.images.len(), &expected)
                {
                    return map;
                }
            }
            off += 8;
        }
    }
    HashMap::new()
}

fn try_read_codegen_modules(
    pe: &PeImage,
    ptrs_va: u64,
    count: usize,
    expected: &HashMap<String, ()>,
) -> Option<HashMap<String, u64>> {
    if !pe.va_mapped(ptrs_va) {
        return None;
    }
    let module_ptrs = pe.read_u64_array_va(ptrs_va, count)?;
    let mut map = HashMap::with_capacity(count);
    for mva in module_ptrs {
        let name_ptr = pe.read_u64_va(mva)?;
        let name = read_cstr_va(pe, name_ptr, 260)?;
        if !expected.contains_key(&name) {
            return None;
        }
        map.insert(name, mva);
    }
    (map.len() * 2 >= expected.len()).then_some(map)
}

fn read_cstr_va(pe: &PeImage, va: u64, max_len: usize) -> Option<String> {
    let off = pe.va_to_offset(va)?;
    let limit = (off + max_len).min(pe.data.len());
    let slice = &pe.data[off..limit];
    let nul = slice.iter().position(|&b| b == 0)?;
    std::str::from_utf8(&slice[..nul]).ok().map(str::to_string)
}

fn find_codegen_module(pe: &PeImage, image_name: &str) -> Option<u64> {
    let needle = [image_name.as_bytes(), &[0]].concat();
    for sec_name in [".rdata", ".data", "il2cpp"] {
        let Some(sec) = pe.section_by_name(sec_name) else {
            continue;
        };
        let start = sec.raw_ptr as usize;
        let end = (start + sec.raw_size as usize).min(pe.data.len());
        let hay = &pe.data[start..end];
        let mut from = 0usize;
        while let Some(rel) = find_bytes(&hay[from..], &needle) {
            let off = start + from + rel;
            let Some(str_va) = pe.offset_to_va(off) else {
                from += rel + 1;
                continue;
            };
            if let Some(module_va) = find_pointer_to(pe, str_va) {
                return Some(module_va);
            }
            from += rel + 1;
        }
    }
    None
}

fn find_pointer_to(pe: &PeImage, str_va: u64) -> Option<u64> {
    let ptr = str_va.to_le_bytes();
    for sec_name in [".rdata", ".data"] {
        let Some(sec) = pe.section_by_name(sec_name) else {
            continue;
        };
        let start = sec.raw_ptr as usize;
        let end = (start + sec.raw_size as usize).min(pe.data.len());
        let hay = &pe.data[start..end];
        let mut from = 0usize;
        while let Some(rel) = find_bytes(&hay[from..], &ptr) {
            let poff = start + from + rel;
            if let Some(module_va) = pe.offset_to_va(poff) {
                let count = pe.read_u32_va(module_va + 8).unwrap_or(0);
                let ptrs = pe.read_u64_va(module_va + 16).unwrap_or(0);
                if count > 0 && count < 5_000_000 && pe.va_mapped(ptrs) {
                    return Some(module_va);
                }
            }
            from += rel + 1;
        }
    }
    None
}

fn find_bytes(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}
