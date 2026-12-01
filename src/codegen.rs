use crate::context::Il2CppContext;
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

#[derive(Debug, Clone)]
pub struct GenericMethodVa {
    pub va: u64,
    pub declaring_typedef_index: usize,
    pub declaring_type: String,
    pub method_name: String,
    pub class_args: Vec<String>,
    pub method_args: Vec<String>,
}

#[derive(Debug, Default)]
pub struct CodeMap {
    pub methods: Vec<MethodVa>,
    pub generic_methods: Vec<GenericMethodVa>,
    pub va_by_method_index: HashMap<usize, u64>,
    pub modules: Vec<String>,
    pub missing_modules: Vec<String>,
    pub source: &'static str,
    pub code_reg_modules_off: Option<usize>,
}

pub fn load_code_map(pe: &PeImage, meta: &Metadata) -> Result<CodeMap> {
    let mut out = CodeMap::default();
    let (by_code_reg, code_reg_off) = find_code_registration_modules(pe, meta);
    out.code_reg_modules_off = code_reg_off;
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
/// returning `(module_map, raw_file_offset_of_codeGenModulesCount)`.
fn find_code_registration_modules(
    pe: &PeImage,
    meta: &Metadata,
) -> (HashMap<String, u64>, Option<usize>) {
    let expected: HashMap<String, ()> = meta
        .images
        .iter()
        .filter_map(|img| meta.image_name(img).ok())
        .filter(|n| !n.is_empty())
        .map(|n| (n, ()))
        .collect();
    if expected.is_empty() {
        return (HashMap::new(), None);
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
                    return (map, Some(off));
                }
            }
            off += 8;
        }
    }
    (HashMap::new(), None)
}

impl CodeMap {
    /// Resolve closed generic instantiations (`Il2CppCodeRegistration.genericMethodPointers`
    /// paired with `Il2CppMetadataRegistration.genericMethodTable`).
    pub fn populate_generic_methods(
        &mut self,
        ctx: &mut Il2CppContext<'_>,
        method_owner_td: &[usize],
    ) {
        let Some(code_reg_end_off) = self.code_reg_modules_off else {
            return;
        };
        let table_count = ctx.reg.generic_method_table_count as usize;
        if table_count == 0
            || ctx.reg.generic_method_table == 0
            || ctx.reg.method_specs_count == 0
            || ctx.reg.method_specs == 0
        {
            return;
        }
        let Some(table_off) = ctx.pe.va_to_offset(ctx.reg.generic_method_table) else {
            return;
        };
        let ms_limit = ctx.reg.method_specs_count as i32;
        let stride = detect_generic_table_stride(&ctx.pe.data, table_off, table_count, ms_limit);
        let Some(stride) = stride else {
            return;
        };
        let avail = (ctx.pe.data.len() - table_off) / stride;
        let n_entries = table_count.min(avail);
        if n_entries == 0 {
            return;
        }

        let mut pairs: Vec<(i32, usize)> = Vec::with_capacity(n_entries);
        let mut max_ptr_idx = 0usize;
        for i in 0..n_entries {
            let row = table_off + i * stride;
            let ms_idx = i32::from_le_bytes(ctx.pe.data[row..row + 4].try_into().unwrap());
            let ptr_idx = i32::from_le_bytes(ctx.pe.data[row + 4..row + 8].try_into().unwrap());
            if ms_idx >= 0 && ms_idx < ms_limit && ptr_idx >= 0 && (ptr_idx as usize) < 5_000_000 {
                let p = ptr_idx as usize;
                max_ptr_idx = max_ptr_idx.max(p);
                pairs.push((ms_idx, p));
            }
        }
        if pairs.is_empty() {
            return;
        }

        let Some(ptrs) = locate_generic_method_pointers(ctx.pe, code_reg_end_off, max_ptr_idx)
        else {
            return;
        };

        let mut inst_cache: HashMap<i32, Vec<String>> = HashMap::new();
        let mut out = Vec::with_capacity(pairs.len());
        for (ms_idx, ptr_idx) in pairs {
            let Some(&va) = ptrs.get(ptr_idx) else {
                continue;
            };
            if va == 0 || !ctx.pe.is_executable_va(va) {
                continue;
            }
            let ms_va = ctx.reg.method_specs + ms_idx as u64 * 12;
            let Some(md_idx) = ctx.pe.read_u32_va(ms_va).map(|v| v as usize) else {
                continue;
            };
            let Some(&declaring_typedef_index) = method_owner_td.get(md_idx) else {
                continue;
            };
            if declaring_typedef_index >= ctx.meta.type_defs.len() {
                continue;
            }
            let Some(md) = ctx.meta.methods.get(md_idx) else {
                continue;
            };
            let method_name = ctx.meta.string(md.name_index).unwrap_or_default();
            let c_idx = ctx.pe.read_i32_va(ms_va + 4).unwrap_or(-1);
            let m_idx = ctx.pe.read_i32_va(ms_va + 8).unwrap_or(-1);
            let class_args = cached_generic_inst_names(ctx, &mut inst_cache, c_idx);
            let method_args = cached_generic_inst_names(ctx, &mut inst_cache, m_idx);
            out.push(GenericMethodVa {
                va,
                declaring_typedef_index,
                declaring_type: ctx.ts.typedef_full_name(declaring_typedef_index as i32),
                method_name,
                class_args,
                method_args,
            });
        }
        self.generic_methods = out;
    }
}

fn cached_generic_inst_names(
    ctx: &mut Il2CppContext<'_>,
    cache: &mut HashMap<i32, Vec<String>>,
    idx: i32,
) -> Vec<String> {
    if idx < 0 {
        return Vec::new();
    }
    if let Some(hit) = cache.get(&idx) {
        return hit.clone();
    }
    let names = if (idx as u64) < ctx.reg.generic_insts_count {
        let inst_va = ctx
            .pe
            .read_u64_va(ctx.reg.generic_insts + idx as u64 * 8)
            .unwrap_or(0);
        if inst_va != 0 {
            if let Ok((arg_vas, _)) = ctx.ts.read_generic_inst_args(inst_va, 16) {
                arg_vas
                    .into_iter()
                    .filter_map(|opt_va| {
                        let tva = opt_va?;
                        let t = ctx.ts.read_type_at_va(tva).ok()?;
                        Some(ctx.ts.name_of_type(t, 0).unwrap_or_else(|_| "?".into()))
                    })
                    .collect()
            } else {
                Vec::new()
            }
        } else {
            Vec::new()
        }
    } else {
        Vec::new()
    };
    cache.insert(idx, names.clone());
    names
}

fn detect_generic_table_stride(
    data: &[u8],
    table_off: usize,
    table_count: usize,
    ms_limit: i32,
) -> Option<usize> {
    let mut best: Option<(usize, usize)> = None;
    for stride in [16usize, 12usize] {
        let sample = table_count.min(128);
        if table_off + sample * stride > data.len() {
            continue;
        }
        let mut valid = 0usize;
        for i in 0..sample {
            let row = table_off + i * stride;
            let ms_idx = i32::from_le_bytes(data[row..row + 4].try_into().unwrap());
            let ptr_idx = i32::from_le_bytes(data[row + 4..row + 8].try_into().unwrap());
            if ms_idx >= 0 && ms_idx < ms_limit && (-1..5_000_000).contains(&ptr_idx) {
                valid += 1;
            }
        }
        if valid * 4 >= sample * 3 && best.is_none_or(|(_, bv)| valid > bv) {
            best = Some((stride, valid));
        }
    }
    best.map(|(stride, _)| stride)
}

fn locate_generic_method_pointers(
    pe: &PeImage,
    code_reg_end_off: usize,
    max_ptr_idx: usize,
) -> Option<Vec<u64>> {
    let start = code_reg_end_off.saturating_sub(0x100);
    let mut off = start;
    let mut best: Option<(usize, u64, u64)> = None;
    while off + 16 <= code_reg_end_off {
        let count = u64::from_le_bytes(pe.data[off..off + 8].try_into().unwrap());
        let ptrs_va = u64::from_le_bytes(pe.data[off + 8..off + 16].try_into().unwrap());
        if count > max_ptr_idx as u64 && count < 5_000_000 && pe.va_mapped(ptrs_va) {
            if let Some(ptrs_off) = pe.va_to_offset(ptrs_va) {
                if ptrs_off + (count as usize) * 8 <= pe.data.len() {
                    let sample_n = (count as usize).min(64);
                    let step = (count as usize / sample_n).max(1);
                    let mut all_valid = true;
                    let mut exec_hits = 0usize;
                    for s in 0..sample_n {
                        let Some(va) = pe.read_u64_va(ptrs_va + (s * step) as u64 * 8) else {
                            all_valid = false;
                            break;
                        };
                        if va != 0 {
                            if !pe.is_executable_va(va) {
                                all_valid = false;
                                break;
                            }
                            exec_hits += 1;
                        }
                    }
                    if all_valid
                        && exec_hits * 2 >= sample_n
                        && best.is_none_or(|(bh, _, _)| exec_hits > bh)
                    {
                        best = Some((exec_hits, count, ptrs_va));
                    }
                }
            }
        }
        off += 8;
    }
    let (_, count, ptrs_va) = best?;
    pe.read_u64_array_va(ptrs_va, count as usize)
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
