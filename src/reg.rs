use crate::pe::PeImage;
use anyhow::{bail, Context, Result};

/// x64 / v29 `Il2CppMetadataRegistration` (size `0x80`).
#[derive(Debug, Clone)]
pub struct MetadataRegistration {
    pub va: u64,
    pub generic_classes_count: u64,
    pub generic_classes: u64,
    pub generic_insts_count: u64,
    pub generic_insts: u64,
    pub generic_method_table_count: u64,
    pub generic_method_table: u64,
    pub types_count: u64,
    pub types: u64,
    pub method_specs_count: u64,
    pub method_specs: u64,
    pub field_offsets_count: u64,
    pub field_offsets: u64,
    pub type_definitions_sizes_count: u64,
    pub type_definitions_sizes: u64,
    pub metadata_usages_count: u64,
    pub metadata_usages: u64,
}

impl MetadataRegistration {
    pub fn parse(pe: &PeImage, va: u64) -> Result<Self> {
        let r = |off: u64| {
            pe.read_u64_va(va + off)
                .with_context(|| format!("read MetadataRegistration+{off:#x} at VA {va:#x}"))
        };
        Ok(Self {
            va,
            generic_classes_count: r(0x00)?,
            generic_classes: r(0x08)?,
            generic_insts_count: r(0x10)?,
            generic_insts: r(0x18)?,
            generic_method_table_count: r(0x20)?,
            generic_method_table: r(0x28)?,
            types_count: r(0x30)?,
            types: r(0x38)?,
            method_specs_count: r(0x40)?,
            method_specs: r(0x48)?,
            field_offsets_count: r(0x50)?,
            field_offsets: r(0x58)?,
            type_definitions_sizes_count: r(0x60)?,
            type_definitions_sizes: r(0x68)?,
            metadata_usages_count: r(0x70)?,
            metadata_usages: r(0x78)?,
        })
    }

    pub fn looks_sane(&self, pe: &PeImage, type_def_count: u64) -> bool {
        self.field_offsets_count == type_def_count
            && self.type_definitions_sizes_count == type_def_count
            && self.types_count > type_def_count
            && self.types_count < 5_000_000
            && pe.va_mapped(self.types)
            && pe.va_mapped(self.field_offsets)
            && pe.va_mapped(self.type_definitions_sizes)
    }
}

#[derive(Debug, Clone, Default)]
pub struct LocateOptions {
    /// Skip `known_rva` and only scan `.rdata` / `.data`.
    pub force_scan: bool,
    /// Optional image-base-relative RVA override. `None` scans `.rdata` / `.data`.
    pub known_rva: Option<u64>,
}

#[derive(Debug, Clone)]
pub struct LocatedRegistration {
    pub reg: MetadataRegistration,
    pub source: &'static str,
    pub note: Option<String>,
}

pub fn locate_metadata_registration(
    pe: &PeImage,
    type_def_count: u64,
    opts: &LocateOptions,
) -> Result<LocatedRegistration> {
    if !opts.force_scan {
        if let Some(known_rva) = opts.known_rva {
            let va = pe.image_base.saturating_add(known_rva);
            match MetadataRegistration::parse(pe, va) {
                Ok(reg) if reg.looks_sane(pe, type_def_count) => {
                    return Ok(LocatedRegistration {
                        reg,
                        source: "known-rva",
                        note: None,
                    });
                }
                Ok(reg) => {
                    let note = format!(
                        "known MetadataRegistration at {va:#x} failed sanity (fieldOffsets={}, typeDefSizes={}, types={}, expect fieldOffsets={type_def_count})",
                        reg.field_offsets_count,
                        reg.type_definitions_sizes_count,
                        reg.types_count
                    );
                    let reg = scan_sections(pe, type_def_count).with_context(|| note.clone())?;
                    return Ok(LocatedRegistration {
                        reg,
                        source: "scan",
                        note: Some(note),
                    });
                }
                Err(err) => {
                    let note = format!("known MetadataRegistration at {va:#x} unreadable: {err:#}");
                    let reg = scan_sections(pe, type_def_count).with_context(|| note.clone())?;
                    return Ok(LocatedRegistration {
                        reg,
                        source: "scan",
                        note: Some(note),
                    });
                }
            }
        }
    }
    let reg = scan_sections(pe, type_def_count)?;
    Ok(LocatedRegistration {
        reg,
        source: "scan",
        note: None,
    })
}

fn scan_sections(pe: &PeImage, type_def_count: u64) -> Result<MetadataRegistration> {
    let td = type_def_count.to_le_bytes();
    let mut searched = false;
    for sec_name in [".rdata", ".data", "il2cpp"] {
        let Some(sec) = pe.section_by_name(sec_name) else {
            continue;
        };
        searched = true;
        let start = sec.raw_ptr as usize;
        let end = (start + sec.raw_size as usize).min(pe.data.len());
        if end < start + 0x80 {
            continue;
        }
        let mut off = start;
        // `fieldOffsetsCount` sits at +0x50 and `typeDefinitionsSizesCount` at +0x60.
        while off + 0x80 <= end {
            if pe.data[off + 0x50..off + 0x58] == td && pe.data[off + 0x60..off + 0x68] == td {
                if let Some(va) = pe.offset_to_va(off) {
                    if let Ok(reg) = MetadataRegistration::parse(pe, va) {
                        if reg.looks_sane(pe, type_def_count) {
                            return Ok(reg);
                        }
                    }
                }
            }
            off += 8;
        }
    }
    if !searched {
        bail!("no .rdata/.data section (cannot scan for MetadataRegistration)");
    }
    bail!("scan found no MetadataRegistration with fieldOffsetsCount={type_def_count}")
}

/// Instance field offsets from `MetadataRegistration.fieldOffsets`.
/// Key is `(typedef_index, field_index_within_type)`.
pub fn load_field_offsets(
    pe: &PeImage,
    field_counts: &[u16],
    reg: &MetadataRegistration,
) -> std::collections::HashMap<(usize, usize), i32> {
    let mut out = std::collections::HashMap::new();
    if reg.field_offsets == 0 || reg.field_offsets_count == 0 {
        return out;
    }
    let n = (reg.field_offsets_count as usize).min(field_counts.len());
    let Some(ptrs) = pe.read_u64_array_va(reg.field_offsets, n) else {
        return out;
    };
    for (ti, ptr) in ptrs.into_iter().enumerate() {
        if ptr == 0 || !pe.va_mapped(ptr) {
            continue;
        }
        let Some(off) = pe.va_to_offset(ptr) else {
            continue;
        };
        let count = field_counts.get(ti).copied().unwrap_or(0) as usize;
        for fi in 0..count {
            let at = off + fi * 4;
            if at + 4 > pe.data.len() {
                break;
            }
            let v = i32::from_le_bytes(pe.data[at..at + 4].try_into().unwrap());
            out.insert((ti, fi), v);
        }
    }
    out
}
