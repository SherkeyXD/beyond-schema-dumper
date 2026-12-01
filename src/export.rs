use crate::bundle::{build_runtime_bundle, RuntimeBundle};
use crate::codegen;
use crate::layout::{EnumLayout, TypeLayouts, UnmanagedLayout};
use crate::metadata::Metadata;
use crate::native::{self, UnionTable};
use crate::pe::PeImage;
use crate::protocol::{self, ProtocolDocument};
use crate::reg::MetadataRegistration;
use crate::schema::{
    build_schema_with_code, Counts, RelatedExports, SchemaDocument, WrapperSchema,
};
use crate::type_cs::render_type_cs;
use crate::type_index::{build_type_index, TypeIndexDocument};
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};
use std::fs::{self, File};
use std::io::{BufWriter, Write};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ExportDiagnostics {
    pub has_executable_sections: bool,
    pub codegen_modules_loaded: usize,
    pub codegen_modules_missing: usize,
    pub codegen_source: String,
    pub reader_offsets: native::ReaderOffsetsSummary,
    pub unions_recovered: usize,
    pub skipped_union_tags: usize,
    pub union_base_count: usize,
    pub union_bases_without_table: usize,
    pub root_exact_paths: usize,
    pub root_path_patterns: usize,
    pub root_dir_prefixes: usize,
    pub root_basenames: usize,
    pub missing_types: usize,
    pub warnings: Vec<String>,
    pub critical_errors: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MissingItem {
    #[serde(rename = "type")]
    pub ty: String,
    pub referenced_by: Option<String>,
    pub field: String,
    pub status: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MissingDocument {
    pub format: String,
    pub count: usize,
    pub note: String,
    pub items: Vec<MissingItem>,
}

#[derive(Debug)]
pub struct ExportBundle {
    pub schemas: SchemaDocument,
    pub type_index: TypeIndexDocument,
    pub type_cs: String,
    pub readme: String,
    pub protocol: ProtocolDocument,
    pub enums: Vec<EnumLayout>,
    pub unmanaged: Vec<UnmanagedLayout>,
    pub unions: Vec<UnionTable>,
    pub union_map: BTreeMap<String, BTreeMap<String, String>>,
    pub missing: MissingDocument,
    pub runtime_bundle: RuntimeBundle,
    pub diagnostics: ExportDiagnostics,
}

#[derive(Copy, Clone, PartialEq, Eq, PartialOrd, Ord, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ExportFormat {
    #[default]
    Json,
    Messagepack,
}

impl ExportFormat {
    pub fn extension(&self) -> &'static str {
        match self {
            ExportFormat::Json => "json",
            ExportFormat::Messagepack => "msgpack.lz4",
        }
    }
}

pub fn export_bundle(
    meta: &Metadata,
    pe: &PeImage,
    reg: &MetadataRegistration,
    reg_source: &str,
) -> Result<ExportBundle> {
    let built = build_schema_with_code(meta, pe, reg)?;
    let mut schemas = built.doc;
    let layouts = built.layouts;
    let unions = built.unions;
    let root_rules = built.root_rules;
    let code = built.code;
    let reader_offsets = built.reader_offsets;
    let protocol = protocol::build_protocol_from_code(pe, code.as_ref());
    schemas.protocol_ops = protocol.ops.clone();
    let type_index = build_type_index(&schemas.wrappers, &schemas.serialize_markers, &layouts);
    let type_cs = render_type_cs(&schemas);
    let union_map = native::decoder_union_map(&unions);
    let readme = output_readme(&schemas.counts, &unions, reg_source);
    let missing = collect_missing(&schemas.wrappers, &layouts, &unions);
    let runtime_bundle = build_runtime_bundle(
        &schemas,
        &type_index,
        &layouts,
        &union_map,
        &root_rules,
        &protocol.string_pool,
    );
    let diagnostics = build_export_diagnostics(
        pe,
        &schemas,
        &unions,
        &runtime_bundle,
        code.as_ref(),
        reader_offsets,
        &missing,
    );
    Ok(ExportBundle {
        schemas,
        type_index,
        type_cs,
        readme,
        protocol,
        enums: layouts.enums.values().cloned().collect(),
        unmanaged: layouts.unmanaged.values().cloned().collect(),
        unions,
        union_map,
        missing,
        runtime_bundle,
        diagnostics,
    })
}

fn build_export_diagnostics(
    pe: &PeImage,
    schemas: &SchemaDocument,
    unions: &[UnionTable],
    runtime_bundle: &RuntimeBundle,
    code: Option<&codegen::CodeMap>,
    reader_offsets: native::ReaderOffsetsSummary,
    missing: &MissingDocument,
) -> ExportDiagnostics {
    let union_map = &runtime_bundle.unions;
    let root_rules = &runtime_bundle.root_rules;
    let has_executable_sections = pe.has_executable_sections();
    let (codegen_modules_loaded, codegen_modules_missing, codegen_source) = match code {
        Some(c) => (c.modules.len(), c.missing_modules.len(), c.source),
        None => (0, 0, "none"),
    };
    let skipped_union_tags: usize = unions.iter().map(|u| u.skipped.len()).sum();
    let union_bases: Vec<&WrapperSchema> = schemas
        .wrappers
        .iter()
        .filter(|w| w.is_union_base)
        .collect();
    let union_bases_without_table = union_bases
        .iter()
        .filter(|w| {
            let has_target = w
                .target_type
                .as_ref()
                .is_some_and(|t| union_map.contains_key(t));
            let has_wrapper = union_map.contains_key(&w.wrapper_type);
            !has_target && !has_wrapper
        })
        .count();
    let missing_types = missing.count;

    let mut warnings = Vec::new();
    let mut critical_errors = Vec::new();

    if codegen_modules_missing > 0 {
        warnings.push(format!(
            "{codegen_modules_missing} metadata images had no CodeGenModule loaded"
        ));
    }
    if skipped_union_tags > 0 {
        warnings.push(format!(
            "{skipped_union_tags} union jumptable tag entries could not be mapped to a typedef"
        ));
    }
    if has_executable_sections {
        if codegen_modules_loaded == 0 {
            critical_errors.push(
                "PE contains executable sections but 0 IL2CPP CodeGenModules were loaded".into(),
            );
        }
        if reader_offsets.remaining.is_none() || reader_offsets.advance.is_none() {
            critical_errors.push(format!(
                "could not dynamically resolve MemoryPackReader field offsets (remaining={:?}, advance={:?})",
                reader_offsets.remaining, reader_offsets.advance
            ));
        }
        if !union_bases.is_empty() && unions.is_empty() {
            critical_errors.push(format!(
                "{} union base types exist in metadata but 0 union tables were recovered",
                union_bases.len()
            ));
        }
    }

    ExportDiagnostics {
        has_executable_sections,
        codegen_modules_loaded,
        codegen_modules_missing,
        codegen_source: codegen_source.to_string(),
        reader_offsets,
        unions_recovered: unions.len(),
        skipped_union_tags,
        union_base_count: union_bases.len(),
        union_bases_without_table,
        root_exact_paths: root_rules.exact_paths.len(),
        root_path_patterns: root_rules.path_patterns.len(),
        root_dir_prefixes: root_rules.dir_prefixes.len(),
        root_basenames: root_rules.basenames.len(),
        missing_types,
        warnings,
        critical_errors,
    }
}

pub fn write_runtime_bundle(
    bundle: &ExportBundle,
    out_dir: &Path,
    format: ExportFormat,
) -> Result<PathBuf> {
    fs::create_dir_all(out_dir).with_context(|| format!("create {}", out_dir.display()))?;
    let ext = format.extension();
    let runtime_path = out_dir.join(format!("schema-bundle.{ext}"));
    write_artifact(&runtime_path, &bundle.runtime_bundle, format)?;
    Ok(runtime_path)
}

pub fn write_bundle(
    bundle: &ExportBundle,
    out_dir: &Path,
    format: ExportFormat,
) -> Result<Vec<PathBuf>> {
    fs::create_dir_all(out_dir).with_context(|| format!("create {}", out_dir.display()))?;
    let ext = format.extension();
    let runtime_path = out_dir.join(format!("schema-bundle.{ext}"));
    let schemas_path = out_dir.join(format!("schemas.{ext}"));
    let index_path = out_dir.join(format!("type_index.{ext}"));
    let protocol_path = out_dir.join(format!("protocol.{ext}"));
    let enums_path = out_dir.join(format!("enums.{ext}"));
    let unmanaged_path = out_dir.join(format!("unmanaged.{ext}"));
    let unions_path = out_dir.join(format!("unions.{ext}"));
    let union_map_path = out_dir.join(format!("union-map.{ext}"));
    let missing_path = out_dir.join(format!("missing.{ext}"));
    let cs_path = out_dir.join("type.cs");
    let readme_path = out_dir.join("README.md");

    let mut schemas_owned;
    let schemas_ref = if format == ExportFormat::Json {
        &bundle.schemas
    } else {
        schemas_owned = bundle.schemas.clone();
        schemas_owned.related_exports = RelatedExports::for_extension(ext);
        &schemas_owned
    };

    write_artifact(&runtime_path, &bundle.runtime_bundle, format)?;
    write_artifact(&schemas_path, schemas_ref, format)?;
    write_artifact(&index_path, &bundle.type_index, format)?;
    write_artifact(&protocol_path, &bundle.protocol, format)?;
    write_artifact(&enums_path, &bundle.enums, format)?;
    write_artifact(&unmanaged_path, &bundle.unmanaged, format)?;
    write_artifact(&unions_path, &bundle.unions, format)?;
    write_artifact(&union_map_path, &bundle.union_map, format)?;
    write_artifact(&missing_path, &bundle.missing, format)?;

    fs::write(&cs_path, &bundle.type_cs).with_context(|| format!("write {}", cs_path.display()))?;
    let mut f =
        File::create(&readme_path).with_context(|| format!("create {}", readme_path.display()))?;
    f.write_all(bundle.readme.as_bytes())?;
    Ok(vec![
        runtime_path,
        schemas_path,
        index_path,
        protocol_path,
        enums_path,
        unmanaged_path,
        unions_path,
        union_map_path,
        missing_path,
        cs_path,
        readme_path,
    ])
}

fn write_artifact<T: Serialize>(path: &Path, value: &T, format: ExportFormat) -> Result<()> {
    match format {
        ExportFormat::Json => write_json(path, value),
        ExportFormat::Messagepack => write_msgpack_lz4(path, value),
    }
}

pub fn write_json<T: Serialize>(path: &Path, value: &T) -> Result<()> {
    let f = File::create(path).with_context(|| format!("create {}", path.display()))?;
    let mut writer = BufWriter::new(f);
    serde_json::to_writer_pretty(&mut writer, value)
        .with_context(|| format!("write {}", path.display()))?;
    writer.write_all(b"\n")?;
    writer.flush()?;
    Ok(())
}

pub fn write_msgpack_lz4<T: Serialize>(path: &Path, value: &T) -> Result<()> {
    let f = File::create(path).with_context(|| format!("create {}", path.display()))?;
    let mut writer = BufWriter::new(f);

    let mut raw_bytes = Vec::new();
    let mut ser = rmp_serde::Serializer::new(&mut raw_bytes).with_struct_map();
    value
        .serialize(&mut ser)
        .with_context(|| format!("serialize msgpack {}", path.display()))?;

    let uncompressed_len = raw_bytes.len() as u32;
    let compressed_block = lz4_flex::block::compress(&raw_bytes);

    let ext_payload_len = 5 + compressed_block.len();

    if ext_payload_len <= 0xff {
        writer.write_all(&[0xc7, ext_payload_len as u8, 0x63])?;
    } else if ext_payload_len <= 0xffff {
        writer.write_all(&[0xc8])?;
        writer.write_all(&(ext_payload_len as u16).to_be_bytes())?;
        writer.write_all(&[0x63])?;
    } else {
        writer.write_all(&[0xc9])?;
        writer.write_all(&(ext_payload_len as u32).to_be_bytes())?;
        writer.write_all(&[0x63])?;
    }

    writer.write_all(&[0xd2])?;
    writer.write_all(&uncompressed_len.to_be_bytes())?;
    writer.write_all(&compressed_block)?;
    writer.flush()?;
    Ok(())
}

pub fn read_msgpack_lz4<T: for<'de> Deserialize<'de>>(path: &Path) -> Result<T> {
    use std::io::Read;
    let mut f = File::open(path).with_context(|| format!("open {}", path.display()))?;
    let mut data = Vec::new();
    f.read_to_end(&mut data)
        .with_context(|| format!("read {}", path.display()))?;

    if data.len() >= 6 {
        let (ext_type, payload_offset) = match data[0] {
            0xc7 => (data[2], 3),
            0xc8 => (data[3], 4),
            0xc9 => (data[5], 6),
            _ => (0, 0),
        };

        if ext_type == 99 && payload_offset + 5 <= data.len() && data[payload_offset] == 0xd2 {
            let len_bytes: [u8; 4] = data[payload_offset + 1..payload_offset + 5]
                .try_into()
                .unwrap();
            let uncompressed_len = u32::from_be_bytes(len_bytes) as usize;
            let compressed_block = &data[payload_offset + 5..];
            let decompressed = lz4_flex::block::decompress(compressed_block, uncompressed_len)
                .map_err(|e| anyhow::anyhow!("lz4 block decompress failed: {e}"))?;
            let val: T = rmp_serde::from_slice(&decompressed)
                .with_context(|| format!("deserialize msgpack {}", path.display()))?;
            return Ok(val);
        }
    }

    if data.starts_with(&[0x04, 0x22, 0x4d, 0x18]) {
        let decoder = lz4_flex::frame::FrameDecoder::new(&data[..]);
        let val: T = rmp_serde::from_read(decoder)
            .with_context(|| format!("deserialize msgpack frame {}", path.display()))?;
        return Ok(val);
    }

    let val: T = rmp_serde::from_slice(&data)
        .with_context(|| format!("deserialize plain msgpack {}", path.display()))?;
    Ok(val)
}

fn collect_missing(
    wrappers: &[WrapperSchema],
    layouts: &TypeLayouts,
    unions: &[UnionTable],
) -> MissingDocument {
    let mut known = HashSet::new();
    for w in wrappers {
        if let Some(t) = &w.target_type {
            known.insert(t.clone());
        }
    }
    for k in layouts.enums.keys() {
        known.insert(k.clone());
    }
    for k in layouts.unmanaged.keys() {
        known.insert(k.clone());
    }
    for u in unions {
        known.insert(u.static_type.clone());
        for v in u.tags.values() {
            known.insert(v.clone());
        }
    }
    for prim in [
        "bool", "byte", "sbyte", "short", "ushort", "int", "uint", "long", "ulong", "float",
        "double", "char", "string", "object",
    ] {
        known.insert(prim.into());
    }
    let mut items = Vec::new();
    for w in wrappers {
        for m in &w.wire_order {
            for n in crate::wire::referenced_named(&m.ty) {
                if known.contains(&n) || crate::wire::classify(&n).label() != "named" {
                    continue;
                }
                items.push(MissingItem {
                    ty: n,
                    referenced_by: w.target_type.clone(),
                    field: m.name.clone(),
                    status: "unresolved".into(),
                });
            }
        }
    }
    MissingDocument {
        format: "beyond-mp-missing/1".into(),
        count: items.len(),
        note: "Types that appear on a wire but have no wrapper, enum, unmanaged layout, or union. A decoder must fail these instead of guessing.".into(),
        items,
    }
}

pub fn output_readme(counts: &Counts, unions: &[UnionTable], reg_source: &str) -> String {
    let union_n = unions.len();
    format!(
        r#"# MemoryPack Schema Export

Registration: `{reg_source}`

- Wrappers: {wrappers}
- Markers (`IMemoryPackSerialize`): {markers}
- Wire order differs from target fields: {differ}
- Formatter count: {fmt}
- Native unions: {union_n}

## Wire Order Rule

Canonical packed member order is the wrapper `__name__` property metadata order (`wire_order`), which matches native `Deserialize` setter order (often alphabetical).

**Do not** use the target type's instance field declaration order (`members_from_target_fields`).

- `wire_order` / `members_from_wrapper_props`: canonical binary order for deserialization.
- `members_from_target_fields`: instance field layout and offsets for reference only.
- `orders_differ`: true when property order diverges from field declaration order.

## Files

| File | Description |
|------|-------------|
| `protocol.{{json\|msgpack.lz4}}` | Object / collection / union / string / dictionary read operations. |
| `schemas.{{json\|msgpack.lz4}}` | One object per `*ForMemoryPack` wrapper. `wire_order` is the binary member order. |
| `enums.{{json\|msgpack.lz4}}` | Enum underlying type and width from metadata `value__`. |
| `unmanaged.{{json\|msgpack.lz4}}` | Blittable value type payloads and sizes for direct memcpy deserialization. |
| `unions.{{json\|msgpack.lz4}}` | Tag to concrete type mappings recovered from Formatter.Deserialize jumptables. |
| `union-map.{{json\|msgpack.lz4}}` | Clean tag-to-type map (`{{ static_type: {{ tag: concrete }} }}`). |
| `missing.{{json\|msgpack.lz4}}` | Referenced types with no declared rule. |
| `type_index.{{json\|msgpack.lz4}}` | Lookup index: `by_basename["X"]` and `by_type["Beyond....X"]`. |
| `type.cs` | Compact C# dump with fields ordered by `wire_order`. |
| `README.md` | This export summary. |

## Deserialization Specification

1. Read 1-byte member count header (`255` = null, `250` = wide member count followed by `int32`).
2. Read members sequentially according to `wire_order`:
   - Primitives: standard little-endian bytes.
   - Strings: default `int32` StringPool ID (`-1` empty, `-2` null), resolved via `StringPool*.byte` (inline UTF-8 only if marked `utf8` / `memorypack`).
   - Enums: width specified in `enums`.
   - List / Array: `int32` count (`-1` null) followed by elements (direct memcpy if marked in `unmanaged`).
   - Dictionary: `int32` count (`-1` null) followed by key-value pairs.
   - Nested Wrappers: recursive object header + members.
   - Polymorphic types: query `union-map` by tag for concrete wrapper.

Downstream tools (such as BydTools) own the actual MemoryPack reader and VFS decoding pipeline.
"#,
        reg_source = reg_source,
        wrappers = counts.wrappers,
        markers = counts.serialize_markers,
        differ = counts.wrappers_orders_differ_from_target_fields,
        fmt = counts.wrappers_with_formatter,
        union_n = union_n,
    )
}
