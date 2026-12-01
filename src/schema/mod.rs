pub mod enrich;
pub mod extract;
pub mod model;

pub use model::*;

use crate::codegen;
use crate::context::Il2CppContext;
use crate::layout::{self, TypeLayouts};
use crate::metadata::Metadata;
use crate::native::{self, UnionTable};
use crate::pe::PeImage;
use crate::reg::MetadataRegistration;
use anyhow::{Context, Result};
use std::collections::HashSet;

pub struct BuiltSchema {
    pub doc: SchemaDocument,
    pub layouts: TypeLayouts,
    pub unions: Vec<UnionTable>,
    pub root_rules: native::RootRules,
    pub code: Option<codegen::CodeMap>,
    pub reader_offsets: native::ReaderOffsetsSummary,
}

pub fn build_schema_with_code(
    meta: &Metadata,
    pe: &PeImage,
    reg: &MetadataRegistration,
) -> Result<BuiltSchema> {
    let mut ctx = Il2CppContext::load(pe, meta, reg)?;
    let extracted = extract::extract_wrappers(&mut ctx);
    let mut wrappers = extracted.wrappers;
    let lookup = extracted.lookup;

    // Roots only: wrapper wire names and the target type. Nested fields of an
    // exported unmanaged valuetype are closed inside `collect_layouts`.
    let mut referenced = HashSet::new();
    for w in &wrappers {
        for m in &w.wire_order {
            crate::wire::collect_type_names(&m.ty, &mut referenced);
        }
        if let Some(t) = &w.target_type {
            referenced.insert(t.clone());
        }
    }
    let mut layouts = layout::collect_layouts(&mut ctx, &referenced);

    let mut code = if pe.has_executable_sections() {
        Some(codegen::load_code_map(pe, meta).context("load IL2CPP CodeMap from GameAssembly")?)
    } else {
        None
    };
    let method_owner_td = native::build_method_owner_table(&ctx);
    if let Some(c) = code.as_mut() {
        c.populate_generic_methods(&mut ctx, &method_owner_td);
    }
    let native = match code.as_ref() {
        Some(c) => native::analyze(&mut ctx, c, &lookup),
        None => native::NativeFacts::default(),
    };
    enrich::apply_native_facts(&mut layouts.unmanaged, &mut wrappers, &native);

    let mut markers = extract::extract_markers(&mut ctx, &lookup);
    wrappers.sort_by(|a, b| a.wrapper_type.cmp(&b.wrapper_type));
    markers.sort_by(|a, b| a.type_name.cmp(&b.type_name));

    let root_rules = if pe.has_executable_sections() {
        let pdata = native::disasm::PdataIndex::load(ctx.pe);
        native::roots::extract_root_rules(
            &mut ctx,
            &pdata,
            code.as_ref(),
            &wrappers,
            &markers,
            &method_owner_td,
        )
    } else {
        native::RootRules::default()
    };

    let counts = Counts {
        wrappers: wrappers.len(),
        serialize_markers: markers.len(),
        wrappers_orders_differ_from_target_fields: wrappers
            .iter()
            .filter(|w| w.orders_differ)
            .count(),
        wrappers_with_formatter: wrappers.iter().filter(|w| w.has_formatter).count(),
    };

    Ok(BuiltSchema {
        doc: SchemaDocument {
            generated_by: "beyond-schema-dumper".into(),
            purpose: PURPOSE.into(),
            wire_order_rule: WIRE_ORDER_SOURCE.into(),
            order_caveat: ORDER_NOTE.into(),
            custom_attributes: CUSTOM_ATTRIBUTES_NOTE.into(),
            related_exports: RelatedExports::for_extension("json"),
            counts,
            wrappers,
            serialize_markers: markers,
            protocol_ops: Vec::new(),
        },
        layouts,
        unions: native.unions,
        root_rules,
        code,
        reader_offsets: native.reader_offsets,
    })
}
