use crate::layout::{self, TypeSize};
use crate::metadata::Metadata;
use crate::pe::PeImage;
use crate::reg::{load_field_offsets, MetadataRegistration};
use crate::typesys::TypeSystem;
use anyhow::Result;
use std::collections::HashMap;

pub struct Il2CppContext<'a> {
    pub pe: &'a PeImage,
    pub meta: &'a Metadata,
    pub reg: &'a MetadataRegistration,
    pub ts: TypeSystem<'a>,
    pub field_offs: HashMap<(usize, usize), i32>,
    pub type_sizes: Vec<TypeSize>,
    pub instance_sizes: Vec<i32>,
    pub td_image: Vec<String>,
}

impl<'a> Il2CppContext<'a> {
    pub fn load(
        pe: &'a PeImage,
        meta: &'a Metadata,
        reg: &'a MetadataRegistration,
    ) -> Result<Self> {
        let ts = TypeSystem::load(pe, meta, reg.types, reg.types_count)?;
        let field_counts: Vec<u16> = meta.type_defs.iter().map(|td| td.field_count).collect();
        let field_offs = load_field_offsets(pe, &field_counts, reg);
        let type_sizes = layout::load_type_sizes(pe, reg);
        let instance_sizes = type_sizes.iter().map(|s| s.instance_size).collect();
        let td_image = build_td_image_map(meta);
        Ok(Self {
            pe,
            meta,
            reg,
            ts,
            field_offs,
            type_sizes,
            instance_sizes,
            td_image,
        })
    }
}

fn build_td_image_map(meta: &Metadata) -> Vec<String> {
    let mut td_image = vec![String::new(); meta.type_defs.len()];
    for img in &meta.images {
        let name = meta.image_name(img).unwrap_or_default();
        let start = img.type_start.max(0) as usize;
        let end = (start + img.type_count as usize).min(meta.type_defs.len());
        for slot in td_image.iter_mut().take(end).skip(start) {
            *slot = name.clone();
        }
    }
    td_image
}
