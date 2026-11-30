mod error;
mod header;
mod types;

pub use error::MetadataError;
pub use header::{MetadataHeader, Section, HEADER_SIZE, METADATA_MAGIC, METADATA_VERSION};
pub use types::{
    FieldDefinition, GenericParameter, ImageDefinition, MethodDefinition, ParameterDefinition,
    PropertyDefinition, TypeDefinition, FIELD_STRIDE, GENERIC_PARAMETER_STRIDE, IMAGE_STRIDE,
    METHOD_STRIDE, PARAMETER_STRIDE, PROPERTY_STRIDE, TYPEDEF_STRIDE, TYPEDEF_STRIDE_HYBRID,
    TYPEDEF_STRIDE_STANDARD,
};

use std::path::Path;

pub struct Metadata {
    pub data: Vec<u8>,
    pub header: MetadataHeader,
    pub images: Vec<ImageDefinition>,
    pub type_defs: Vec<TypeDefinition>,
    pub methods: Vec<MethodDefinition>,
    pub fields: Vec<FieldDefinition>,
    pub parameters: Vec<ParameterDefinition>,
    pub properties: Vec<PropertyDefinition>,
    /// NestedTypes table: TypeDefinitionIndex entries.
    pub nested_types: Vec<i32>,
    /// Interfaces table: TypeIndex entries (into MetadataRegistration.types).
    pub interfaces: Vec<i32>,
    pub generic_parameters: Vec<GenericParameter>,
}

impl Metadata {
    pub fn from_path(path: impl AsRef<Path>) -> Result<Self, MetadataError> {
        let data = std::fs::read(path)?;
        Self::parse(data)
    }

    pub fn parse(data: Vec<u8>) -> Result<Self, MetadataError> {
        let header = MetadataHeader::parse(&data)?;
        for sec in [
            &header.string,
            &header.images,
            &header.type_definitions,
            &header.methods,
            &header.fields,
            &header.parameters,
            &header.properties,
            &header.nested_types,
            &header.interfaces,
            &header.generic_parameters,
        ] {
            Self::check_section(&data, sec)?;
        }

        let nested_types = Self::read_i32_table(&data, &header.nested_types)?;
        let interfaces = Self::read_i32_table(&data, &header.interfaces)?;
        let methods = Self::read_table(
            &data,
            &header.methods,
            METHOD_STRIDE,
            MethodDefinition::parse,
        )?;
        let fields = Self::read_table(&data, &header.fields, FIELD_STRIDE, FieldDefinition::parse)?;
        let type_defs = Self::read_type_defs(&data, &header, methods.len(), fields.len())?;

        Ok(Self {
            images: Self::read_table(&data, &header.images, IMAGE_STRIDE, ImageDefinition::parse)?,
            type_defs,
            methods,
            fields,
            parameters: Self::read_table(
                &data,
                &header.parameters,
                PARAMETER_STRIDE,
                ParameterDefinition::parse,
            )?,
            properties: Self::read_table(
                &data,
                &header.properties,
                PROPERTY_STRIDE,
                PropertyDefinition::parse,
            )?,
            nested_types,
            interfaces,
            generic_parameters: Self::read_table(
                &data,
                &header.generic_parameters,
                GENERIC_PARAMETER_STRIDE,
                GenericParameter::parse,
            )?,
            data,
            header,
        })
    }

    fn read_type_defs(
        data: &[u8],
        header: &MetadataHeader,
        method_count: usize,
        field_count: usize,
    ) -> Result<Vec<TypeDefinition>, MetadataError> {
        let hybrid = Self::read_table(
            data,
            &header.type_definitions,
            TYPEDEF_STRIDE_HYBRID,
            TypeDefinition::parse_hybrid,
        );
        let standard = Self::read_table(
            data,
            &header.type_definitions,
            TYPEDEF_STRIDE_STANDARD,
            TypeDefinition::parse_standard,
        );
        match (hybrid, standard) {
            (Ok(h), Err(_)) => Ok(h),
            (Err(_), Ok(s)) => Ok(s),
            (Ok(h), Ok(s)) => {
                let h_score = Self::typedef_sanity_score(&h, header, method_count, field_count);
                let s_score = Self::typedef_sanity_score(&s, header, method_count, field_count);
                if s_score > h_score {
                    Ok(s)
                } else {
                    Ok(h)
                }
            }
            (Err(e), Err(_)) => Err(e),
        }
    }

    fn typedef_sanity_score(
        tds: &[TypeDefinition],
        header: &MetadataHeader,
        total_methods: usize,
        total_fields: usize,
    ) -> usize {
        let str_limit = header.string.size;
        tds.iter()
            .filter(|td| {
                // IL2CPP TypeDef tokens always carry metadata table 0x02 in the top byte.
                let token_ok = (td.token >> 24) == 0x02;
                let str_ok = td.name_index >= 0
                    && td.name_index < str_limit
                    && td.namespace_index >= 0
                    && td.namespace_index < str_limit;
                let method_ok = td.method_index < 0
                    || (td.method_index as usize + td.method_count as usize) <= total_methods;
                let field_ok = td.field_index < 0
                    || (td.field_index as usize + td.field_count as usize) <= total_fields;
                token_ok && str_ok && method_ok && field_ok
            })
            .count()
    }

    fn check_section(data: &[u8], sec: &Section) -> Result<(), MetadataError> {
        if sec.size == 0 {
            return Ok(());
        }
        let start = sec.offset as i64;
        let end = sec.end();
        if start < 0 || end < 0 || end as usize > data.len() {
            return Err(MetadataError::OutOfBounds {
                offset: sec.offset,
                size: sec.size,
                file_len: data.len(),
            });
        }
        Ok(())
    }

    fn read_table<T, F>(
        data: &[u8],
        sec: &Section,
        stride: usize,
        parse: F,
    ) -> Result<Vec<T>, MetadataError>
    where
        F: Fn(&[u8]) -> T,
    {
        let count = sec.count_of(stride)?;
        let base = sec.offset as usize;
        let mut out = Vec::with_capacity(count);
        for i in 0..count {
            let start = base + i * stride;
            out.push(parse(&data[start..start + stride]));
        }
        Ok(out)
    }

    fn read_i32_table(data: &[u8], sec: &Section) -> Result<Vec<i32>, MetadataError> {
        let count = sec.count_of(4)?;
        let base = sec.offset as usize;
        let mut out = Vec::with_capacity(count);
        for i in 0..count {
            let s = base + i * 4;
            out.push(i32::from_le_bytes(data[s..s + 4].try_into().unwrap()));
        }
        Ok(out)
    }

    pub fn string(&self, index: i32) -> Result<String, MetadataError> {
        if index < 0 || index >= self.header.string.size {
            return Err(MetadataError::StringOob {
                index,
                heap_size: self.header.string.size,
            });
        }
        let base = self.header.string.offset as usize + index as usize;
        let end_limit = self.header.string.offset as usize + self.header.string.size as usize;
        let slice = &self.data[base..end_limit];
        let nul = slice
            .iter()
            .position(|&b| b == 0)
            .ok_or(MetadataError::StringNotTerminated { index })?;
        Ok(String::from_utf8_lossy(&slice[..nul]).into_owned())
    }

    pub fn image_name(&self, image: &ImageDefinition) -> Result<String, MetadataError> {
        self.string(image.name_index)
    }

    pub fn type_name(&self, td: &TypeDefinition) -> Result<String, MetadataError> {
        let name = self.string(td.name_index)?;
        let ns = self.string(td.namespace_index)?;
        if ns.is_empty() {
            Ok(name)
        } else {
            Ok(format!("{ns}.{name}"))
        }
    }

    pub fn nested_children(&self, td: &TypeDefinition) -> Vec<usize> {
        if td.nested_type_index < 0 || td.nested_type_count == 0 {
            return Vec::new();
        }
        let start = td.nested_type_index as usize;
        let end = start + td.nested_type_count as usize;
        self.nested_types
            .get(start..end)
            .into_iter()
            .flatten()
            .copied()
            .filter_map(|i| if i >= 0 { Some(i as usize) } else { None })
            .filter(|&i| i < self.type_defs.len())
            .collect()
    }

    pub fn interfaces_of(&self, td: &TypeDefinition) -> Vec<i32> {
        if td.interfaces_index < 0 || td.interfaces_count == 0 {
            return Vec::new();
        }
        let start = td.interfaces_index as usize;
        let end = start + td.interfaces_count as usize;
        self.interfaces.get(start..end).unwrap_or(&[]).to_vec()
    }

    /// Load IL2CPP `stringLiteral` + `stringLiteralData` table, auto-detecting
    /// `(length, dataIndex)` vs `(dataIndex, length)` field order across metadata versions.
    pub fn load_string_literals(&self) -> Vec<String> {
        let lit_sec = self.header.string_literal;
        let data_sec = self.header.string_literal_data;
        if lit_sec.size <= 0
            || lit_sec.offset < 0
            || data_sec.size <= 0
            || data_sec.offset < 0
            || lit_sec.end() as usize > self.data.len()
            || data_sec.end() as usize > self.data.len()
        {
            return Vec::new();
        }
        let count = (lit_sec.size as usize) / 8;
        if count == 0 {
            return Vec::new();
        }
        let lit_base = lit_sec.offset as usize;
        let data_base = data_sec.offset as usize;
        let data_slice = &self.data[data_base..data_base + data_sec.size as usize];

        let read_pair = |i: usize| -> (u32, u32) {
            let off = lit_base + i * 8;
            let a = u32::from_le_bytes(self.data[off..off + 4].try_into().unwrap());
            let b = u32::from_le_bytes(self.data[off + 4..off + 8].try_into().unwrap());
            (a, b)
        };

        let sample_n = count.min(64);
        let score = |length_first: bool| -> usize {
            let mut valid = 0usize;
            let mut prev_end: Option<usize> = None;
            for i in 0..sample_n {
                let (a, b) = read_pair(i);
                let (len, off) = if length_first {
                    (a as usize, b as usize)
                } else {
                    (b as usize, a as usize)
                };
                if len <= 65536
                    && off.checked_add(len).is_some_and(|e| e <= data_slice.len())
                    && std::str::from_utf8(&data_slice[off..off + len]).is_ok()
                {
                    valid += 1;
                    if prev_end == Some(off) {
                        valid += 2;
                    }
                    prev_end = Some(off + len);
                    continue;
                }
                prev_end = None;
            }
            valid
        };

        let length_first = score(true) >= score(false);
        let mut out = Vec::with_capacity(count);
        for i in 0..count {
            let (a, b) = read_pair(i);
            let (len, off) = if length_first {
                (a as usize, b as usize)
            } else {
                (b as usize, a as usize)
            };
            if let Some(end) = off.checked_add(len) {
                if end <= data_slice.len() {
                    out.push(String::from_utf8_lossy(&data_slice[off..end]).into_owned());
                    continue;
                }
            }
            out.push(String::new());
        }
        out
    }
}
