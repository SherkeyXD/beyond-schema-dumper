pub const IMAGE_STRIDE: usize = 0x28;
pub const TYPEDEF_STRIDE_STANDARD: usize = 0x58;
pub const TYPEDEF_STRIDE_HYBRID: usize = 0x5c;
pub const TYPEDEF_STRIDE: usize = TYPEDEF_STRIDE_HYBRID;
pub const METHOD_STRIDE: usize = 0x20;
pub const FIELD_STRIDE: usize = 0x0c;
pub const PARAMETER_STRIDE: usize = 0x0c;
pub const PROPERTY_STRIDE: usize = 0x14;
pub const GENERIC_PARAMETER_STRIDE: usize = 0x10;

#[derive(Debug, Clone)]
#[allow(dead_code)]
pub struct ImageDefinition {
    pub name_index: i32,
    pub assembly_index: i32,
    pub type_start: i32,
    pub type_count: u32,
    pub exported_type_start: i32,
    pub exported_type_count: u32,
    pub entry_point_index: i32,
    pub token: u32,
    pub custom_attribute_start: i32,
    pub custom_attribute_count: u32,
}

impl ImageDefinition {
    pub fn parse(buf: &[u8]) -> Self {
        assert!(buf.len() >= IMAGE_STRIDE);
        let r = |o: usize| i32::from_le_bytes(buf[o..o + 4].try_into().unwrap());
        let ru = |o: usize| u32::from_le_bytes(buf[o..o + 4].try_into().unwrap());
        Self {
            name_index: r(0x00),
            assembly_index: r(0x04),
            type_start: r(0x08),
            type_count: ru(0x0c),
            exported_type_start: r(0x10),
            exported_type_count: ru(0x14),
            entry_point_index: r(0x18),
            token: ru(0x1c),
            custom_attribute_start: r(0x20),
            custom_attribute_count: ru(0x24),
        }
    }
}

#[derive(Debug, Clone)]
#[allow(dead_code)]
pub struct TypeDefinition {
    pub name_index: i32,
    pub namespace_index: i32,
    pub byval_type_index: i32,
    pub declaring_type_index: i32,
    pub parent_index: i32,
    pub element_type_index: i32,
    pub generic_container_index: i32,
    pub flags: u32,
    pub field_index: i32,
    pub method_index: i32,
    pub event_index: i32,
    pub property_index: i32,
    pub nested_type_index: i32,
    pub interfaces_index: i32,
    pub vtable_index: i32,
    pub interface_offsets_start: i32,
    pub extra_field: u32,
    pub method_count: u16,
    pub property_count: u16,
    pub field_count: u16,
    pub event_count: u16,
    pub nested_type_count: u16,
    pub vtable_count: u16,
    pub interfaces_count: u16,
    pub interface_offsets_count: u16,
    pub bitfield: u32,
    pub token: u32,
}

impl TypeDefinition {
    /// Parse a Beyond hybrid v29 `TypeDefinition` (`0x5c` bytes, `extra_field` at `+0x40`).
    pub fn parse(buf: &[u8]) -> Self {
        Self::parse_hybrid(buf)
    }

    pub fn parse_hybrid(buf: &[u8]) -> Self {
        assert!(buf.len() >= TYPEDEF_STRIDE_HYBRID);
        Self::parse_with_extra(buf, true)
    }

    /// Parse a standard IL2CPP v29 `TypeDefinition` (`0x58` bytes, no `extra_field`).
    pub fn parse_standard(buf: &[u8]) -> Self {
        assert!(buf.len() >= TYPEDEF_STRIDE_STANDARD);
        Self::parse_with_extra(buf, false)
    }

    fn parse_with_extra(buf: &[u8], has_extra: bool) -> Self {
        let r = |o: usize| i32::from_le_bytes(buf[o..o + 4].try_into().unwrap());
        let ru = |o: usize| u32::from_le_bytes(buf[o..o + 4].try_into().unwrap());
        let ru16 = |o: usize| u16::from_le_bytes(buf[o..o + 2].try_into().unwrap());
        let tail = if has_extra { 0x44 } else { 0x40 };
        Self {
            name_index: r(0x00),
            namespace_index: r(0x04),
            byval_type_index: r(0x08),
            declaring_type_index: r(0x0c),
            parent_index: r(0x10),
            element_type_index: r(0x14),
            generic_container_index: r(0x18),
            flags: ru(0x1c),
            field_index: r(0x20),
            method_index: r(0x24),
            event_index: r(0x28),
            property_index: r(0x2c),
            nested_type_index: r(0x30),
            interfaces_index: r(0x34),
            vtable_index: r(0x38),
            interface_offsets_start: r(0x3c),
            extra_field: if has_extra { ru(0x40) } else { 0 },
            method_count: ru16(tail),
            property_count: ru16(tail + 0x02),
            field_count: ru16(tail + 0x04),
            event_count: ru16(tail + 0x06),
            nested_type_count: ru16(tail + 0x08),
            vtable_count: ru16(tail + 0x0a),
            interfaces_count: ru16(tail + 0x0c),
            interface_offsets_count: ru16(tail + 0x0e),
            bitfield: ru(tail + 0x10),
            token: ru(tail + 0x14),
        }
    }
}

#[derive(Debug, Clone)]
#[allow(dead_code)]
pub struct MethodDefinition {
    pub name_index: i32,
    pub declaring_type: i32,
    pub return_type: i32,
    pub parameter_start: i32,
    pub generic_container_index: i32,
    pub token: u32,
    pub flags: u16,
    pub impl_flags: u16,
    pub slot: u16,
    pub parameter_count: u16,
}

impl MethodDefinition {
    pub fn parse(buf: &[u8]) -> Self {
        assert!(buf.len() >= METHOD_STRIDE);
        let r = |o: usize| i32::from_le_bytes(buf[o..o + 4].try_into().unwrap());
        let ru = |o: usize| u32::from_le_bytes(buf[o..o + 4].try_into().unwrap());
        let ru16 = |o: usize| u16::from_le_bytes(buf[o..o + 2].try_into().unwrap());
        Self {
            name_index: r(0x00),
            declaring_type: r(0x04),
            return_type: r(0x08),
            parameter_start: r(0x0c),
            generic_container_index: r(0x10),
            token: ru(0x14),
            flags: ru16(0x18),
            impl_flags: ru16(0x1a),
            slot: ru16(0x1c),
            parameter_count: ru16(0x1e),
        }
    }
}

#[derive(Debug, Clone)]
#[allow(dead_code)]
pub struct FieldDefinition {
    pub name_index: i32,
    pub type_index: i32,
    pub token: u32,
}

impl FieldDefinition {
    pub fn parse(buf: &[u8]) -> Self {
        assert!(buf.len() >= FIELD_STRIDE);
        Self {
            name_index: i32::from_le_bytes(buf[0..4].try_into().unwrap()),
            type_index: i32::from_le_bytes(buf[4..8].try_into().unwrap()),
            token: u32::from_le_bytes(buf[8..12].try_into().unwrap()),
        }
    }
}

#[derive(Debug, Clone)]
#[allow(dead_code)]
pub struct ParameterDefinition {
    pub name_index: i32,
    pub token: u32,
    pub type_index: i32,
}

impl ParameterDefinition {
    pub fn parse(buf: &[u8]) -> Self {
        assert!(buf.len() >= PARAMETER_STRIDE);
        Self {
            name_index: i32::from_le_bytes(buf[0..4].try_into().unwrap()),
            token: u32::from_le_bytes(buf[4..8].try_into().unwrap()),
            type_index: i32::from_le_bytes(buf[8..12].try_into().unwrap()),
        }
    }
}

#[derive(Debug, Clone)]
#[allow(dead_code)]
pub struct PropertyDefinition {
    pub name_index: i32,
    pub get: i32,
    pub set: i32,
    pub attrs: u32,
    pub token: u32,
}

impl PropertyDefinition {
    pub fn parse(buf: &[u8]) -> Self {
        assert!(buf.len() >= PROPERTY_STRIDE);
        let r = |o: usize| i32::from_le_bytes(buf[o..o + 4].try_into().unwrap());
        let ru = |o: usize| u32::from_le_bytes(buf[o..o + 4].try_into().unwrap());
        Self {
            name_index: r(0x00),
            get: r(0x04),
            set: r(0x08),
            attrs: ru(0x0c),
            token: ru(0x10),
        }
    }
}

#[derive(Debug, Clone, Copy)]
#[allow(dead_code)]
pub struct GenericParameter {
    pub owner_index: i32,
    pub name_index: i32,
    pub constraints_start: i16,
    pub constraints_count: i16,
    pub num: u16,
    pub flags: u16,
}

impl GenericParameter {
    pub fn parse(buf: &[u8]) -> Self {
        assert!(buf.len() >= GENERIC_PARAMETER_STRIDE);
        Self {
            owner_index: i32::from_le_bytes(buf[0..4].try_into().unwrap()),
            name_index: i32::from_le_bytes(buf[4..8].try_into().unwrap()),
            constraints_start: i16::from_le_bytes(buf[8..10].try_into().unwrap()),
            constraints_count: i16::from_le_bytes(buf[10..12].try_into().unwrap()),
            num: u16::from_le_bytes(buf[12..14].try_into().unwrap()),
            flags: u16::from_le_bytes(buf[14..16].try_into().unwrap()),
        }
    }
}
