use crate::codegen::CodeMap;
use crate::pe::PeImage;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProtocolOp {
    pub id: String,
    pub operation: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub va: Option<String>,
    pub status: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProtocolDocument {
    pub format: String,
    pub generated_by: String,
    pub ops: Vec<ProtocolOp>,
    pub string_pool: StringPoolProtocol,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StringPoolProtocol {
    pub magic: String,
    pub version: u32,
    pub encoding: String,
    pub empty: i32,
    pub null: i32,
    pub note: String,
}

struct OpSpec {
    id: &'static str,
    operation: &'static str,
    declaring_suffixes: &'static [&'static str],
    method_names: &'static [&'static str],
}

const OP_SPECS: &[OpSpec] = &[
    OpSpec {
        id: "object-header",
        operation: "u8 count; 255 null; 250 then i32 wide count",
        declaring_suffixes: &["MemoryPackReader"],
        method_names: &["TryReadObjectHeader", "ReadObjectHeader"],
    },
    OpSpec {
        id: "collection-header",
        operation: "i32le length; -1 null",
        declaring_suffixes: &["MemoryPackReader"],
        method_names: &["TryReadCollectionHeader"],
    },
    OpSpec {
        id: "union-header",
        operation: "u8 tag if < 0xFA; 0xFA then u16le extended tag; 0xFB..0xFF fail in this helper",
        declaring_suffixes: &["MemoryPackReader"],
        method_names: &["TryReadUnionHeader"],
    },
    OpSpec {
        id: "bool",
        operation: "u8; nonzero is true",
        declaring_suffixes: &["MemoryPackReader"],
        method_names: &["ReadBoolean"],
    },
    OpSpec {
        id: "beyond-string",
        operation: "if pool present: i32 id, -2 null, -1 empty slot, else inline string",
        declaring_suffixes: &["MemoryPackReader", "UniqueStringPool"],
        method_names: &["ReadString", "GetString"],
    },
    OpSpec {
        id: "dictionary-v2",
        operation: "mandatory u8 container header; 255 null, any other value is present; then collection-header and key/value pairs. 0 is present, not null",
        declaring_suffixes: &["SerializeFieldDictionary"],
        method_names: &["Deserialize", "Read"],
    },
    OpSpec {
        id: "unmanaged-array",
        operation: "i32le count; -1 null; then count * payload_size memcpy. No per-element object header even when T has a ForMemoryPack formatter.",
        declaring_suffixes: &["MemoryPackReader"],
        method_names: &["ReadUnmanagedArray", "ReadUnmanagedArrayHeader"],
    },
    OpSpec {
        id: "optional-unmanaged",
        operation: "Beyond.Optional<T> of a memcpy T is sizeof(Optional<T>) with no object header when nested in a wrapper: enabled u8, ABI pad, T. Optional of class/array still uses object header 2.",
        declaring_suffixes: &["MemoryPackReader"],
        method_names: &["ReadUnmanaged", "ReadPackable"],
    },
];

pub fn build_protocol_from_code(pe: &PeImage, code: Option<&CodeMap>) -> ProtocolDocument {
    let has_exec = pe.has_executable_sections();
    let ops = OP_SPECS
        .iter()
        .map(|spec| {
            let va = code.and_then(|c| resolve_op_va(c, spec));
            let status = match va {
                Some(_) => "resolved_from_codegen",
                None if !has_exec => "no_executable_image",
                None => "inlined_or_not_exported",
            };
            ProtocolOp {
                id: spec.id.into(),
                operation: spec.operation.into(),
                va: va.map(|v| format!("{v:#x}")),
                status: status.into(),
            }
        })
        .collect();
    ProtocolDocument {
        format: "beyond-mp-protocol/1".into(),
        generated_by: "beyond-schema-dumper".into(),
        ops,
        string_pool: StringPoolProtocol {
            magic: "USPC".into(),
            version: 1,
            encoding: "block of (i32 byte_length + utf8)* reached via offset table; flags bit0 = LZ4".into(),
            empty: -1,
            null: -2,
            note: "StringPool bytes are game data, not part of this schema. Global id = blockIndex * blockSize + localIndex.".into(),
        },
    }
}

fn resolve_op_va(code: &CodeMap, spec: &OpSpec) -> Option<u64> {
    for suffix in spec.declaring_suffixes {
        for mname in spec.method_names {
            if let Some(m) = code.methods.iter().find(|m| {
                m.name == *mname
                    && (m.declaring_name == *suffix
                        || m.declaring_name.ends_with(&format!(".{suffix}"))
                        || m.declaring_name.contains(suffix))
            }) {
                return Some(m.va);
            }
        }
    }
    None
}
