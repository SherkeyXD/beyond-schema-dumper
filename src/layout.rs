use crate::context::Il2CppContext;
use crate::metadata::{Metadata, TypeDefinition};
use crate::pe::PeImage;
use crate::reg::MetadataRegistration;
use crate::typesys::{field_attrs, TypeSystem};
use crate::wire::{self, CollectionEncoding};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

pub const VALUETYPE_BIT: u32 = 1 << 0;
pub const ENUMTYPE_BIT: u32 = 1 << 1;
pub const BLITTABLE_BIT: u32 = 1 << 4;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UnmanagedStatus {
    Il2cppNativeValuetype,
    Il2cppNullableUnmanaged,
    Il2cppOptionalUnmanaged,
    Il2cppValuetupleUnmanaged,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EnumLayout {
    pub type_name: String,
    pub typedef_index: usize,
    pub underlying: String,
    pub width: u8,
    pub status: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UnmanagedField {
    pub name: String,
    #[serde(rename = "type")]
    pub ty: String,
    pub offset: i32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub size: Option<i32>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UnmanagedLayout {
    pub type_name: String,
    pub typedef_index: usize,
    pub instance_size: i32,
    pub native_size: i32,
    pub payload_size: i32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alignment: Option<i32>,
    pub blittable: bool,
    pub fields: Vec<UnmanagedField>,
    pub status: UnmanagedStatus,
    /// Native `T[]` / `List<T>` encoding. `memcpy` = i32 count then `count * payload_size`
    /// with no per-element object header, even when T has a ForMemoryPack formatter.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub collection_encoding: Option<CollectionEncoding>,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct TypeSize {
    pub instance_size: i32,
    pub native_size: i32,
}

#[derive(Debug, Clone, Default)]
pub struct TypeLayouts {
    pub instance_size: Vec<i32>,
    pub enums: BTreeMap<String, EnumLayout>,
    pub unmanaged: BTreeMap<String, UnmanagedLayout>,
}

pub fn is_valuetype(td: &TypeDefinition) -> bool {
    td.bitfield & VALUETYPE_BIT != 0
}

pub fn is_enumtype(td: &TypeDefinition) -> bool {
    td.bitfield & ENUMTYPE_BIT != 0
}

pub fn is_blittable(td: &TypeDefinition) -> bool {
    td.bitfield & BLITTABLE_BIT != 0
}

/// `Il2CppTypeDefinitionSizes**` — pointer table, same shape as `fieldOffsets`.
pub fn load_type_sizes(pe: &PeImage, reg: &MetadataRegistration) -> Vec<TypeSize> {
    let n = reg.type_definitions_sizes_count as usize;
    let mut out = vec![TypeSize::default(); n];
    if reg.type_definitions_sizes == 0 {
        return out;
    }
    if let Some(ptrs) = pe.read_u64_array_va(reg.type_definitions_sizes, n) {
        let mut hits = 0usize;
        for (i, ptr) in ptrs.into_iter().enumerate() {
            if ptr == 0 || !pe.va_mapped(ptr) {
                continue;
            }
            let Some(instance_size) = pe.read_i32_va(ptr) else {
                continue;
            };
            let native_size = pe.read_i32_va(ptr + 4).unwrap_or(-1);
            out[i] = TypeSize {
                instance_size,
                native_size,
            };
            if instance_size > 0 {
                hits += 1;
            }
        }
        if hits > 0 {
            return out;
        }
    }
    // Packed 16-byte structs (synthetic images / unexpected IL2CPP).
    for (i, slot) in out.iter_mut().enumerate() {
        let Some(sz) = pe.read_i32_va(reg.type_definitions_sizes + (i as u64) * 16) else {
            break;
        };
        slot.instance_size = sz;
        slot.native_size = pe
            .read_i32_va(reg.type_definitions_sizes + (i as u64) * 16 + 4)
            .unwrap_or(-1);
    }
    out
}

pub fn collect_layouts(ctx: &mut Il2CppContext<'_>, referenced: &HashSet<String>) -> TypeLayouts {
    let mut enums = BTreeMap::new();
    for (ti, td) in ctx.meta.type_defs.iter().enumerate() {
        if !is_enumtype(td) {
            continue;
        }
        let name = ctx.ts.typedef_full_name(ti as i32);
        if let Some(layout) = enum_layout(ctx.meta, &mut ctx.ts, ti, td, &name) {
            enums.insert(name, layout);
        }
    }

    let td_count = ctx.meta.type_defs.len();
    let mut memcpy_ok = vec![false; td_count];
    let mut vt_deps: Vec<Option<Vec<usize>>> = vec![None; td_count];
    for (ti, td) in ctx.meta.type_defs.iter().enumerate() {
        if is_enumtype(td) {
            memcpy_ok[ti] = true;
        } else if is_valuetype(td) {
            vt_deps[ti] = collect_valuetype_deps(ctx.meta, &mut ctx.ts, td);
        }
    }

    // Valuetypes of primitive/packed fields and nested valuetypes
    // (AnimationClipAsyncInfo.averageSpeed: Vector3).
    for _ in 0..9 {
        let mut changed = false;
        for ti in 0..td_count {
            if memcpy_ok[ti] {
                continue;
            }
            let Some(deps) = vt_deps[ti].as_ref() else {
                continue;
            };
            if deps
                .iter()
                .all(|&idx| idx < memcpy_ok.len() && memcpy_ok[idx])
            {
                memcpy_ok[ti] = true;
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }

    // Roots are wrapper wire names. Instance fields of those layouts name
    // further unmanaged valuetypes (BezierKnot -> float3/quaternion -> float4)
    // that never appear on a wire. Close that set before emitting.
    let mut expanded_refs = referenced.clone();
    if expanded_refs.contains("UnityEngine.AnimationCurve") {
        expanded_refs.insert("UnityEngine.Keyframe".into());
    }
    let closed_refs = close_exported_unmanaged_dependencies(ctx, &memcpy_ok, &expanded_refs);

    let mut unmanaged = BTreeMap::new();
    for (ti, td) in ctx.meta.type_defs.iter().enumerate() {
        let name = ctx.ts.typedef_full_name(ti as i32);
        if !exports_as_unmanaged(&name, ti, td, &memcpy_ok, &closed_refs) {
            continue;
        }
        if let Some(layout) = unmanaged_layout(ctx, &enums, ti, td, &name) {
            unmanaged.insert(name, layout);
        }
    }

    populate_unmanaged_alignments(&mut unmanaged, &enums);
    emit_closed_generic_unmanaged(&mut unmanaged, &enums, &closed_refs);

    TypeLayouts {
        instance_size: ctx.instance_sizes.clone(),
        enums,
        unmanaged,
    }
}

/// Returns `None` if the valuetype has no instance fields or has any
/// non-inlineable field. Returns `Some(deps)` containing the typedef indices
/// of nested valuetype/enum fields (empty if all fields are primitive/packed).
fn collect_valuetype_deps(
    meta: &Metadata,
    ts: &mut TypeSystem<'_>,
    td: &TypeDefinition,
) -> Option<Vec<usize>> {
    if td.field_count == 0 || td.field_index < 0 {
        return None;
    }
    let start = td.field_index as usize;
    let mut deps = Vec::new();
    let mut has_instance_field = false;
    for fi in start..start + td.field_count as usize {
        let Some(f) = meta.fields.get(fi) else {
            break;
        };
        let attrs = ts.attrs_of_index(f.type_index);
        if attrs & field_attrs::STATIC != 0 || attrs & field_attrs::LITERAL != 0 {
            continue;
        }
        has_instance_field = true;
        let ty = ts.name_of_index(f.type_index);
        if wire::primitive_width(&ty).is_some() || wire::is_unity_packed(&ty) {
            continue;
        }
        let field_tdi = ts.typedef_index_of(f.type_index)? as usize;
        let field_td = meta.type_defs.get(field_tdi)?;
        if is_enumtype(field_td) || is_valuetype(field_td) {
            deps.push(field_tdi);
        } else {
            return None;
        }
    }
    has_instance_field.then_some(deps)
}

fn enum_layout(
    meta: &Metadata,
    ts: &mut TypeSystem<'_>,
    ti: usize,
    td: &TypeDefinition,
    name: &str,
) -> Option<EnumLayout> {
    if td.field_count == 0 || td.field_index < 0 {
        return None;
    }
    let start = td.field_index as usize;
    for fi in start..start + td.field_count as usize {
        let f = meta.fields.get(fi)?;
        let fname = meta.string(f.name_index).ok()?;
        if fname != "value__" {
            continue;
        }
        let underlying = ts.name_of_index(f.type_index);
        let width = wire::primitive_width(&underlying)?;
        return Some(EnumLayout {
            type_name: name.to_string(),
            typedef_index: ti,
            underlying,
            width,
            status: "metadata_value__".into(),
        });
    }
    None
}

fn field_payload_size(
    ctx: &Il2CppContext<'_>,
    enums: &BTreeMap<String, EnumLayout>,
    ty: &str,
    type_index: i32,
) -> Option<i32> {
    if let Some(w) = wire::primitive_width(ty) {
        return Some(w as i32);
    }
    if let Some(n) = wire::unity_packed_size(ty) {
        return Some(n);
    }
    if let Some(e) = enums.get(ty) {
        return Some(e.width as i32);
    }
    let tdi = ctx.ts.typedef_index_of(type_index)? as usize;
    if ctx.meta.type_defs.get(tdi).is_some_and(is_enumtype) {
        if let Some(e) = enums.values().find(|e| e.typedef_index == tdi) {
            return Some(e.width as i32);
        }
    }
    let native = ctx.type_sizes.get(tdi).map(|s| s.native_size).unwrap_or(-1);
    (native > 0).then_some(native)
}

fn unmanaged_layout(
    ctx: &mut Il2CppContext<'_>,
    enums: &BTreeMap<String, EnumLayout>,
    ti: usize,
    td: &TypeDefinition,
    name: &str,
) -> Option<UnmanagedLayout> {
    let sizes = ctx.type_sizes.get(ti).copied().unwrap_or_default();
    let raw = ctx.ts.instance_fields(ti);
    let mut fields = Vec::with_capacity(raw.len());
    for field in raw {
        let size = field_payload_size(ctx, enums, &field.ty, field.type_index);
        let offset = ctx
            .field_offs
            .get(&(ti, field.field_index))
            .copied()
            .unwrap_or(0);
        fields.push(UnmanagedField {
            name: field.name,
            ty: field.ty,
            offset,
            size,
        });
    }
    if fields.is_empty() && sizes.native_size <= 0 {
        return None;
    }
    let min_off = fields.iter().map(|f| f.offset).min().unwrap_or(0);
    let boxed = min_off >= 16;
    if boxed {
        for f in &mut fields {
            f.offset -= 16;
        }
    }
    let mut end = 0i32;
    for f in &fields {
        end = end.max(f.offset + f.size.unwrap_or(0));
    }
    let payload = memcpy_payload_size(end, sizes.native_size, sizes.instance_size, boxed);
    if payload <= 0 {
        return None;
    }
    Some(UnmanagedLayout {
        type_name: name.to_string(),
        typedef_index: ti,
        instance_size: sizes.instance_size,
        native_size: sizes.native_size,
        payload_size: payload,
        alignment: None,
        blittable: is_blittable(td),
        fields,
        status: UnmanagedStatus::Il2cppNativeValuetype,
        collection_encoding: None,
    })
}

fn align4(n: i32) -> i32 {
    if n <= 0 {
        0
    } else {
        (n + 3) & !3
    }
}

/// MemoryPack `WriteUnmanaged` memcpy width.
///
/// Boxed valuetypes (`min_off >= 16`) copy `instance_size - 16` bytes. That
/// includes ABI trailing padding after the last field (`LevelScriptPtr`:
/// ulong+int packed 12, boxed payload 16) and is the width NPC montage
/// actually writes for `AnimationClipAsyncInfo` (36, not `native_size` 40).
/// Unboxed layouts fall back to `native_size` when it is larger than the
/// packed span. Packed span is a lower bound in every case.
/// `Nullable<T>` unboxed size: `hasValue` at 0, `value` at `align(T)`, then
/// ABI pad to `align(T)`. Boxed payload is that native size (`Nullable<float>`
/// native 8, GameAssembly `cmp remaining, 8` then `mov qword`).
/// Nested `Beyond.Optional<T>` wire width is the unboxed struct: `enabled` at 0,
/// `value` at `align(T)`, then pad to `align(T)`. No extra 4-byte ABI bump —
/// native `Optional<bool>` is 2 bytes (`mov edx, 2` in InteractiveTemplateVariant).
fn optional_memcpy_payload(inner_size: i32, inner_align: i32) -> i32 {
    let align = inner_align.max(1);
    let value_off = align_n(1, align);
    let packed = value_off + inner_size;
    align_n(packed, align)
}

fn nullable_memcpy_payload(inner_size: i32, inner_align: i32) -> i32 {
    let align = inner_align.max(1);
    let value_off = align_n(1, align);
    let packed = value_off + inner_size;
    let native = align_n(packed, align);
    memcpy_payload_size(packed, native, 16 + native, true)
}

fn align_n(n: i32, align: i32) -> i32 {
    if n <= 0 {
        0
    } else if align <= 1 {
        n
    } else {
        (n + align - 1) / align * align
    }
}

/// `native_size > 0` is not enough: a valuetype that holds a string or object
/// pointer still has a native size (the pointer width). Only emit types whose
/// instance fields are primitives, enums, or nested memcpy valuetypes.
/// Unity packed names stay emitted even when that check fails, matching the
/// historical Vector/Quaternion/Color entries.
fn exports_as_unmanaged(
    name: &str,
    ti: usize,
    td: &TypeDefinition,
    memcpy_ok: &[bool],
    referenced: &HashSet<String>,
) -> bool {
    if is_enumtype(td) || !is_valuetype(td) {
        return false;
    }
    let packed = wire::is_unity_packed(name);
    if !referenced.contains(name) && !packed {
        return false;
    }
    memcpy_ok.get(ti).copied().unwrap_or(false) || packed
}

/// Fixed point of instance-field type dependencies of layouts that would be
/// exported. Each typedef is expanded once, in index order, so a cycle
/// (`A` contains `B` contains `A`) terminates and the result does not depend
/// on `HashSet` iteration. Field spellings go through [`crate::wire::collect_type_names`]
/// (byref, generic arguments, `T[]`) so the closed name matches `typedef_full_name`.
fn close_exported_unmanaged_dependencies(
    ctx: &mut Il2CppContext<'_>,
    memcpy_ok: &[bool],
    referenced: &HashSet<String>,
) -> HashSet<String> {
    let mut by_name: HashMap<String, Vec<usize>> = HashMap::new();
    for (ti, td) in ctx.meta.type_defs.iter().enumerate() {
        if !is_valuetype(td) || is_enumtype(td) {
            continue;
        }
        by_name
            .entry(ctx.ts.typedef_full_name(ti as i32))
            .or_default()
            .push(ti);
    }

    let mut closed = referenced.clone();
    let mut pending = BTreeSet::new();
    for (name, indexes) in &by_name {
        for &ti in indexes {
            let Some(td) = ctx.meta.type_defs.get(ti) else {
                continue;
            };
            if exports_as_unmanaged(name, ti, td, memcpy_ok, &closed) {
                pending.insert(ti);
            }
        }
    }

    let mut expanded = HashSet::new();
    while let Some(ti) = pending.pop_first() {
        if !expanded.insert(ti) {
            continue;
        }
        let mut deps = HashSet::new();
        for field in ctx.ts.instance_fields(ti) {
            wire::collect_type_names(&field.ty, &mut deps);
        }
        let mut deps: Vec<String> = deps.into_iter().collect();
        deps.sort();
        for dep in deps {
            let indexes = by_name.get(&dep).cloned().unwrap_or_default();
            closed.insert(dep.clone());
            for dep_ti in indexes {
                if expanded.contains(&dep_ti) {
                    continue;
                }
                let Some(dep_td) = ctx.meta.type_defs.get(dep_ti) else {
                    continue;
                };
                if exports_as_unmanaged(&dep, dep_ti, dep_td, memcpy_ok, &closed) {
                    pending.insert(dep_ti);
                }
            }
        }
    }
    closed
}

fn emit_closed_generic_unmanaged(
    unmanaged: &mut BTreeMap<String, UnmanagedLayout>,
    enums: &BTreeMap<String, EnumLayout>,
    referenced: &HashSet<String>,
) {
    // Sorted and repeated until a pass adds nothing. `ValueTuple<Nullable<T>>`
    // is only sized after `Nullable<T>` itself has been inserted, and HashSet
    // order must not drop that layout.
    let mut names: Vec<&String> = referenced.iter().collect();
    names.sort();
    let mut progressed = true;
    while progressed {
        progressed = false;
        for name in &names {
            if unmanaged.contains_key(name.as_str()) {
                continue;
            }
            let Some(layout) = closed_generic_layout(name, enums, unmanaged) else {
                continue;
            };
            unmanaged.insert((*name).clone(), layout);
            progressed = true;
        }
    }
}

fn closed_generic_layout(
    name: &str,
    enums: &BTreeMap<String, EnumLayout>,
    unmanaged: &BTreeMap<String, UnmanagedLayout>,
) -> Option<UnmanagedLayout> {
    let (head, args) = wire::split_generic(name)?;
    let leaf = head.rsplit('.').next().unwrap_or(head);
    if leaf.starts_with("ValueTuple`") {
        return value_tuple_layout(name, &args, enums, unmanaged);
    }
    if args.len() != 1 {
        return None;
    }
    let (flag_name, status) = if leaf.starts_with("Nullable`") {
        ("hasValue", UnmanagedStatus::Il2cppNullableUnmanaged)
    } else if leaf.starts_with("Optional`") {
        // Nested Beyond.Optional<T> of a memcpy T is ReadUnmanaged of
        // sizeof(Optional<T>), not the Optional ForMemoryPack object header.
        // Evidence: InteractiveTemplateVariant.cctor after cmp memberCount
        // 14: 8-byte Optional<enum>/float, later 2-byte Optional<bool>.
        ("enabled", UnmanagedStatus::Il2cppOptionalUnmanaged)
    } else {
        return None;
    };
    let inner = &args[0];
    let (inner_size, inner_align) = inner_memcpy_size_align(inner, enums, unmanaged)?;
    let payload = if status == UnmanagedStatus::Il2cppOptionalUnmanaged {
        optional_memcpy_payload(inner_size, inner_align)
    } else {
        nullable_memcpy_payload(inner_size, inner_align)
    };
    if payload <= 0 {
        return None;
    }
    let value_off = align_n(1, inner_align.max(1));
    Some(UnmanagedLayout {
        type_name: name.to_string(),
        typedef_index: 0,
        instance_size: 16 + payload,
        native_size: payload,
        payload_size: payload,
        alignment: Some(inner_align.max(1)),
        blittable: true,
        fields: vec![
            UnmanagedField {
                name: flag_name.into(),
                ty: "bool".into(),
                offset: 0,
                size: Some(1),
            },
            UnmanagedField {
                name: "value".into(),
                ty: inner.clone(),
                offset: value_off,
                size: Some(inner_size),
            },
        ],
        status,
        collection_encoding: None,
    })
}

/// Closed `ValueTuple<T…>` of memcpy args is sequential unmanaged items.
/// `List<ValueTuple<Vector3, Vector3>>` on SpaceShipSpecificData is i32 count
/// then `count * 24` with no per-element object header.
fn value_tuple_layout(
    name: &str,
    args: &[String],
    enums: &BTreeMap<String, EnumLayout>,
    unmanaged: &BTreeMap<String, UnmanagedLayout>,
) -> Option<UnmanagedLayout> {
    if args.is_empty() || args.len() > 8 {
        return None;
    }
    let mut fields = Vec::new();
    let mut offset = 0i32;
    let mut max_align = 1i32;
    for (i, arg) in args.iter().enumerate() {
        let (size, align) = inner_memcpy_size_align(arg, enums, unmanaged)?;
        let align = align.max(1);
        offset = align_n(offset, align);
        fields.push(UnmanagedField {
            name: format!("Item{}", i + 1),
            ty: arg.clone(),
            offset,
            size: Some(size),
        });
        offset += size;
        max_align = max_align.max(align);
    }
    let payload = align_n(offset, max_align);
    if payload <= 0 {
        return None;
    }
    Some(UnmanagedLayout {
        type_name: name.to_string(),
        typedef_index: 0,
        instance_size: 16 + payload,
        native_size: payload,
        payload_size: payload,
        alignment: Some(max_align),
        blittable: true,
        fields,
        status: UnmanagedStatus::Il2cppValuetupleUnmanaged,
        collection_encoding: None,
    })
}

fn populate_unmanaged_alignments(
    unmanaged: &mut BTreeMap<String, UnmanagedLayout>,
    enums: &BTreeMap<String, EnumLayout>,
) {
    let keys: Vec<String> = unmanaged.keys().cloned().collect();
    for _ in 0..8 {
        let mut changed = false;
        for key in &keys {
            let computed = compute_layout_alignment(unmanaged, enums, key);
            if let Some(layout) = unmanaged.get_mut(key) {
                if layout.alignment != Some(computed) {
                    layout.alignment = Some(computed);
                    changed = true;
                }
            }
        }
        if !changed {
            break;
        }
    }
}

fn compute_layout_alignment(
    unmanaged: &BTreeMap<String, UnmanagedLayout>,
    enums: &BTreeMap<String, EnumLayout>,
    name: &str,
) -> i32 {
    let Some(layout) = unmanaged.get(name) else {
        return 1;
    };
    let mut align = 1i32;
    for f in &layout.fields {
        let fa = if let Some(w) = wire::primitive_width(&f.ty) {
            w as i32
        } else if let Some(sz) = wire::unity_packed_size(&f.ty) {
            4.min(sz).max(1)
        } else if let Some(e) = enums.get(&f.ty) {
            (e.width as i32).max(1)
        } else if let Some(nested) = unmanaged.get(&f.ty) {
            nested.alignment.unwrap_or(1).max(1)
        } else {
            1
        };
        align = align.max(fa);
    }
    align
}

pub fn inner_memcpy_size_align(
    name: &str,
    enums: &BTreeMap<String, EnumLayout>,
    unmanaged: &BTreeMap<String, UnmanagedLayout>,
) -> Option<(i32, i32)> {
    if let Some(w) = wire::primitive_width(name) {
        return Some((w as i32, w as i32));
    }
    if let Some(sz) = wire::unity_packed_size(name) {
        return Some((sz, 4.min(sz).max(1)));
    }
    if let Some(e) = enums.get(name) {
        let w = e.width as i32;
        return Some((w, w.max(1)));
    }
    let layout = unmanaged.get(name)?;
    let align = layout.alignment.unwrap_or_else(|| {
        layout
            .fields
            .iter()
            .filter_map(|f| {
                wire::primitive_width(&f.ty)
                    .map(|w| w as i32)
                    .or_else(|| enums.get(&f.ty).map(|e| e.width as i32))
            })
            .max()
            .unwrap_or(4)
            .max(1)
    });
    Some((layout.payload_size, align.max(1)))
}

fn memcpy_payload_size(packed_end: i32, native_size: i32, instance_size: i32, boxed: bool) -> i32 {
    let mut payload = align4(packed_end);
    if boxed && instance_size > 16 {
        payload = payload.max(instance_size - 16);
    } else if native_size > payload {
        payload = native_size;
    }
    if payload <= 0 && native_size > 0 {
        payload = native_size;
    }
    payload
}
