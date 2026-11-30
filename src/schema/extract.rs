use crate::context::Il2CppContext;
use crate::metadata::{Metadata, TypeDefinition};
use crate::native::WrapperLookup;
use crate::schema::model::{
    MarkerSchema, MemberField, MemberProp, WrapperSchema, ORDER_NOTE, TARGET_FIELD_NOTE,
    WIRE_ORDER_SOURCE,
};
use crate::typesys::{skip_parent_name, TypeEnum, TypeSystem};
use std::collections::{HashMap, HashSet};

pub struct ExtractedSchemas {
    pub wrappers: Vec<WrapperSchema>,
    pub lookup: WrapperLookup,
}

pub fn extract_wrappers(ctx: &mut Il2CppContext<'_>) -> ExtractedSchemas {
    let mut wrappers = Vec::new();
    let mut lookup = WrapperLookup::default();

    for ti in 0..ctx.meta.type_defs.len() {
        let td = ctx.meta.type_defs[ti].clone();
        let name = ctx
            .meta
            .string(td.name_index)
            .unwrap_or_else(|_| "?".into());
        if !name.ends_with("ForMemoryPack") || name.contains("Formatter") {
            continue;
        }
        let full = ctx.meta.type_name(&td).unwrap_or_else(|_| name.clone());
        let ifaces: Vec<String> = ctx
            .meta
            .interfaces_of(&td)
            .into_iter()
            .map(|ix| ctx.ts.name_of_index(ix))
            .collect();
        let schema = build_wrapper_schema(ctx, ti, &td, &full, &ifaces);
        if let Some(tidx) = schema.target_typedef_index {
            lookup
                .wrapper_by_target_td
                .insert(tidx, schema.wrapper_type.clone());
            if let Some(tname) = schema.target_type.clone() {
                lookup.target_name_by_td.insert(tidx, tname.clone());
                lookup.target_name_by_wrapper_td.insert(ti, tname);
            }
        }
        wrappers.push(schema);
    }

    apply_inherited_wire(&mut wrappers, &ctx.ts, &ctx.instance_sizes);

    let parents: HashSet<String> = wrappers
        .iter()
        .filter_map(|w| w.parent_type.clone())
        .collect();
    for w in &wrappers {
        if !w.has_deserialize
            && w.target_type
                .as_deref()
                .is_some_and(|t| parents.contains(t))
        {
            lookup.union_base_wrapper_tds.insert(w.typedef_index);
        }
    }

    ExtractedSchemas { wrappers, lookup }
}

pub fn extract_markers(ctx: &mut Il2CppContext<'_>, lookup: &WrapperLookup) -> Vec<MarkerSchema> {
    let mut markers = Vec::new();
    for ti in 0..ctx.meta.type_defs.len() {
        let td = &ctx.meta.type_defs[ti];
        let name = ctx
            .meta
            .string(td.name_index)
            .unwrap_or_else(|_| "?".into());
        if name.ends_with("ForMemoryPack") {
            continue;
        }
        let ifaces: Vec<String> = ctx
            .meta
            .interfaces_of(td)
            .into_iter()
            .map(|ix| ctx.ts.name_of_index(ix))
            .collect();
        if !ifaces.iter().any(|i| is_serialize_marker_iface(i)) {
            continue;
        }
        let full = ctx.ts.typedef_full_name(ti as i32);
        markers.push(MarkerSchema {
            type_name: full,
            typedef_index: ti,
            assembly: ctx.td_image.get(ti).cloned().unwrap_or_default(),
            interfaces: ifaces,
            matching_wrapper: lookup.wrapper_by_target_td.get(&ti).cloned(),
            instance_field_count: ctx.ts.count_instance_fields(ti),
        });
    }
    markers
}

fn build_wrapper_schema(
    ctx: &mut Il2CppContext<'_>,
    ti: usize,
    td: &TypeDefinition,
    full: &str,
    ifaces: &[String],
) -> WrapperSchema {
    let assembly = ctx.td_image.get(ti).cloned().unwrap_or_default();
    let (target_type, target_typedef_index) =
        resolve_wrapper_target(ctx.meta, &mut ctx.ts, td, ifaces);
    let target_assembly = target_typedef_index.and_then(|i| ctx.td_image.get(i).cloned());
    let (parent_type, parent_typedef_index) = target_typedef_index
        .and_then(|tidx| parent_info(&mut ctx.ts, tidx))
        .unwrap_or((None, None));

    let props = collect_wrapper_props(ctx.meta, &mut ctx.ts, td);
    let fields = if let Some(tidx) = target_typedef_index {
        collect_target_fields(ctx, tidx)
    } else {
        Vec::new()
    };
    let orders_differ = orders_differ(&props, &fields);
    let (has_formatter, formatter_typedef, formatter_type) = find_nested_formatter(ctx.meta, td);
    let (has_deserialize, has_register_formatter) = method_flags(ctx.meta, td);

    WrapperSchema {
        wrapper_type: full.to_string(),
        typedef_index: ti,
        assembly,
        target_type,
        target_typedef_index,
        target_assembly,
        interfaces: ifaces.to_vec(),
        wire_order: props,
        members_from_wrapper_props: Vec::new(),
        members_from_target_fields: fields,
        orders_differ,
        has_formatter,
        formatter_typedef,
        formatter_type,
        has_deserialize,
        has_register_formatter,
        wire_order_source: WIRE_ORDER_SOURCE.into(),
        order_note: ORDER_NOTE.into(),
        parent_type,
        parent_typedef_index,
        wire_includes_base: false,
        native_member_count: None,
        is_union_base: false,
        union_key: None,
        memorypack_wire: None,
    }
}

fn collect_wrapper_props(
    meta: &Metadata,
    ts: &mut TypeSystem<'_>,
    td: &TypeDefinition,
) -> Vec<MemberProp> {
    let mut out = Vec::new();
    if td.property_count == 0 || td.property_index < 0 {
        return out;
    }
    let start = td.property_index as usize;
    for (local, pi) in (start..start + td.property_count as usize).enumerate() {
        let Some(p) = meta.properties.get(pi) else {
            break;
        };
        let raw = meta.string(p.name_index).unwrap_or_else(|_| "?".into());
        let Some(stripped) = strip_dunder(&raw) else {
            continue;
        };
        if stripped == "instance" {
            continue;
        }
        let ty = property_type_name(meta, ts, td, p.get, p.set);
        out.push(MemberProp {
            name: stripped,
            raw_property: raw,
            ty,
            property_index: local,
            has_getter: p.get >= 0,
            has_setter: p.set >= 0,
            collection_encoding: None,
        });
    }
    out
}

fn collect_target_fields(ctx: &mut Il2CppContext<'_>, tidx: usize) -> Vec<MemberField> {
    ctx.ts
        .instance_fields(tidx)
        .into_iter()
        .map(|f| MemberField {
            name: f.name,
            ty: f.ty,
            field_index: f.field_index,
            offset: ctx.field_offs.get(&(tidx, f.field_index)).copied(),
            is_public: f.is_public,
            note: TARGET_FIELD_NOTE.into(),
        })
        .collect()
}

pub fn orders_differ(props: &[MemberProp], fields: &[MemberField]) -> bool {
    if props.is_empty() || fields.is_empty() {
        return false;
    }
    let pn: Vec<&str> = props.iter().map(|m| m.name.as_str()).collect();
    let fnames: Vec<&str> = fields.iter().map(|m| m.name.as_str()).collect();
    if pn.len() != fnames.len() {
        return true;
    }
    let mut a = pn.clone();
    let mut b = fnames.clone();
    a.sort_unstable();
    b.sort_unstable();
    if a != b {
        return true;
    }
    pn != fnames
}

fn resolve_wrapper_target(
    meta: &Metadata,
    ts: &mut TypeSystem<'_>,
    td: &TypeDefinition,
    ifaces: &[String],
) -> (Option<String>, Option<usize>) {
    for iface_ix in meta.interfaces_of(td) {
        if let Some((tname, tidx)) = generic_wrapper_target(ts, iface_ix) {
            return (Some(tname), tidx);
        }
    }
    for iface in ifaces {
        if let Some(inner) = extract_wrapper_targ(iface) {
            let tidx = find_typedef_by_simple_name(meta, &inner);
            return (Some(inner), tidx);
        }
    }
    let leaf = meta.string(td.name_index).unwrap_or_default();
    if let Some(rest) = leaf.strip_suffix("ForMemoryPack") {
        if let Some(simple) = rest.rsplit('_').next() {
            if !simple.is_empty() {
                let tidx = find_typedef_by_simple_name(meta, simple);
                return (Some(simple.to_string()), tidx);
            }
        }
    }
    (None, None)
}

fn generic_wrapper_target(
    ts: &mut TypeSystem<'_>,
    iface_type_index: i32,
) -> Option<(String, Option<usize>)> {
    let t = ts.type_at_index(iface_type_index).ok()?;
    if TypeEnum::from_u8(t.type_enum()) != TypeEnum::GenericInst {
        return None;
    }
    let info = ts.read_generic_class(t.data, 16).ok()?;
    let base_leaf = match TypeEnum::from_u8(info.base_type.type_enum()) {
        TypeEnum::Class | TypeEnum::ValueType | TypeEnum::TypeIndex => {
            let idx = info.base_type.klass_index();
            ts.meta
                .type_defs
                .get(idx as usize)
                .and_then(|td| ts.meta.string(td.name_index).ok())
                .unwrap_or_else(|| format!("/*td:{idx}*/"))
        }
        _ => return None,
    };
    if !base_leaf.starts_with("IMemoryPackDeSerializeWrapper") {
        return None;
    }
    let arg0_va = info.arg_type_vas?.first().copied().flatten()?;
    let arg0 = ts.read_type_at_va(arg0_va).ok()?;
    let tidx = ts.typedef_index_of_type(arg0).map(|i| i as usize);
    let tname = ts.name_of_type(arg0, 0).ok()?;
    Some((tname, tidx))
}

fn find_nested_formatter(
    meta: &Metadata,
    td: &TypeDefinition,
) -> (bool, Option<usize>, Option<String>) {
    for child in meta.nested_children(td) {
        let ctd = &meta.type_defs[child];
        let cname = meta.string(ctd.name_index).unwrap_or_default();
        if cname.contains("Formatter") {
            let full = meta.type_name(ctd).unwrap_or(cname);
            return (true, Some(child), Some(full));
        }
    }
    (false, None, None)
}

fn method_flags(meta: &Metadata, td: &TypeDefinition) -> (bool, bool) {
    let mut has_deser = false;
    let mut has_reg = false;
    if td.method_count == 0 || td.method_index < 0 {
        return (false, false);
    }
    let start = td.method_index as usize;
    for mi in start..start + td.method_count as usize {
        let Some(m) = meta.methods.get(mi) else {
            break;
        };
        let n = meta.string(m.name_index).unwrap_or_default();
        if n == "Deserialize" {
            has_deser = true;
        }
        if n == "RegisterFormatter" {
            has_reg = true;
        }
    }
    (has_deser, has_reg)
}

fn strip_dunder(raw: &str) -> Option<String> {
    let s = raw.strip_prefix("__")?.strip_suffix("__")?;
    (!s.is_empty()).then(|| s.to_string())
}

fn is_serialize_marker_iface(name: &str) -> bool {
    let leaf = name.rsplit('.').next().unwrap_or(name);
    leaf == "IMemoryPackSerialize" || leaf.starts_with("IMemoryPackSerialize`")
}

fn extract_wrapper_targ(iface: &str) -> Option<String> {
    let leaf = iface.rsplit('.').next().unwrap_or(iface);
    if !leaf.starts_with("IMemoryPackDeSerializeWrapper") {
        return None;
    }
    let open = leaf.find('<')?;
    let close = leaf.rfind('>')?;
    (close > open + 1).then(|| leaf[open + 1..close].to_string())
}

fn find_typedef_by_simple_name(meta: &Metadata, simple: &str) -> Option<usize> {
    for (i, td) in meta.type_defs.iter().enumerate() {
        let Ok(n) = meta.string(td.name_index) else {
            continue;
        };
        if n == simple && !n.ends_with("ForMemoryPack") && !n.contains("Formatter") {
            return Some(i);
        }
    }
    None
}

fn parent_info(
    ts: &mut TypeSystem<'_>,
    target_td: usize,
) -> Option<(Option<String>, Option<usize>)> {
    let parent_index = ts.meta.type_defs.get(target_td)?.parent_index;
    if parent_index < 0 {
        return None;
    }
    let name = ts.name_of_index(parent_index);
    if skip_parent_name(&name) || name.contains("/*") {
        return None;
    }
    let parent_td = ts.typedef_index_of(parent_index).map(|i| i as usize);
    Some((Some(name), parent_td))
}

fn apply_inherited_wire(
    wrappers: &mut [WrapperSchema],
    ts: &TypeSystem<'_>,
    instance_size: &[i32],
) {
    let by_target: HashMap<usize, usize> = wrappers
        .iter()
        .enumerate()
        .filter_map(|(i, w)| w.target_typedef_index.map(|t| (t, i)))
        .collect();
    let mut by_name: HashMap<String, usize> = HashMap::new();
    let mut name_ambiguous = HashSet::new();
    for (i, w) in wrappers.iter().enumerate() {
        let Some(name) = w.target_type.as_ref() else {
            continue;
        };
        if name_ambiguous.contains(name) {
            continue;
        }
        if by_name.insert(name.clone(), i).is_some() {
            by_name.remove(name);
            name_ambiguous.insert(name.clone());
        }
    }
    // Closed generic parents (BlackboardInt → ParamBase<int,int>) and
    // NodeBase under an overlapping ActionBase must settle in parent-first
    // order. Repeat until the wires stop growing.
    for _ in 0..8 {
        let wires: Vec<Vec<MemberProp>> = wrappers.iter().map(|w| w.wire_order.clone()).collect();
        let mut changed = false;
        for i in 0..wrappers.len() {
            let Some(tidx) = wrappers[i].target_typedef_index else {
                continue;
            };
            let min_off = wrappers[i]
                .members_from_target_fields
                .iter()
                .filter_map(|f| f.offset)
                .min();
            let chain = base_chain(ts, instance_size, tidx, min_off);
            let mut merged = Vec::new();
            let mut seen = HashSet::new();
            for base_td in chain {
                let Some(&wi) = by_target.get(&base_td) else {
                    continue;
                };
                for m in &wires[wi] {
                    if seen.insert(m.name.clone()) {
                        merged.push(m.clone());
                    }
                }
            }
            if let Some(pname) = wrappers[i].parent_type.as_ref() {
                if let Some(&wi) = by_name.get(pname) {
                    for m in &wires[wi] {
                        if seen.insert(m.name.clone()) {
                            merged.push(m.clone());
                        }
                    }
                }
            }
            for m in &wires[i] {
                if seen.insert(m.name.clone()) {
                    merged.push(m.clone());
                }
            }
            if merged.len() > wrappers[i].wire_order.len() {
                wrappers[i].wire_includes_base = true;
                wrappers[i].wire_order = merged;
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }
}

fn base_chain(
    ts: &TypeSystem<'_>,
    instance_size: &[i32],
    target_td: usize,
    derived_min_offset: Option<i32>,
) -> Vec<usize> {
    let mut chain = Vec::new();
    let mut current = target_td as i32;
    for _ in 0..8 {
        let Some(parent) = ts.next_parent_typedef(current) else {
            break;
        };
        let name = ts.typedef_full_name(parent);
        if skip_parent_name(&name) {
            break;
        }
        let parent_size = instance_size.get(parent as usize).copied().unwrap_or(0);
        if let Some(min_off) = derived_min_offset {
            if min_off < parent_size && min_off > 0 {
                // Own fields sit inside this parent's instance (ActionBase
                // runtime fields after NodeBase). Skip it, keep walking to
                // ancestors that still fit — NodeBase at size 96 with min 96.
                current = parent;
                continue;
            }
        }
        chain.push(parent as usize);
        current = parent;
    }
    chain.reverse();
    chain
}

fn method_ref(td: &TypeDefinition, idx: i32) -> i32 {
    if idx < 0 {
        return idx;
    }
    if (idx as u32) < td.method_count as u32 && td.method_index >= 0 {
        td.method_index.saturating_add(idx)
    } else {
        idx
    }
}

fn property_type_name(
    meta: &Metadata,
    ts: &mut TypeSystem<'_>,
    td: &TypeDefinition,
    get: i32,
    set: i32,
) -> String {
    let get = method_ref(td, get);
    let set = method_ref(td, set);
    if get >= 0 {
        if let Some(m) = meta.methods.get(get as usize) {
            return ts.name_of_index(m.return_type);
        }
    }
    if set >= 0 {
        if let Some(m) = meta.methods.get(set as usize) {
            if m.parameter_count > 0 && m.parameter_start >= 0 {
                let pidx = m.parameter_start as usize;
                if let Some(p) = meta.parameters.get(pidx) {
                    return ts.name_of_index(p.type_index);
                }
            }
        }
    }
    "object".into()
}
