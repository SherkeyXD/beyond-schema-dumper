use crate::layout::{UnmanagedLayout, UnmanagedStatus};
use crate::native::{self, MemorypackMember};
use crate::schema::model::{MemberProp, WrapperSchema};
use crate::wire::{self, type_leaf, CollectionEncoding};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

pub fn apply_native_facts(
    unmanaged: &mut BTreeMap<String, UnmanagedLayout>,
    wrappers: &mut [WrapperSchema],
    native: &native::NativeFacts,
) {
    apply_native_member_counts(wrappers, &native.member_counts);
    apply_collection_encodings(unmanaged, wrappers, native);
    apply_optional_encodings(unmanaged, wrappers, native);
    apply_memorypack_value_encodings(wrappers, &native.memorypack_wires);
    apply_nested_formatter_encodings(unmanaged, wrappers, &native.nested_formatters);
    mark_union_bases(wrappers);
    apply_union_keys(wrappers, &native.unions);
    for w in wrappers {
        w.members_from_wrapper_props = w.wire_order.clone();
    }
}

struct LeafFactIndex<'a, T> {
    exact: &'a BTreeMap<String, BTreeSet<T>>,
    by_leaf: HashMap<&'a str, Vec<&'a BTreeSet<T>>>,
}

impl<'a, T: Clone + Ord> LeafFactIndex<'a, T> {
    fn new(facts: &'a BTreeMap<String, BTreeSet<T>>) -> Self {
        let mut by_leaf: HashMap<&'a str, Vec<&'a BTreeSet<T>>> = HashMap::new();
        for (name, vals) in facts {
            by_leaf.entry(type_leaf(name)).or_default().push(vals);
        }
        Self {
            exact: facts,
            by_leaf,
        }
    }

    fn collect_for(&self, w: &WrapperSchema) -> BTreeSet<T> {
        let mut out = BTreeSet::new();
        if let Some(s) = self.exact.get(&w.wrapper_type) {
            out.extend(s.iter().cloned());
        }
        if let Some(fmt) = &w.formatter_type {
            if let Some(s) = self.exact.get(fmt) {
                out.extend(s.iter().cloned());
            }
        }
        let wrapper_leaf = type_leaf(&w.wrapper_type);
        if let Some(groups) = self.by_leaf.get(wrapper_leaf) {
            for vals in groups {
                out.extend(vals.iter().cloned());
            }
        }
        if let Some(fmt) = w.formatter_type.as_deref() {
            let fmt_leaf = type_leaf(fmt);
            if fmt_leaf != wrapper_leaf {
                if let Some(groups) = self.by_leaf.get(fmt_leaf) {
                    for vals in groups {
                        out.extend(vals.iter().cloned());
                    }
                }
            }
        }
        out
    }
}

fn apply_native_member_counts(wrappers: &mut [WrapperSchema], counts: &BTreeMap<String, i32>) {
    for w in wrappers {
        let n = w
            .formatter_type
            .as_ref()
            .and_then(|fmt| counts.get(fmt))
            .or_else(|| counts.get(&w.wrapper_type));
        if let Some(&n) = n {
            w.native_member_count = Some(n);
        }
    }
}

fn apply_collection_encodings(
    unmanaged: &mut BTreeMap<String, UnmanagedLayout>,
    wrappers: &mut [WrapperSchema],
    native: &native::NativeFacts,
) {
    let strides_idx = LeafFactIndex::new(&native.array_strides);
    let unm_elems_idx = LeafFactIndex::new(&native.unmanaged_array_elems);
    let non_memcpy_idx = LeafFactIndex::new(&native.non_memcpy_collections);
    let fmt_elems_idx = LeafFactIndex::new(&native.formatter_collection_elems);
    let nested_fmt_idx = LeafFactIndex::new(&native.nested_formatters);
    let wrapper_targets: HashSet<String> = wrappers
        .iter()
        .filter(|w| w.has_deserialize)
        .filter_map(|w| w.target_type.clone())
        .collect();

    let mut memcpy_sites: BTreeMap<String, usize> = BTreeMap::new();
    let mut fmt_sites: BTreeMap<String, usize> = BTreeMap::new();
    let mut array_sites: BTreeMap<String, usize> = BTreeMap::new();
    let mut nested_fmt_elems: HashSet<String> = HashSet::new();
    for w in wrappers.iter_mut() {
        let strides = strides_idx.collect_for(w);
        let unm_elems = unm_elems_idx.collect_for(w);
        let non_memcpy = non_memcpy_idx.collect_for(w);
        let fmt_elems = fmt_elems_idx.collect_for(w);
        let nested_fmts = nested_fmt_idx.collect_for(w);
        for member in &mut w.wire_order {
            if let Some(elem) = wire::collection_elem(&member.ty) {
                if let Some(payload) = unmanaged.get(&elem).map(|l| l.payload_size) {
                    *array_sites.entry(elem.clone()).or_insert(0) += 1;
                    let ty_trimmed = member.ty.trim();
                    let has_formatter_evidence = non_memcpy.contains(ty_trimmed)
                        || non_memcpy.contains(&elem)
                        || fmt_elems.contains(&elem)
                        || nested_fmts.contains(&elem);
                    if has_formatter_evidence {
                        if wrapper_targets.contains(&elem) {
                            member.collection_encoding = Some(CollectionEncoding::Formatter);
                            *fmt_sites.entry(elem).or_insert(0) += 1;
                        }
                        continue;
                    }
                    let is_raw_array = ty_trimmed.ends_with("[]");
                    if is_raw_array && (unm_elems.contains(&elem) || strides.contains(&payload)) {
                        member.collection_encoding = Some(CollectionEncoding::Memcpy);
                        *memcpy_sites.entry(elem).or_insert(0) += 1;
                    }
                    continue;
                }
            }
            if let wire::WireKind::Dictionary { key, value } = wire::classify(&member.ty) {
                if unmanaged.contains_key(&value)
                    && wrapper_targets.contains(&value)
                    && native.dict_formatter_pairs.contains(&(key, value))
                {
                    member.collection_encoding = Some(CollectionEncoding::Formatter);
                    continue;
                }
            }
            let mut nested_elems = Vec::new();
            collect_nested_collection_elems(&member.ty, &mut nested_elems);
            for elem in nested_elems {
                if unmanaged.contains_key(&elem)
                    && (fmt_elems.contains(&elem)
                        || nested_fmts.contains(&elem)
                        || non_memcpy.contains(&elem))
                {
                    nested_fmt_elems.insert(elem);
                }
            }
        }
    }
    // Type-level encoding applies uniformly when every collection site agrees:
    // - all direct sites use Memcpy (and no Formatter evidence contradicts it) -> Memcpy
    // - 0 Memcpy sites and native Formatter evidence exists (direct, nested, or generic) -> Formatter
    for (elem, total) in array_sites {
        let n_memcpy = memcpy_sites.get(&elem).copied().unwrap_or(0);
        let n_fmt = fmt_sites.get(&elem).copied().unwrap_or(0);
        let generic_fmt = native.generic_formatter_elems.contains(&elem);
        let generic_memcpy = native.generic_memcpy_elems.contains(&elem);
        if n_memcpy > 0
            && n_memcpy == total
            && n_fmt == 0
            && !generic_fmt
            && !nested_fmt_elems.contains(&elem)
        {
            if let Some(layout) = unmanaged.get_mut(&elem) {
                layout.collection_encoding = Some(CollectionEncoding::Memcpy);
            }
        } else if n_memcpy == 0
            && !generic_memcpy
            && (n_fmt > 0 || generic_fmt || nested_fmt_elems.contains(&elem))
            && wrapper_targets.contains(&elem)
        {
            if let Some(layout) = unmanaged.get_mut(&elem) {
                layout.collection_encoding = Some(CollectionEncoding::Formatter);
            }
        }
    }
    for elem in native
        .generic_formatter_elems
        .iter()
        .chain(nested_fmt_elems.iter())
    {
        if !memcpy_sites.contains_key(elem)
            && !native.generic_memcpy_elems.contains(elem)
            && wrapper_targets.contains(elem)
        {
            if let Some(layout) = unmanaged.get_mut(elem) {
                layout
                    .collection_encoding
                    .get_or_insert(CollectionEncoding::Formatter);
            }
        }
    }
}

fn collect_nested_collection_elems(ty: &str, out: &mut Vec<String>) {
    match wire::classify(ty) {
        wire::WireKind::Dictionary { key, value } => {
            if let Some(e) = wire::collection_elem(&key) {
                out.push(e);
            } else {
                collect_nested_collection_elems(&key, out);
            }
            if let Some(e) = wire::collection_elem(&value) {
                out.push(e);
            } else {
                collect_nested_collection_elems(&value, out);
            }
        }
        wire::WireKind::List { elem } | wire::WireKind::Nullable { inner: elem } => {
            if let Some(e) = wire::collection_elem(&elem) {
                out.push(e);
            } else {
                collect_nested_collection_elems(&elem, out);
            }
        }
        _ => {}
    }
}

/// Nested `Beyond.Optional<T>` of an unmanaged T is `ReadUnmanaged` of
/// `sizeof(Optional<T>)` when recovered via `ReadUnmanaged<T>` MethodSpec or
/// when this wrapper's Deserialize inlines that many `Advance` copies.
fn apply_optional_encodings(
    unmanaged: &BTreeMap<String, UnmanagedLayout>,
    wrappers: &mut [WrapperSchema],
    native: &native::NativeFacts,
) {
    let read_unm_idx = LeafFactIndex::new(&native.read_unmanaged_types);
    let non_memcpy_idx = LeafFactIndex::new(&native.non_memcpy_collections);

    for w in wrappers.iter_mut() {
        let read_unm = read_unm_idx.collect_for(w);
        let non_memcpy = non_memcpy_idx.collect_for(w);
        let counts = native.struct_memcpy.get(&w.wrapper_type).or_else(|| {
            w.formatter_type
                .as_ref()
                .and_then(|fmt| native.struct_memcpy.get(fmt))
        });
        if read_unm.is_empty() && counts.is_none_or(|c| c.is_empty()) {
            continue;
        }
        let mut mark_indices: Vec<usize> = Vec::new();
        let mut opt_by_payload: BTreeMap<i32, Vec<usize>> = BTreeMap::new();
        for (i, member) in w.wire_order.iter().enumerate() {
            let Some(inner) = wire::optional_inner(&member.ty) else {
                continue;
            };
            let canonical = format!("Beyond.Optional`1<{inner}>");
            let Some(layout) = unmanaged
                .get(&member.ty)
                .or_else(|| unmanaged.get(&canonical))
            else {
                continue;
            };
            if layout.status != UnmanagedStatus::Il2cppOptionalUnmanaged {
                continue;
            }
            let ty_trimmed = member.ty.trim();
            if non_memcpy.contains(ty_trimmed) {
                continue;
            }
            if read_unm.contains(ty_trimmed) || read_unm.contains(&canonical) {
                mark_indices.push(i);
            } else {
                opt_by_payload
                    .entry(layout.payload_size)
                    .or_default()
                    .push(i);
            }
        }
        if let Some(counts) = counts {
            for (payload, idxs) in opt_by_payload {
                let n_copy = counts.get(&payload).copied().unwrap_or(0);
                if n_copy == idxs.len() && !idxs.is_empty() {
                    mark_indices.extend(idxs);
                }
            }
        }
        for i in mark_indices {
            w.wire_order[i].collection_encoding = Some(CollectionEncoding::Memcpy);
        }
    }
}

/// Mark unmanaged scalar fields as `collection_encoding = "formatter"` when
/// the parent wrapper's `.pdata`-bounded `Deserialize` actually calls that
/// type's `*ForMemoryPack.Deserialize` directly (object-header formatter path).
fn apply_nested_formatter_encodings(
    unmanaged: &BTreeMap<String, UnmanagedLayout>,
    wrappers: &mut [WrapperSchema],
    nested_formatters: &BTreeMap<String, BTreeSet<String>>,
) {
    if nested_formatters.is_empty() {
        return;
    }
    let idx = LeafFactIndex::new(nested_formatters);
    for w in wrappers {
        let called = idx.collect_for(w);
        if called.is_empty() {
            continue;
        }
        for m in &mut w.wire_order {
            if wire::collection_elem(&m.ty).is_some()
                || m.ty.starts_with("System.Nullable")
                || m.ty.starts_with("Beyond.Optional")
            {
                continue;
            }
            if unmanaged.contains_key(&m.ty) && called.contains(&m.ty) {
                m.collection_encoding = Some(CollectionEncoding::Formatter);
            }
        }
    }
}

fn apply_memorypack_value_encodings(
    wrappers: &mut [WrapperSchema],
    wires: &BTreeMap<String, Vec<MemorypackMember>>,
) {
    if wires.is_empty() {
        return;
    }
    for w in wrappers {
        let Some(tgt) = w.target_type.as_deref() else {
            continue;
        };
        let Some(members) = wires.get(tgt) else {
            continue;
        };
        let mut marked = false;
        for m in &mut w.wire_order {
            if m.ty == tgt {
                m.collection_encoding = Some(CollectionEncoding::Memorypack);
                marked = true;
            }
        }
        if !marked {
            continue;
        }
        w.memorypack_wire = Some(
            members
                .iter()
                .enumerate()
                .map(|(i, m)| MemberProp {
                    name: m.name.clone(),
                    raw_property: format!("memorypack:{i}"),
                    ty: m.ty.clone(),
                    property_index: i,
                    has_getter: false,
                    has_setter: true,
                    collection_encoding: m.collection_encoding,
                })
                .collect(),
        );
    }
}

fn mark_union_bases(wrappers: &mut [WrapperSchema]) {
    let parents: HashSet<String> = wrappers
        .iter()
        .filter_map(|w| w.parent_type.clone())
        .collect();
    for w in wrappers {
        if w.has_deserialize {
            continue;
        }
        if let Some(target) = &w.target_type {
            if parents.contains(target) {
                w.is_union_base = true;
            }
        }
    }
}

fn apply_union_keys(wrappers: &mut [WrapperSchema], unions: &[native::UnionTable]) {
    if unions.is_empty() {
        return;
    }
    let mut by_key: HashMap<&str, &str> = HashMap::new();
    for u in unions {
        by_key.insert(u.static_type.as_str(), u.static_type.as_str());
        if !u.wrapper_type.is_empty() {
            by_key
                .entry(u.wrapper_type.as_str())
                .or_insert(u.static_type.as_str());
        }
    }
    for w in wrappers {
        let key = w
            .target_type
            .as_deref()
            .and_then(|t| by_key.get(t).copied())
            .or_else(|| by_key.get(w.wrapper_type.as_str()).copied());
        if let Some(k) = key {
            w.union_key = Some(k.to_string());
        }
    }
}
