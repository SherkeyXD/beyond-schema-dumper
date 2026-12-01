use crate::codegen::{CodeMap, MethodVa};
use crate::context::Il2CppContext;
use crate::native::disasm::{decode_slice, follow_jmps, near_branch_target, PdataIndex};
use crate::native::typeinfo::decode_methodspec;
use crate::schema::{MarkerSchema, WrapperSchema};
use crate::typesys::TypeEnum;
use crate::wire;
use iced_x86::FlowControl;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RootRules {
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub exact_paths: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub path_patterns: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub dir_prefixes: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub basenames: BTreeMap<String, String>,
}

impl RootRules {
    pub fn is_empty(&self) -> bool {
        self.exact_paths.is_empty()
            && self.path_patterns.is_empty()
            && self.dir_prefixes.is_empty()
            && self.basenames.is_empty()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum PathKind {
    ExactPath(String),
    PathPattern(String),
    DirPrefix(String),
    Basename(String),
    BareStem(String),
}

enum FnEvent {
    Path {
        va: u64,
        candidates: Vec<PathKind>,
    },
    Type {
        va: u64,
        target: String,
        from_methodspec: bool,
    },
}

const SKIP_EXTENSIONS: &[&str] = &[
    ".ab",
    ".prefab",
    ".mat",
    ".png",
    ".jpg",
    ".jpeg",
    ".tga",
    ".psd",
    ".wav",
    ".ogg",
    ".mp3",
    ".mp4",
    ".bnk",
    ".pck",
    ".usm",
    ".lua",
    ".bytes",
    ".asset",
    ".txt",
    ".xml",
    ".csv",
    ".shader",
    ".fbx",
    ".anim",
    ".controller",
    ".dll",
    ".so",
    ".exe",
    ".bin",
    ".hgmmap",
    ".byte",
    ".ttf",
    ".otf",
    ".exr",
    ".cubemap",
    ".rendertexture",
    ".unity",
    ".scene",
];

const STEM_SUFFIXES: &[&str] = &[
    "Table",
    "Config",
    "Data",
    "Json",
    "Info",
    "Map",
    "Graph",
    "Setting",
    "Settings",
    "Preset",
    "Template",
    "Asset",
    "GraphData",
    "Container",
    "Collection",
    "Group",
    "Pack",
    "Bundle",
    "Def",
    "Desc",
    "Meta",
    "Index",
];

struct RootTargetLookup<'a> {
    concrete_targets: &'a HashSet<String>,
    marker_targets: &'a HashSet<String>,
    td_to_target: &'a HashMap<usize, String>,
    wrapper_name_to_target: &'a HashMap<String, String>,
}

/// Extract native `JsonData` path -> root type mappings by scanning executable
/// sections for RIP-relative IL2CPP metadata usage loads (`usage == 5` StringLiteral,
/// `usage == 1` TypeInfo, `usage == 2` Il2CppType, `usage == 3` MethodInfo,
/// `usage == 6` MethodSpec) and direct `call` targets within `.pdata` functions.
pub fn extract_root_rules(
    ctx: &mut Il2CppContext<'_>,
    pdata: &PdataIndex,
    code: Option<&CodeMap>,
    wrappers: &[WrapperSchema],
    markers: &[MarkerSchema],
    method_owner_td: &[usize],
) -> RootRules {
    let string_literals = ctx.meta.load_string_literals();
    if string_literals.is_empty() || !ctx.pe.has_executable_sections() {
        return RootRules::default();
    }

    let concrete_targets: HashSet<String> = wrappers
        .iter()
        .filter(|w| w.has_deserialize)
        .filter_map(|w| w.target_type.clone())
        .collect();
    if concrete_targets.is_empty() {
        return RootRules::default();
    }

    let marker_targets: HashSet<String> = markers.iter().map(|m| m.type_name.clone()).collect();
    let mut td_to_target: HashMap<usize, String> = HashMap::new();
    let mut wrapper_name_to_target: HashMap<String, String> = HashMap::new();
    for w in wrappers {
        if !w.has_deserialize {
            continue;
        }
        let Some(tgt) = w.target_type.as_ref() else {
            continue;
        };
        td_to_target.insert(w.typedef_index, tgt.clone());
        wrapper_name_to_target.insert(w.wrapper_type.clone(), tgt.clone());
        if let Some(tid) = w.target_typedef_index {
            td_to_target.insert(tid, tgt.clone());
        }
        if let Some(fid) = w.formatter_typedef {
            td_to_target.insert(fid, tgt.clone());
        }
    }

    let lookup = RootTargetLookup {
        concrete_targets: &concrete_targets,
        marker_targets: &marker_targets,
        td_to_target: &td_to_target,
        wrapper_name_to_target: &wrapper_name_to_target,
    };

    let mut string_cache: HashMap<u64, Option<Vec<PathKind>>> = HashMap::new();
    let mut type_cache: HashMap<u64, Option<String>> = HashMap::new();
    let mut methodspec_cache: HashMap<u64, Option<String>> = HashMap::new();
    let mut fn_events: HashMap<u64, Vec<FnEvent>> = HashMap::new();

    let exec_sections: Vec<(u32, usize, usize)> = ctx
        .pe
        .sections
        .iter()
        .filter(|s| (s.name == ".text" || s.name == "il2cpp") && s.raw_size > 0)
        .map(|s| {
            let start = s.raw_ptr as usize;
            let end = (start + s.raw_size as usize).min(ctx.pe.data.len());
            (s.virtual_address, start, end)
        })
        .collect();

    for (sec_rva, raw_start, raw_end) in exec_sections {
        if raw_end < raw_start + 7 {
            continue;
        }
        let mut off = raw_start;
        while off + 7 <= raw_end {
            let b0 = ctx.pe.data[off];
            if (b0 == 0x48 || b0 == 0x4C)
                && ctx.pe.data[off + 1] == 0x8B
                && (ctx.pe.data[off + 2] & 0xC7) == 0x05
            {
                let disp = i32::from_le_bytes(ctx.pe.data[off + 3..off + 7].try_into().unwrap());
                let instr_va = ctx.pe.image_base + sec_rva as u64 + (off - raw_start) as u64;
                let slot_va = instr_va.wrapping_add(7).wrapping_add(disp as i64 as u64);
                if let Some(enc) = ctx.pe.read_u64_va(slot_va) {
                    if enc & 1 != 0 {
                        let usage = ((enc >> 29) & 7) as u32;
                        let idx = ((enc >> 1) & 0x0FFF_FFFF) as usize;
                        match usage {
                            5 => {
                                let cands = string_cache.entry(slot_va).or_insert_with(|| {
                                    string_literals
                                        .get(idx)
                                        .and_then(|s| classify_path_literal(s))
                                });
                                if let Some(cands) = cands {
                                    if let Some(f) = pdata.bounds(ctx.pe, instr_va) {
                                        fn_events.entry(f.begin_va).or_default().push(
                                            FnEvent::Path {
                                                va: instr_va,
                                                candidates: cands.clone(),
                                            },
                                        );
                                    }
                                }
                            }
                            1 | 2 => {
                                let target = type_cache.entry(slot_va).or_insert_with(|| {
                                    resolve_type_index_root(ctx, idx as i32, &lookup)
                                });
                                if let Some(target) = target {
                                    if let Some(f) = pdata.bounds(ctx.pe, instr_va) {
                                        fn_events.entry(f.begin_va).or_default().push(
                                            FnEvent::Type {
                                                va: instr_va,
                                                target: target.clone(),
                                                from_methodspec: false,
                                            },
                                        );
                                    }
                                }
                            }
                            3 => {
                                let target = type_cache.entry(slot_va).or_insert_with(|| {
                                    method_owner_td
                                        .get(idx)
                                        .and_then(|td| td_to_target.get(td).cloned())
                                });
                                if let Some(target) = target {
                                    if let Some(f) = pdata.bounds(ctx.pe, instr_va) {
                                        fn_events.entry(f.begin_va).or_default().push(
                                            FnEvent::Type {
                                                va: instr_va,
                                                target: target.clone(),
                                                from_methodspec: false,
                                            },
                                        );
                                    }
                                }
                            }
                            6 => {
                                let target = methodspec_cache.entry(slot_va).or_insert_with(|| {
                                    resolve_methodspec_root(ctx, slot_va, method_owner_td, &lookup)
                                });
                                if let Some(target) = target {
                                    if let Some(f) = pdata.bounds(ctx.pe, instr_va) {
                                        fn_events.entry(f.begin_va).or_default().push(
                                            FnEvent::Type {
                                                va: instr_va,
                                                target: target.clone(),
                                                from_methodspec: true,
                                            },
                                        );
                                    }
                                }
                            }
                            _ => {}
                        }
                    }
                }
                off += 7;
                continue;
            }
            off += 1;
        }
    }

    // Build per-function unique type summaries + method owning targets so functions
    // that pass path literals to a helper or own their own loader inherit type evidence.
    let fn_unique_types = summarize_function_types(&fn_events, &marker_targets);
    let mut method_owner_by_va: HashMap<u64, &MethodVa> = HashMap::new();
    if let Some(code_map) = code {
        for m in &code_map.methods {
            method_owner_by_va.insert(m.va, m);
        }
    }

    // Enrich functions that contain path literals using their direct `call` targets
    // and their own declaring type when no explicit TypeInfo/MethodSpec is present.
    let path_fn_vas: Vec<u64> = fn_events
        .iter()
        .filter(|(_, evs)| evs.iter().any(|ev| matches!(ev, FnEvent::Path { .. })))
        .map(|(&va, _)| va)
        .collect();
    for fva in path_fn_vas {
        if let Some(m) = method_owner_by_va.get(&fva) {
            if let Some(own_target) = td_to_target.get(&m.typedef_index) {
                if !fn_unique_types.contains_key(&fva) {
                    if let Some(evs) = fn_events.get_mut(&fva) {
                        evs.push(FnEvent::Type {
                            va: fva,
                            target: own_target.clone(),
                            from_methodspec: false,
                        });
                    }
                }
            }
        }
        let Some(bounds) = pdata.bounds(ctx.pe, fva) else {
            continue;
        };
        let len = (bounds.end_va - bounds.begin_va).min(64 * 1024) as usize;
        let Some(bytes) = ctx.pe.slice_va(bounds.begin_va, len) else {
            continue;
        };
        let instrs = decode_slice(bounds.begin_va, bytes);
        let mut call_events = Vec::new();
        for ins in &instrs {
            if !matches!(ins.flow_control(), FlowControl::Call) {
                continue;
            }
            let Some(raw_callee) = near_branch_target(ins) else {
                continue;
            };
            let callee = follow_jmps(ctx.pe, raw_callee, 4);
            let callee_target = fn_unique_types
                .get(&callee)
                .or_else(|| fn_unique_types.get(&raw_callee))
                .cloned()
                .or_else(|| {
                    method_owner_by_va
                        .get(&callee)
                        .or_else(|| method_owner_by_va.get(&raw_callee))
                        .and_then(|cm| td_to_target.get(&cm.typedef_index))
                        .cloned()
                });
            if let Some(target) = callee_target {
                call_events.push(FnEvent::Type {
                    va: ins.ip(),
                    target,
                    from_methodspec: false,
                });
            }
        }
        if !call_events.is_empty() {
            if let Some(evs) = fn_events.get_mut(&fva) {
                evs.extend(call_events);
            }
        }
    }

    // Tally votes `(PathKind -> target_type -> score)`.
    let mut votes: HashMap<PathKind, HashMap<String, u32>> = HashMap::new();
    for mut events in fn_events.into_values() {
        tally_function_votes(&mut events, &marker_targets, &mut votes);
    }

    finalize_root_rules(votes, &marker_targets)
}

fn summarize_function_types(
    fn_events: &HashMap<u64, Vec<FnEvent>>,
    marker_targets: &HashSet<String>,
) -> HashMap<u64, String> {
    let mut out = HashMap::new();
    for (&va, events) in fn_events {
        let mut distinct: HashSet<&str> = HashSet::new();
        for ev in events {
            if let FnEvent::Type { target, .. } = ev {
                distinct.insert(target.as_str());
            }
        }
        if distinct.len() == 1 {
            out.insert(va, distinct.into_iter().next().unwrap().to_string());
        } else if distinct.len() > 1 {
            let markers: Vec<&str> = distinct
                .into_iter()
                .filter(|t| marker_targets.contains(*t))
                .collect();
            if markers.len() == 1 {
                out.insert(va, markers[0].to_string());
            }
        }
    }
    out
}

fn tally_function_votes(
    events: &mut [FnEvent],
    marker_targets: &HashSet<String>,
    votes: &mut HashMap<PathKind, HashMap<String, u32>>,
) {
    let mut distinct_types: HashSet<&str> = HashSet::new();
    let mut has_path = false;
    for ev in events.iter() {
        match ev {
            FnEvent::Path { .. } => has_path = true,
            FnEvent::Type { target, .. } => {
                distinct_types.insert(target.as_str());
            }
        }
    }
    if !has_path || distinct_types.is_empty() {
        return;
    }

    let unique_fn_target = if distinct_types.len() == 1 {
        Some(distinct_types.iter().next().copied().unwrap().to_string())
    } else {
        let mut marker_iter = distinct_types
            .iter()
            .copied()
            .filter(|t| marker_targets.contains(*t));
        match (marker_iter.next(), marker_iter.next()) {
            (Some(only), None) => Some(only.to_string()),
            _ => None,
        }
    };
    drop(distinct_types);

    events.sort_by_key(|ev| match ev {
        FnEvent::Path { va, .. } | FnEvent::Type { va, .. } => *va,
    });

    for (i, ev) in events.iter().enumerate() {
        let FnEvent::Path {
            va: pva,
            candidates,
        } = ev
        else {
            continue;
        };

        // Bound search by adjacent distinct Path VAs so sequential table
        // registrations inside a single Init function do not cross-contaminate.
        let prev_path_va = events[..i]
            .iter()
            .rev()
            .find_map(|e| match e {
                FnEvent::Path {
                    va,
                    candidates: other_cands,
                } if other_cands != candidates => Some(*va),
                _ => None,
            })
            .unwrap_or(0);
        let next_path_va = events[i + 1..]
            .iter()
            .find_map(|e| match e {
                FnEvent::Path {
                    va,
                    candidates: other_cands,
                } if other_cands != candidates => Some(*va),
                _ => None,
            })
            .unwrap_or(u64::MAX);

        let tight_lo = pva.saturating_sub(48).max(prev_path_va.saturating_add(1));
        let tight_hi = pva.saturating_add(160).min(next_path_va);

        let mut chosen = pick_window_target(events, *pva, tight_lo, tight_hi, marker_targets);
        if chosen.is_none() {
            let wide_lo = pva.saturating_sub(64);
            let wide_hi = pva.saturating_add(192);
            chosen = pick_window_target(events, *pva, wide_lo, wide_hi, marker_targets);
        }
        if chosen.is_none() {
            chosen = unique_fn_target.as_ref().map(|t| (t.clone(), 2));
        }

        let Some((target, base_weight)) = chosen else {
            continue;
        };
        let weight = base_weight + u32::from(marker_targets.contains(&target)) * 2;
        for cand in candidates {
            match cand {
                PathKind::BareStem(stem) => {
                    if target_mentions_token(&target, stem) {
                        for expanded in [
                            PathKind::Basename(stem.clone()),
                            PathKind::DirPrefix(stem.clone()),
                        ] {
                            *votes
                                .entry(expanded)
                                .or_default()
                                .entry(target.clone())
                                .or_insert(0) += weight;
                        }
                    }
                }
                other => {
                    *votes
                        .entry(other.clone())
                        .or_default()
                        .entry(target.clone())
                        .or_insert(0) += weight;
                }
            }
        }
    }
}

fn pick_window_target(
    events: &[FnEvent],
    pva: u64,
    lo_va: u64,
    hi_va: u64,
    marker_targets: &HashSet<String>,
) -> Option<(String, u32)> {
    let mut scores: HashMap<&str, u32> = HashMap::new();
    for ev in events {
        let FnEvent::Type {
            va: tva,
            target,
            from_methodspec,
        } = ev
        else {
            continue;
        };
        if *tva < lo_va || *tva > hi_va {
            continue;
        }
        let dist_score = if *tva >= pva {
            let d = (*tva - pva) as u32;
            10u32.saturating_sub((d / 20).min(8))
        } else {
            2
        };
        let weight = dist_score
            + if *from_methodspec { 6 } else { 2 }
            + if marker_targets.contains(target.as_str()) {
                4
            } else {
                0
            };
        *scores.entry(target.as_str()).or_insert(0) += weight;
    }

    if scores.is_empty() {
        return None;
    }
    if scores.len() == 1 {
        let (&t, &w) = scores.iter().next().unwrap();
        return Some((t.to_string(), w));
    }

    let markers: Vec<(&str, u32)> = scores
        .iter()
        .filter(|(t, _)| marker_targets.contains(**t))
        .map(|(&t, &w)| (t, w))
        .collect();
    if markers.len() == 1 {
        return Some((markers[0].0.to_string(), markers[0].1));
    }

    let mut ranked: Vec<(&str, u32)> = scores.into_iter().collect();
    ranked.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(b.0)));
    if ranked[0].1 >= ranked[1].1.saturating_mul(2) {
        Some((ranked[0].0.to_string(), ranked[0].1))
    } else {
        None
    }
}

fn finalize_root_rules(
    votes: HashMap<PathKind, HashMap<String, u32>>,
    marker_targets: &HashSet<String>,
) -> RootRules {
    let mut rules = RootRules::default();
    for (kind, tally) in votes {
        let is_dir_prefix = matches!(kind, PathKind::DirPrefix(_));
        let Some(winner) = select_winner(&tally, marker_targets, is_dir_prefix) else {
            continue;
        };
        match kind {
            PathKind::ExactPath(p) => {
                rules.exact_paths.insert(p, winner);
            }
            PathKind::PathPattern(p) => {
                rules.path_patterns.insert(p, winner);
            }
            PathKind::DirPrefix(d) => {
                rules.dir_prefixes.insert(d, winner);
            }
            PathKind::Basename(b) => {
                rules.basenames.insert(b, winner);
            }
            PathKind::BareStem(_) => {}
        }
    }
    rules
}

fn select_winner(
    tally: &HashMap<String, u32>,
    markers: &HashSet<String>,
    strict_dir_prefix: bool,
) -> Option<String> {
    if tally.is_empty() {
        return None;
    }
    if tally.len() == 1 {
        return tally.keys().next().cloned();
    }
    if !strict_dir_prefix {
        let marker_entries: Vec<(&String, u32)> = tally
            .iter()
            .filter(|(t, _)| markers.contains(t.as_str()))
            .map(|(t, &s)| (t, s))
            .collect();
        if marker_entries.len() == 1 {
            return Some(marker_entries[0].0.clone());
        }
    }
    let mut ranked: Vec<(&String, u32)> = tally.iter().map(|(t, &s)| (t, s)).collect();
    ranked.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(b.0)));
    let ratio = if strict_dir_prefix { 3 } else { 2 };
    if ranked[0].1 >= ranked[1].1.saturating_mul(ratio) {
        Some(ranked[0].0.clone())
    } else {
        None
    }
}

fn resolve_type_index_root(
    ctx: &mut Il2CppContext<'_>,
    type_index: i32,
    lookup: &RootTargetLookup<'_>,
) -> Option<String> {
    if let Some(td) = ctx.ts.typedef_index_of(type_index) {
        if let Some(target) = lookup.td_to_target.get(&(td as usize)) {
            return Some(target.clone());
        }
    }
    let t = ctx.ts.type_at_index(type_index).ok()?;
    let ty_enum = TypeEnum::from_u8(t.type_enum());
    if matches!(
        ty_enum,
        TypeEnum::GenericInst | TypeEnum::SzArray | TypeEnum::Array
    ) {
        if let Ok(full_name) = ctx.ts.name_of_type(t, 0) {
            return find_unique_target_in_type_name(&full_name, lookup);
        }
    }
    None
}

fn resolve_methodspec_root(
    ctx: &mut Il2CppContext<'_>,
    slot_va: u64,
    method_owner_td: &[usize],
    lookup: &RootTargetLookup<'_>,
) -> Option<String> {
    let ms = decode_methodspec(ctx, slot_va, method_owner_td)?;
    if matches!(
        ms.method_name.as_str(),
        "RegisterFormatter" | "Register" | "GetType" | "ToString" | "Equals" | "GetHashCode"
    ) {
        return None;
    }
    let mut candidates = HashSet::new();
    for arg in ms
        .method_args
        .iter()
        .chain(ms.class_args.iter())
        .chain(std::iter::once(&ms.declaring_type))
    {
        collect_targets_in_type_name(arg, lookup, &mut candidates, 0);
    }
    pick_single_or_marker_target(candidates, lookup.marker_targets)
}

fn find_unique_target_in_type_name(ty: &str, lookup: &RootTargetLookup<'_>) -> Option<String> {
    let mut candidates = HashSet::new();
    collect_targets_in_type_name(ty, lookup, &mut candidates, 0);
    pick_single_or_marker_target(candidates, lookup.marker_targets)
}

fn pick_single_or_marker_target(
    candidates: HashSet<String>,
    marker_targets: &HashSet<String>,
) -> Option<String> {
    if candidates.len() == 1 {
        return candidates.into_iter().next();
    }
    if candidates.len() > 1 {
        let markers: Vec<String> = candidates
            .into_iter()
            .filter(|c| marker_targets.contains(c))
            .collect();
        if markers.len() == 1 {
            return Some(markers[0].clone());
        }
    }
    None
}

fn collect_targets_in_type_name(
    ty: &str,
    lookup: &RootTargetLookup<'_>,
    out: &mut HashSet<String>,
    depth: u8,
) {
    if depth > 4 {
        return;
    }
    let trimmed = ty.trim();
    if let Some(t) = lookup.wrapper_name_to_target.get(trimmed) {
        out.insert(t.clone());
        return;
    }
    if lookup.concrete_targets.contains(trimmed) {
        out.insert(trimmed.to_string());
        return;
    }
    if let Some(elem) = trimmed.strip_suffix("[]") {
        collect_targets_in_type_name(elem, lookup, out, depth + 1);
        return;
    }
    if let Some((_, args)) = wire::split_generic(trimmed) {
        for arg in args {
            collect_targets_in_type_name(&arg, lookup, out, depth + 1);
        }
    }
}

fn target_mentions_token(target: &str, token: &str) -> bool {
    let leaf = target.rsplit(['.', '+']).next().unwrap_or(target);
    let lower_leaf = leaf.to_ascii_lowercase();
    let lower_tok = token.to_ascii_lowercase();
    lower_leaf.contains(&lower_tok)
}

fn classify_path_literal(raw: &str) -> Option<Vec<PathKind>> {
    let trimmed = raw.trim();
    if trimmed.len() < 3 || trimmed.len() > 160 {
        return None;
    }
    if trimmed.bytes().any(|b| {
        !(0x21..=0x7E).contains(&b)
            || matches!(
                b,
                b'?' | b'*' | b'|' | b'<' | b'>' | b';' | b'=' | b'(' | b')' | b'"' | b'\''
            )
    }) {
        return None;
    }
    if trimmed.contains("://") {
        return None;
    }

    let normalized = trimmed.replace('\\', "/");
    let lower = normalized.to_ascii_lowercase();
    if SKIP_EXTENSIONS.iter().any(|ext| lower.ends_with(ext)) {
        return None;
    }

    let mut s = strip_json_root_prefix(normalized.as_str().trim_start_matches('/'));
    s = s.trim_start_matches('/');
    if s.len() < 3 {
        return None;
    }

    // Template / format strings: preserve suffixes after `{...}` / `%...` via `PathPattern`
    // (`NavMesh/{0}/LunaArea.json` -> `NavMesh/*/LunaArea`,
    // `LevelGenForRuntime/FactoryChapterSimpleData/FactoryChapterSimpleData_{0}.json` ->
    // `LevelGenForRuntime/FactoryChapterSimpleData/FactoryChapterSimpleData_*`).
    // Only pure trailing wildcard directories (`SpawnerConfig/{0}.json`) become `DirPrefix`.
    if s.contains('{') || s.contains('%') {
        return classify_template_path(s);
    }

    if s.ends_with('/') {
        let prefix = s.trim_end_matches('/');
        if prefix.len() >= 3 && is_valid_path_segments(prefix) {
            return Some(vec![PathKind::DirPrefix(prefix.to_string())]);
        }
        return None;
    }

    if let Some(stem) = strip_suffix_ci(s, ".json") {
        if stem.len() < 3 || !is_valid_path_segments(stem) {
            return None;
        }
        if stem.contains('/') {
            return Some(vec![PathKind::ExactPath(stem.to_string())]);
        }
        return Some(vec![PathKind::Basename(stem.to_string())]);
    }

    if s.contains('/') {
        if !is_valid_path_segments(s) {
            return None;
        }
        return Some(vec![
            PathKind::ExactPath(s.to_string()),
            PathKind::DirPrefix(s.to_string()),
        ]);
    }

    if is_valid_segment(s) {
        if s.len() >= 5 && STEM_SUFFIXES.iter().any(|suf| s.ends_with(suf)) {
            return Some(vec![
                PathKind::Basename(s.to_string()),
                PathKind::DirPrefix(s.to_string()),
            ]);
        }
        if s.len() >= 4 && s.as_bytes()[0].is_ascii_uppercase() {
            return Some(vec![PathKind::BareStem(s.to_string())]);
        }
    }

    None
}

fn classify_template_path(s: &str) -> Option<Vec<PathKind>> {
    let mut glob = normalize_placeholders_to_glob(s);
    if let Some(stripped) = strip_suffix_ci(&glob, ".json") {
        glob = stripped.to_string();
    }
    let glob = glob.trim_matches('/').to_string();
    if glob.is_empty() {
        return None;
    }
    let segments: Vec<&str> = glob.split('/').collect();
    if segments.is_empty() || segments.len() > 8 {
        return None;
    }
    let mut concrete_non_wild_len = 0usize;
    for seg in &segments {
        if !is_valid_pattern_segment(seg) {
            return None;
        }
        if *seg != "*" {
            concrete_non_wild_len += seg.bytes().filter(|b| *b != b'*').count();
        }
    }
    if concrete_non_wild_len < 3 {
        return None;
    }

    // Pure trailing wildcard directory segments (`Dir/*`, `Dir/Sub/*/*`).
    if let Some(first_wild) = segments.iter().position(|seg| seg.contains('*')) {
        if first_wild > 0 && segments[first_wild..].iter().all(|seg| *seg == "*") {
            let dir = segments[..first_wild].join("/");
            if dir.len() >= 3 && is_valid_path_segments(&dir) {
                return Some(vec![PathKind::DirPrefix(dir)]);
            }
            return None;
        }
    }

    Some(vec![PathKind::PathPattern(glob)])
}

fn normalize_placeholders_to_glob(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'{' {
            if let Some(close) = s[i..].find('}') {
                if !out.ends_with('*') {
                    out.push('*');
                }
                i += close + 1;
                continue;
            }
            if !out.ends_with('*') {
                out.push('*');
            }
            break;
        }
        if bytes[i] == b'%' {
            let mut j = i + 1;
            while j < bytes.len()
                && matches!(
                    bytes[j],
                    b'0'..=b'9' | b'.' | b'-' | b'+' | b'#' | b' ' | b'*'
                )
            {
                j += 1;
            }
            if j < bytes.len() && bytes[j].is_ascii_alphabetic() {
                j += 1;
            }
            if !out.ends_with('*') {
                out.push('*');
            }
            i = j;
            continue;
        }
        let ch = bytes[i] as char;
        if !(ch == '*' && out.ends_with('*')) {
            out.push(ch);
        }
        i += 1;
    }
    out
}

fn strip_json_root_prefix(s: &str) -> &str {
    if let Some(rest) = strip_prefix_ci(s, "Data/Json/") {
        return rest;
    }
    if let Some(pos) = find_ci(s, "/Data/Json/") {
        return &s[pos + "/Data/Json/".len()..];
    }
    if let Some(rest) = strip_prefix_ci(s, "Json/") {
        return rest;
    }
    if let Some(pos) = find_ci(s, "/Json/") {
        return &s[pos + "/Json/".len()..];
    }
    s
}

fn find_ci(haystack: &str, needle: &str) -> Option<usize> {
    let h = haystack.as_bytes();
    let n = needle.as_bytes();
    if n.is_empty() || h.len() < n.len() {
        return None;
    }
    h.windows(n.len()).position(|w| w.eq_ignore_ascii_case(n))
}

fn is_valid_path_segments(path: &str) -> bool {
    let mut count = 0usize;
    for seg in path.split('/') {
        if !is_valid_segment(seg) {
            return false;
        }
        count += 1;
    }
    count > 0 && count <= 8
}

fn is_valid_segment(seg: &str) -> bool {
    if seg.is_empty() || seg == "." || seg == ".." {
        return false;
    }
    let first = seg.as_bytes()[0];
    if !first.is_ascii_alphabetic() {
        return false;
    }
    seg.bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'+'))
}

fn is_valid_pattern_segment(seg: &str) -> bool {
    if seg.is_empty() || seg == "." || seg == ".." {
        return false;
    }
    if seg == "*" {
        return true;
    }
    let first = seg.as_bytes()[0];
    if !(first.is_ascii_alphabetic() || first == b'*') {
        return false;
    }
    seg.bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'+' | b'*'))
}

fn strip_prefix_ci<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    if s.len() >= prefix.len() && s[..prefix.len()].eq_ignore_ascii_case(prefix) {
        Some(&s[prefix.len()..])
    } else {
        None
    }
}

fn strip_suffix_ci<'a>(s: &'a str, suffix: &str) -> Option<&'a str> {
    if s.len() >= suffix.len() && s[s.len() - suffix.len()..].eq_ignore_ascii_case(suffix) {
        Some(&s[..s.len() - suffix.len()])
    } else {
        None
    }
}
