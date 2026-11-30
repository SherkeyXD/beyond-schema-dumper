use crate::context::Il2CppContext;
use crate::native::disasm::PdataIndex;
use crate::native::typeinfo::decode_methodspec;
use crate::schema::{MarkerSchema, WrapperSchema};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RootRules {
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub exact_paths: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub dir_prefixes: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub basenames: BTreeMap<String, String>,
}

impl RootRules {
    pub fn is_empty(&self) -> bool {
        self.exact_paths.is_empty() && self.dir_prefixes.is_empty() && self.basenames.is_empty()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum PathKind {
    ExactPath(String),
    DirPrefix(String),
    Basename(String),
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
    "Preset",
    "Template",
    "Asset",
    "GraphData",
];

/// Extract native `JsonData` path -> root type mappings by scanning executable
/// sections for RIP-relative IL2CPP metadata usage loads (`usage == 5` StringLiteral,
/// `usage == 6` MethodSpec, `usage == 1` TypeInfo) and pairing them within each
/// `.pdata` function.
pub fn extract_root_rules(
    ctx: &mut Il2CppContext<'_>,
    pdata: &PdataIndex,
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

    let mut string_cache: HashMap<u64, Option<Vec<PathKind>>> = HashMap::new();
    let mut typeinfo_cache: HashMap<u64, Option<String>> = HashMap::new();
    let mut methodspec_cache: HashMap<u64, Option<String>> = HashMap::new();
    let mut fn_events: HashMap<u64, Vec<FnEvent>> = HashMap::new();

    // Clone section descriptors to avoid borrowing `ctx.pe` while resolving metadata.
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
                            1 => {
                                let target = typeinfo_cache.entry(slot_va).or_insert_with(|| {
                                    ctx.ts
                                        .typedef_index_of(idx as i32)
                                        .and_then(|td| td_to_target.get(&(td as usize)).cloned())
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
                                    resolve_methodspec_root(
                                        ctx,
                                        slot_va,
                                        method_owner_td,
                                        &concrete_targets,
                                        &wrapper_name_to_target,
                                    )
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

    // Tally votes `(PathKind -> target_type -> score)`.
    let mut votes: HashMap<PathKind, HashMap<String, u32>> = HashMap::new();
    for mut events in fn_events.into_values() {
        let mut has_path = false;
        let mut distinct_types: HashSet<&str> = HashSet::new();
        for ev in &events {
            match ev {
                FnEvent::Path { .. } => has_path = true,
                FnEvent::Type { target, .. } => {
                    distinct_types.insert(target.as_str());
                }
            }
        }
        if !has_path || distinct_types.is_empty() {
            continue;
        }

        let unique_fn_target = (distinct_types.len() == 1)
            .then(|| distinct_types.iter().next().copied().unwrap().to_string());
        drop(distinct_types);

        events.sort_by_key(|ev| match ev {
            FnEvent::Path { va, .. } | FnEvent::Type { va, .. } => *va,
        });

        for ev in &events {
            let FnEvent::Path {
                va: pva,
                candidates,
            } = ev
            else {
                continue;
            };

            // Local proximity pairing first (handles TableManager.Init registering many tables).
            let mut local_targets: HashMap<&str, u32> = HashMap::new();
            for other in &events {
                let FnEvent::Type {
                    va: tva,
                    target,
                    from_methodspec,
                } = other
                else {
                    continue;
                };
                let forward = tva.checked_sub(*pva);
                let backward = pva.checked_sub(*tva);
                let in_window =
                    forward.is_some_and(|d| d <= 192) || backward.is_some_and(|d| d <= 64);
                if !in_window {
                    continue;
                }
                let weight =
                    if *from_methodspec { 4 } else { 2 } + if forward.is_some() { 1 } else { 0 };
                *local_targets.entry(target.as_str()).or_insert(0) += weight;
            }

            let chosen = if local_targets.len() == 1 {
                let (&t, &w) = local_targets.iter().next().unwrap();
                Some((t.to_string(), w))
            } else if local_targets.is_empty() {
                unique_fn_target.as_ref().map(|t| (t.clone(), 2))
            } else {
                None
            };

            if let Some((target, base_weight)) = chosen {
                let weight = base_weight
                    + if marker_targets.contains(&target) {
                        2
                    } else {
                        0
                    };
                for cand in candidates {
                    *votes
                        .entry(cand.clone())
                        .or_default()
                        .entry(target.clone())
                        .or_insert(0) += weight;
                }
            }
        }
    }

    let mut rules = RootRules::default();
    for (kind, tally) in votes {
        let Some(winner) = select_winner(&tally, &marker_targets) else {
            continue;
        };
        match kind {
            PathKind::ExactPath(p) => {
                rules.exact_paths.insert(p, winner);
            }
            PathKind::DirPrefix(d) => {
                rules.dir_prefixes.insert(d, winner);
            }
            PathKind::Basename(b) => {
                rules.basenames.insert(b, winner);
            }
        }
    }
    rules
}

fn select_winner(tally: &HashMap<String, u32>, markers: &HashSet<String>) -> Option<String> {
    if tally.is_empty() {
        return None;
    }
    if tally.len() == 1 {
        return tally.keys().next().cloned();
    }
    let marker_entries: Vec<(&String, u32)> = tally
        .iter()
        .filter(|(t, _)| markers.contains(t.as_str()))
        .map(|(t, &s)| (t, s))
        .collect();
    if marker_entries.len() == 1 {
        return Some(marker_entries[0].0.clone());
    }
    let mut ranked: Vec<(&String, u32)> = tally.iter().map(|(t, &s)| (t, s)).collect();
    ranked.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(b.0)));
    if ranked[0].1 >= ranked[1].1.saturating_mul(2) {
        Some(ranked[0].0.clone())
    } else {
        None
    }
}

fn resolve_methodspec_root(
    ctx: &mut Il2CppContext<'_>,
    slot_va: u64,
    method_owner_td: &[usize],
    concrete_targets: &HashSet<String>,
    wrapper_name_to_target: &HashMap<String, String>,
) -> Option<String> {
    let ms = decode_methodspec(ctx, slot_va, method_owner_td)?;
    if matches!(
        ms.method_name.as_str(),
        "RegisterFormatter" | "Register" | "GetType" | "ToString" | "Equals" | "GetHashCode"
    ) {
        return None;
    }
    let mut found: Option<String> = None;
    for arg in ms.method_args.iter().chain(ms.class_args.iter()) {
        let candidate = wrapper_name_to_target
            .get(arg)
            .cloned()
            .or_else(|| concrete_targets.contains(arg).then(|| arg.clone()));
        if let Some(t) = candidate {
            if let Some(prev) = &found {
                if prev != &t {
                    return None;
                }
            } else {
                found = Some(t);
            }
        }
    }
    found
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

    let mut s = normalized.as_str().trim_start_matches('/');
    if let Some(rest) = strip_prefix_ci(s, "Data/Json/") {
        s = rest;
    } else if let Some(rest) = strip_prefix_ci(s, "Json/") {
        s = rest;
    }
    s = s.trim_start_matches('/');
    if s.len() < 3 {
        return None;
    }

    // Template/directory patterns: `SpawnerConfig/{0}.json`, `LevelConfig/{0}/{1}`, `AnimationConfig/`
    if let Some(ph_idx) = s.find('{').or_else(|| s.find('%')) {
        let prefix = s[..ph_idx].trim_end_matches('/');
        if prefix.len() >= 3 && is_valid_path_segments(prefix) {
            return Some(vec![PathKind::DirPrefix(prefix.to_string())]);
        }
        return None;
    }
    if s.ends_with('/') {
        let prefix = s.trim_end_matches('/');
        if prefix.len() >= 3 && is_valid_path_segments(prefix) {
            return Some(vec![PathKind::DirPrefix(prefix.to_string())]);
        }
        return None;
    }

    // Explicit `.json` path or filename.
    if let Some(stem) = strip_suffix_ci(s, ".json") {
        if stem.len() < 3 || !is_valid_path_segments(stem) {
            return None;
        }
        if stem.contains('/') {
            return Some(vec![PathKind::ExactPath(stem.to_string())]);
        }
        return Some(vec![PathKind::Basename(stem.to_string())]);
    }

    // Relative path with `/` (no extension): could be either an exact file path or a directory prefix.
    if s.contains('/') {
        if !is_valid_path_segments(s) {
            return None;
        }
        return Some(vec![
            PathKind::ExactPath(s.to_string()),
            PathKind::DirPrefix(s.to_string()),
        ]);
    }

    // Bare single-segment token (e.g. `GameplayConfigMissionAreaTable`, `SpawnerConfig`).
    if is_valid_segment(s) && s.len() >= 5 && STEM_SUFFIXES.iter().any(|suf| s.ends_with(suf)) {
        return Some(vec![
            PathKind::Basename(s.to_string()),
            PathKind::DirPrefix(s.to_string()),
        ]);
    }

    None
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
