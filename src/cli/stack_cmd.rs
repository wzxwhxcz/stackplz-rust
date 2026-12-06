//! Stack (uprobe) module handler.
//!
//! dev has no `stack` subcommand: `-w/--point` (and `-c/--config` with a uprobe
//! file) are global flags and `runFunc` starts the uprobe module when syscall
//! tracing is not enabled (`cli/cmd/root.go:386-396`). Mirrors
//! `GlobalConfig.Parse_Libinfo` + `MStack.Run` (`config_global.go:160`,
//! `user/module/stack.go`).
//!
//! All filter flags are threaded through [`StackConfig`] so the module can write
//! the same maps as `MStack.updateFilter()` (report W17): uid/pid/tid/tname
//! lists, `child_parent_map`, `thread_filter`, `arg_filter`, and
//! `common_filter.trace_uid_group` (the previous code hard-coded `0xFF`).

use super::panic_message;
use crate::config::base0::parse_base0_u64;
use crate::config::global::GlobalConfig;
use crate::config::hook_json::{hex2int, HookConfig};
use crate::config::{
    PointConfig, ProbeConfig, SConfig, StackConfig, TargetConfig, UprobeArgs, UprobeFileConfig,
    EBPF_UPROBE_ENTER,
};
use crate::module::{StackProbeModule, MODULE_NAME_STACK};
use crate::util::{find_lib_resolved, ResolvedLib};
use anyhow::{anyhow, bail, Context, Result};
use std::collections::{HashMap, HashSet};
#[cfg(test)]
use std::sync::atomic::AtomicU64;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

/// True when `-c/--config` names at least one uprobe config file.
///
/// The module selection in `runFunc` needs to know whether there is a uprobe
/// hook source before the config files are parsed (`stack.go:parseConfig`).
pub fn has_uprobe_config(global: &GlobalConfig) -> Result<bool> {
    for path in &global.config_files {
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("Error when opening file: {path}"))?;
        let value: serde_json::Value = serde_json::from_str(&text)
            .with_context(|| format!("failed to parse {path} as JSON"))?;
        // Round 11 / O1: recognize both config shapes — dev (`type` =
        // "uprobe") and master (`libs`). Dispatch on `type` first: a file
        // carrying both `type` and a master-era `libs` key follows its `type`
        // (R27-S1X).
        let type_name = value.get("type").and_then(|t| t.as_str());
        if type_name == Some("uprobe") || (type_name.is_none() && value.get("libs").is_some()) {
            return Ok(true);
        }
        // A bare `type: syscall` file belongs to the syscall module.
        if type_name == Some("syscall") {
            continue;
        }
        // Anything else is an unknown type: fail loudly (Go LoadConfig default
        // arm) instead of silently choosing the syscall module.
        bail!(
            "unrecognized config type in {path}: {:?}",
            value.get("type")
        );
    }
    Ok(false)
}

/// Build the [`StackConfig`] carrier from the global flags.
///
/// dev fills one `ModuleConfig` for every module, so uid/pid/tid/tname lists,
/// the uid-group mask and the kill signals are identical to the syscall side
/// (`config_module.go:InitCommonConfig`, `GetCommonFilter`).
pub fn build_stack_config(global: &GlobalConfig, target: &TargetConfig) -> Result<StackConfig> {
    let filters = crate::config::ResolvedFilters::from_globals(global)?;
    // FIX3 item 2: the target's merged whitelists (CLI `-p`/`-u` + `-n`-resolved
    // pids/uids) feed the maps — dev mutates the same `mconfig` lists in the
    // package loop (`root.go:243-246`) and every module reads them
    // (`config_module.go:InitCommonConfig`). Union with the parsed CLI lists so a
    // `TargetConfig::default()` in tests still carries the CLI filters.
    let mut uid_whitelist = filters.uid_whitelist;
    for uid in &target.uid_whitelist {
        if !uid_whitelist.contains(uid) {
            uid_whitelist.push(*uid);
        }
    }
    let mut pid_whitelist = filters.pid_whitelist;
    for pid in &target.pid_whitelist {
        if !pid_whitelist.contains(pid) {
            pid_whitelist.push(*pid);
        }
    }
    let conf = StackConfig {
        full_tname: global.full_tname,
        buffer_mb: global.buffer,
        uid_whitelist,
        uid_blacklist: filters.uid_blacklist,
        pid_whitelist,
        pid_blacklist: filters.pid_blacklist,
        tid_whitelist: filters.tid_whitelist,
        tid_blacklist: filters.tid_blacklist.all.clone(),
        tname_whitelist: filters.tname_whitelist,
        tname_blacklist: filters.tname_blacklist,
        trace_uid_group: target.trace_uid_group,
        kill_signal: crate::module::stack_probe::parse_signal_name(&global.kill_signal),
        tkill_signal: crate::module::stack_probe::parse_signal_name(&global.tkill_signal),
        // Round 11 / Q1: the global `--dumphex` flag, same line as the
        // syscall side (`syscall_cmd.rs`).
        dump_hex: global.dump_hex,
        // FIX4 item 2: the nine Go output flags, one carrier (Go
        // `InitCommonConfig` copies the same fields into `ModuleConfig`).
        render: crate::config::RenderOptions::from_global(global),
        // A stack-only run has no `-s`, so dev's `SysCallConf.TraceMode` stays at
        // its zero value, `TRACE_COMMON` (0).
        trace_mode: crate::contract::consts::TRACE_COMMON,
    };
    conf.validate()?; // K2: zero buffer_mb fails here, not later at perf_pages.
    Ok(conf)
}

/// One attachable uprobe point for a `-c/--config` entry.
///
/// `-w/--point` strings get a fully parsed [`UprobeArgs`] from
/// `parse_hook_point`; a config entry names only a symbol or an offset and has
/// no argument list, so the point needs no `point_args`. Without this the probe
/// carries zero points and `StackProbeModule` attaches nothing at all.
fn uprobe_point(resolved: &ResolvedLib, symbol: &str, offset: u64) -> crate::config::UprobeArgs {
    crate::config::UprobeArgs {
        lib_path: resolved.lib_path.clone(),
        real_file_path: resolved.real_file_path.clone(),
        symbol: symbol.to_string(),
        offset,
        non_elf_offset: resolved.non_elf_offset,
        ..Default::default()
    }
}

/// Offset-marker policy (R11-2): **only lowercase `0x`** (and the `+0x`
/// suffix) marks an offset; uppercase `0X` is never an offset marker and falls
/// through to the symbol path — matching Go, which checks
/// `strings.HasPrefix(sym_or_off, "0x")` only. All offset parsing in this
/// crate follows this function: `point_parser.rs` (-w) and the master offsets
/// gate.
fn is_offset_marker(s: &str) -> bool {
    s.starts_with("0x")
}

/// Convert one dev-era `PointConfig` to a [`UprobeArgs`]. Mirrors Go's
/// `StackUprobeConfig.Parse_FileConfig` (`config_module.go:287-333`):
/// `name` splits on '+' (one segment: `0x…` → offset, else symbol; two
/// segments: symbol+offset; three+ → error), `signal` feeds the kill
/// signal (N1), `params` become point args.
fn dev_point_to_uprobe_args(
    resolved: &ResolvedLib,
    index: usize,
    point: &PointConfig,
    logger: &crate::logger::Logger,
) -> Result<UprobeArgs> {
    let mut ua = UprobeArgs::new();
    ua.index = index as u32;
    ua.lib_path = resolved.lib_path.clone();
    // N3: the point carries the attach triple so the module can attach to
    // the APK member when the library lives only inside an APK.
    ua.real_file_path = resolved.real_file_path.clone();
    ua.non_elf_offset = resolved.non_elf_offset;
    ua.name = point.name.clone();

    let parts: Vec<&str> = point.name.split('+').collect();
    match parts.len() {
        1 => {
            let sym_or_off = parts[0];
            if is_offset_marker(sym_or_off) {
                ua.offset = parse_base0_u64(sym_or_off)
                    .map_err(|e| anyhow!("parse for {} failed, err:{}", point.name, e))?;
            } else {
                // `0X…` lands here: a symbol, never an offset (see
                // `is_offset_marker` policy).
                ua.symbol = sym_or_off.to_string();
            }
        }
        2 => {
            // R12-2: the same lowercase-`0x`-only gate as the master offsets;
            // uppercase `0X` must not be silently parsed as hex.
            if !is_offset_marker(parts[1]) {
                bail!("offset {} must start with 0x", parts[1]);
            }
            ua.symbol = parts[0].to_string();
            ua.offset = parse_base0_u64(parts[1])
                .map_err(|e| anyhow!("parse for {} failed, err:{}", point.name, e))?;
        }
        _ => bail!("parse for {} failed, err:too many '+' segments", point.name),
    }

    // N1 + R11-1: the per-point kill signal is strict here — an unknown name
    // must fail loudly (it used to silently become 0 = "no signal"), unlike
    // the global `--kill`/`--tkill` flags which share the lenient
    // `parse_signal_name` (numbers and lowercase stay accepted in both).
    ua.kill_signal = crate::module::stack_probe::parse_signal_name_strict(&point.signal)?;

    for (arg_index, param) in point.params.iter().enumerate() {
        ua.point_args
            .push(param.get_point_arg(arg_index as u32, EBPF_UPROBE_ENTER, logger)?);
    }
    Ok(ua)
}

/// Renumber every probe's hook points so `point.index` equals its position in
/// the probe's vec (round 12 / R11-8). The BPF program `probe_stack_{i}`
/// attaches by position and looks up the `uprobe_point_args` map with that same
/// number, so a stale index — kept by `dispatch_w_points` when a bound point
/// was removed, or produced by the per-dev-point probes — would silently miss
/// the point args (`stack.c:44-46` → no events, no error).
///
/// `enter_key` is remapped alongside so R11-6's pairing survives: the C
/// handler saves registers under `UPROBE_ENTER + point_key + 1` on enter and
/// restores them on exit using the exit point's `enter_key` (`stack.c:59-70`),
/// so a main point gets `pos + 1` and its companion exit point must keep that
/// same key, not its own `pos + 1`.
///
/// Round 14 / R13-3: the companion is paired by its ORIGINAL `enter_key`,
/// never by adjacency. `parse_hook_point` appends ALL companions at the end
/// of the list (`[main1, main2, comp1, comp2]`), so the round-12
/// single-slot `pending_enter_key` (which assumed the companion follows its
/// main) mis-paired every non-adjacent companion: `comp1` LOADed `main2`'s
/// registers and `comp2` took the SAVE branch with exit-time registers. A
/// main's original key is its original `index + 1` (`get_exit_point` stamps
/// it before the clone) and every companion copies it, so the original key
/// is the pairing. A companion whose main is gone (orphaned — e.g. its main
/// was `]s`-bound away before renumber; `update_syscall_point` bails on that
/// input, so this is defensive only) gets `0`: the C side takes the pass
/// branch and reads live registers instead of SAVE-ing exit-time ones. The
/// old code issued a fresh key here (`pos + 1`), which the C side reads as
/// SAVE — silently wrong data.
fn renumber_probe_points(probes: &mut [(ProbeConfig, Vec<UprobeArgs>)]) {
    for (_, points) in probes {
        // First pass: mains (`exit_offset != 0`) get fresh keys `pos + 1`
        // and record `original enter_key -> new key`.
        let mut new_key_by_orig: HashMap<u32, u32> = HashMap::new();
        for (pos, point) in points.iter().enumerate() {
            if point.exit_offset != 0 {
                new_key_by_orig.insert(point.enter_key, pos as u32 + 1);
            }
        }
        // Second pass: mains take `pos + 1`; companions look their main's
        // new key up by the ORIGINAL enter_key; plain points stay 0.
        for (pos, point) in points.iter_mut().enumerate() {
            point.index = pos as u32;
            if point.exit_offset != 0 {
                point.enter_key = pos as u32 + 1;
            } else if point.enter_key != 0 {
                point.enter_key = new_key_by_orig.get(&point.enter_key).copied().unwrap_or(0);
            }
        }
    }
}

/// Hook-point role for dedup, derived from the post-renumber invariant:
/// SAVE mains hold `enter_key == index + 1`, LOAD companions copy their main's
/// key (never their own `index + 1`), and plain points have `enter_key == 0`.
fn point_role(point: &UprobeArgs) -> u8 {
    if point.enter_key == 0 {
        0
    } else if point.enter_key == point.index + 1 {
        1
    } else {
        2
    }
}

/// Warning text for a skipped point (duplicate attach or exit companion of a
/// dropped main). Pure so tests can assert the named point / args / signal.
fn skip_warning(reason: &str, path: &str, off: u64, point: &UprobeArgs) -> String {
    let args: Vec<&str> = point.point_args.iter().map(|a| a.name.as_str()).collect();
    format!(
        "stack: skipping {reason} {path} at offset 0x{off:x} \
         (point {:?}, args [{}], kill_signal {})",
        point.name,
        args.join(", "),
        point.kill_signal
    )
}

/// FIX2 R-FIX1-1/3: the dedup key carries the hook-point role. A SAVE main
/// and a LOAD companion at the same address are different operations, not
/// duplicates. Companions dedup among themselves by `(target, enter_key)`:
/// the same key means the same main's exit attached twice; different keys
/// mean different mains.
fn dedup_cross_probe_targets(
    probes: &mut [(ProbeConfig, Vec<UprobeArgs>)],
    logger: &crate::logger::Logger,
) -> Result<()> {
    const SAVE: u8 = 1;
    const LOAD: u8 = 2;
    let mut seen: HashSet<(String, u64, u8, u32)> = HashSet::new();
    for (probe, points) in probes.iter_mut() {
        let (attach_path, attach_base) = if probe.non_elf_offset > 0 {
            (probe.real_file_path.clone(), probe.non_elf_offset)
        } else {
            (probe.library.clone(), 0)
        };
        // Pass 1: resolve every point to its final attach target and mark the
        // later duplicates. A dropped main records its `enter_key` so its exit
        // companion is dropped too (companions copy the main's key).
        let mut targets = Vec::with_capacity(points.len());
        let mut duplicate = vec![false; points.len()];
        let mut dropped_main_keys: HashSet<u32> = HashSet::new();
        for (i, point) in points.iter().enumerate() {
            let file_offset = if !point.symbol.is_empty() {
                let elf_bytes = std::fs::read(&probe.library)?;
                crate::ebpf::bpf_common::resolve_symbol_offset(&elf_bytes, &point.symbol)?
                    + point.offset
            } else {
                point.offset
            };
            let off = file_offset + attach_base;
            let role = point_role(point);
            let key = (
                attach_path.clone(),
                off,
                role,
                if role == LOAD { point.enter_key } else { 0 },
            );
            if !seen.insert(key) {
                duplicate[i] = true;
                if role == SAVE {
                    dropped_main_keys.insert(point.enter_key);
                }
            }
            targets.push((attach_path.clone(), off));
        }
        // Pass 2: drop duplicates and companions of dropped mains. The warning
        // names the dropped point (args / signal), not just the address.
        let mut kept = Vec::with_capacity(points.len());
        for (i, point) in points.drain(..).enumerate() {
            let drop_as_dup = duplicate[i];
            let drop_as_companion = !drop_as_dup
                && point_role(&point) == LOAD
                && dropped_main_keys.contains(&point.enter_key);
            if drop_as_dup || drop_as_companion {
                let (path, off) = &targets[i];
                let reason = if drop_as_companion {
                    "exit companion of dropped main"
                } else {
                    "duplicate attach to"
                };
                logger.println(&skip_warning(reason, path, *off, &point));
                continue;
            }
            kept.push(point);
        }
        *points = kept;
    }
    Ok(())
}

/// Build the uprobe probes. Mirrors `parseConfig` / `Parse_HookPoint`.
///
/// `w_points` carries the `-w/--point` points already parsed (and dispatched)
/// by `run_func` (round 11 / P1): `Some((resolved, points))` uses them directly;
/// `None` means no `-w` points remain (none given, or all were bound). Points
/// from `-w` and `-c/--config` are merged into one list and renumbered once at
/// the end (R15-5 / R15-7).
/// Test-facing wrapper: builds probes with a default (stdout) Logger.
/// Production `run` uses [`build_probes_with_logger`] so the shared Logger
/// (`--quiet`/`-o`) applies to the dedup/disabled-hook diagnostics.
#[cfg(test)]
fn build_probes(
    global: &GlobalConfig,
    target: &TargetConfig,
    w_points: Option<(ResolvedLib, Vec<UprobeArgs>)>,
) -> Result<Vec<(ProbeConfig, Vec<UprobeArgs>)>> {
    let logger = crate::logger::Logger::new("");
    build_probes_with_logger(global, target, w_points, &logger)
}

/// Build the stack probes (FIX5 item 4: `pub(crate)` so `run_func` can build
/// them for `--dumpret` before any module starts).
pub(crate) fn build_probes_with_logger(
    global: &GlobalConfig,
    target: &TargetConfig,
    w_points: Option<(ResolvedLib, Vec<UprobeArgs>)>,
    logger: &crate::logger::Logger,
) -> Result<Vec<(ProbeConfig, Vec<UprobeArgs>)>> {
    let mut probes: Vec<(ProbeConfig, Vec<UprobeArgs>)> = Vec::new();

    let legacy_tid = crate::config::ResolvedFilters::from_globals(global)?;
    let sconfig = SConfig {
        uid: target.uid,
        pid: target.pid,
        tid_blacklist: legacy_tid.tid_blacklist.legacy,
        tid_blacklist_mask: legacy_tid.tid_blacklist.legacy_mask,
    };

    // 1. `-w/--point` remaining points: one library, one probe, many points.
    // They merge with the `-c/--config` probes below (R15-5 / R15-7); the
    // whole list is renumbered once after the config loop.
    if let Some((resolved, points)) = w_points {
        if !points.is_empty() {
            let probe = ProbeConfig {
                sconfig: sconfig.clone(),
                lib_name: String::new(),
                library: resolved.lib_path.clone(),
                symbol: String::new(),
                offset: 0,
                // N3: `-w` resolves through the same APK fallback; the
                // container probe carries the attach triple.
                real_file_path: resolved.real_file_path.clone(),
                non_elf_offset: resolved.non_elf_offset,
            };
            // Container probe: `find_lib_resolved` already validated the
            // library path; the symbol/offset rule in `ProbeConfig::check`
            // applies to per-symbol probes, not to a library-level carrier
            // whose points carry the attach attributes.
            probes.push((probe, points));
        }
    }

    // 2. `-c/--config` uprobe files. Dispatch on the file's shape (round 11
    // / O1): syscall tables pass through (they belong to the syscall side),
    // master-era `libs` files take the `HookConfig` path, dev-era `points`
    // files convert like Go's `Parse_FileConfig`, anything else errors loudly
    // instead of being silently skipped.
    for path in &global.config_files {
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("Error when opening file: {path}"))?;
        let value: serde_json::Value = serde_json::from_str(&text)
            .with_context(|| format!("failed to parse {path} as JSON"))?;

        let type_name = value.get("type").and_then(|v| v.as_str());
        if type_name == Some("syscall") {
            continue;
        }

        // Master-era `libs` files carry no `type`; a dev file that also carries
        // a `libs` key must take the strict uprobe path below, not this one
        // (R27-S1X).
        if type_name.is_none() && value.get("libs").is_some() {
            let mut hook_cfg: HookConfig = serde_json::from_str(&text)?;
            hook_cfg
                .library_dirs
                .extend(target.library_dirs.iter().cloned());
            // FIX2 R-FIX1-4: no form-layer dedup here — duplicates flow to the
            // cross-probe dedup below, which warns like any other duplicate.
            // A silent drop inside one `libs` file is now impossible.
            for lib_hook in &hook_cfg.libs {
                if lib_hook.disable {
                    if global.debug {
                        logger.println(&format!("disabled, skip hook {}", lib_hook.library));
                    }
                    continue;
                }
                let resolved = find_lib_resolved(&lib_hook.library, &hook_cfg.library_dirs)?;
                let library = resolved.lib_path.clone();
                for base in &lib_hook.configs {
                    for symbol in &base.symbols {
                        let symbol = symbol.trim();
                        // R17-C1/C2: dedup by resolved library + value, not by
                        // the raw string (`0xAB` vs `0xab`, `0x10` vs `0x010`).
                        if symbol.is_empty() {
                            continue;
                        }
                        let mut probe = ProbeConfig {
                            sconfig: sconfig.clone(),
                            lib_name: String::new(),
                            library: library.clone(),
                            symbol: symbol.to_string(),
                            offset: 0,
                            real_file_path: resolved.real_file_path.clone(),
                            non_elf_offset: resolved.non_elf_offset,
                        };
                        probe.check()?;
                        probes.push((probe, vec![uprobe_point(&resolved, symbol, 0)]));
                    }
                    for offset in &base.offsets {
                        let offset = offset.trim();
                        if offset.is_empty() {
                            continue;
                        }
                        // R11-3: the gate and the converter must agree — a
                        // non-`0x` offset (e.g. uppercase `0X10`) is rejected
                        // loudly instead of silently skipped (it used to
                        // disappear without any warning while `hex2int`
                        // could have parsed it).
                        if !is_offset_marker(offset) {
                            bail!("offset {offset} must start with 0x");
                        }
                        let off = hex2int(offset);
                        let mut probe = ProbeConfig {
                            sconfig: sconfig.clone(),
                            lib_name: String::new(),
                            library: library.clone(),
                            symbol: String::new(),
                            offset: off,
                            real_file_path: resolved.real_file_path.clone(),
                            non_elf_offset: resolved.non_elf_offset,
                        };
                        probe.check()?;
                        probes.push((probe, vec![uprobe_point(&resolved, "", off)]));
                    }
                }
            }
            continue;
        }

        // Everything else must be a dev uprobe file; strict deserialization
        // validates the shape, then we require type == "uprobe". Drop a
        // master-era `libs` key first — an explicit `type` wins over it
        // (R27-S1X), and strict `UprobeFileConfig` would reject the key.
        let text = if value.get("libs").is_some() {
            let mut v = value.clone();
            v.as_object_mut().unwrap().remove("libs");
            serde_json::to_string(&v)?
        } else {
            text
        };
        let cfg: UprobeFileConfig = serde_json::from_str(&text)?;
        if cfg.base.config_type != "uprobe" {
            bail!(
                "unexpected config type {:?} (expected \"uprobe\")",
                cfg.base.config_type
            );
        }
        let resolved = find_lib_resolved(&cfg.library, &target.library_dirs)?;
        let library = resolved.lib_path.clone();
        for (index, point) in cfg.points.iter().enumerate() {
            let ua = dev_point_to_uprobe_args(&resolved, index, point, logger)?;
            // R12-2: a two-segment `symbol+offset` point carries its own
            // attach attributes, so its probe is a library-level carrier
            // like `-w` — `ProbeConfig::check` requires exactly one of
            // symbol/offset and must not see the pair.
            let two_segment = point.name.contains('+');
            let mut probe = ProbeConfig {
                sconfig: sconfig.clone(),
                lib_name: String::new(),
                library: library.clone(),
                symbol: if two_segment {
                    String::new()
                } else {
                    ua.symbol.clone()
                },
                offset: if two_segment { 0 } else { ua.offset },
                real_file_path: resolved.real_file_path.clone(),
                non_elf_offset: resolved.non_elf_offset,
            };
            if !two_segment {
                probe.check()?;
            }
            probes.push((probe, vec![ua]));
        }
        continue;
    }

    if probes.is_empty() {
        bail!("hook nothing, plz set -w/--point or -s/--syscall or --brk");
    }
    renumber_probe_points(&mut probes);
    // FIX1 R-N3A3: one authoritative dedup layer — cross-probe, keyed by the
    // final attach target (the old attach-loop dedup could only see duplicates
    // within a single probe). Runs after renumber because renumber remaps
    // `enter_key` by original index and companion pairing depends on it.
    dedup_cross_probe_targets(&mut probes, logger)?;
    // Dedup removed whole points (and their exit companions); renumber again so
    // the surviving points keep `index == pos` (the BPF map and attach loop key
    // by position).
    renumber_probe_points(&mut probes);
    probes.retain(|(_, points)| !points.is_empty());
    Ok(probes)
}

/// Abort flag scoped to this probe runner: set when one job errors so the
/// remaining probes wind down through their poll loops and can be joined.
/// Deliberately separate from `cli::INTERRUPTED` — a probe error must reach
/// `run_modules` as Err, and setting INTERRUPTED would be swallowed as Ok by
/// its wait loop's pre-check; Ctrl-C (the only writer of INTERRUPTED) keeps
/// meaning "user interrupt → Ok".
static PROBE_ABORT: AtomicBool = AtomicBool::new(false);

/// R26-E2P test hook: number of queued errors the interrupt arm has
/// reported on stderr (libtest capture hides eprintln, so a counter is
/// the only observable — same rationale as mod.rs R25-E2).
#[cfg(test)]
static INTERRUPT_DRAIN_REPORTED: AtomicU64 = AtomicU64::new(0);

/// Whether a sibling probe errored and asked the others to stop.
pub(crate) fn probe_abort_requested() -> bool {
    PROBE_ABORT.load(Ordering::SeqCst)
}

/// Join probe handles and collect `(name, msg)` for every panic, in join
/// order. Panics still go to stderr; the returned list carries the names so
/// every error arm can report which probe died (R19-B2c / R20-J1).
fn collect_probe_panics(handles: Vec<std::thread::JoinHandle<()>>) -> Vec<(String, String)> {
    let mut panics = Vec::new();
    for handle in handles {
        let name = handle.thread().name().unwrap_or("stack-probe").to_string();
        if let Err(payload) = handle.join() {
            let msg = panic_message(payload);
            eprintln!("stack probe {name} panicked: {msg}");
            panics.push((name, msg));
        }
    }
    panics
}

/// Drain the channel after joining; return Err texts from peers that exited
/// during wind-down (R22-A1/A2). The channel is dead after join, so this
/// never blocks.
fn drain_peer_errors(rx: &std::sync::mpsc::Receiver<Result<()>>) -> Vec<String> {
    let mut errs = Vec::new();
    loop {
        match rx.try_recv() {
            Ok(Err(e)) => errs.push(format!("{e:#}")),
            Ok(Ok(())) => {}
            Err(std::sync::mpsc::TryRecvError::Empty)
            | Err(std::sync::mpsc::TryRecvError::Disconnected) => break,
        }
    }
    errs
}

/// Build an error carrying peer panic names and texts (R19-B2c). `prefix`
/// is the leading message for the spawn/first-error arms (`None` for the
/// Disconnected/timeout-sweep shape, where the panics are the whole error).
/// Panics format as `name: msg`, joined by `; ` (matches
/// `cli::format_panics`). Without panics the message is unchanged (spawn /
/// first-error) or the generic Disconnected text.
fn spawn_failure_error(prefix: Option<String>, panics: &[(String, String)]) -> anyhow::Error {
    let joined = panics
        .iter()
        .map(|(name, msg)| format!("{name}: {msg}"))
        .collect::<Vec<_>>()
        .join("; ");
    let msg = match prefix {
        Some(p) if !panics.is_empty() => format!("{p}; also stack probe(s) panicked: {joined}"),
        Some(p) => p,
        None if !panics.is_empty() => format!("stack probe(s) panicked: {joined}"),
        None => "all stack probes stopped without a signal".to_string(),
    };
    anyhow!(msg)
}

/// Run N jobs — one per probe module — concurrently until an interrupt, the
/// first job error, or every job finishing cleanly. Mirrors `run_modules`'s
/// completion semantics for one module family (round 12 / R11-7): a trace
/// module never legitimately ends on its own, so all-Ok without an interrupt is
/// an error, not a success.
/// Test-facing wrapper: runs jobs with a default (stdout) Logger.
/// Production `run` uses [`run_jobs_concurrently_with_logger`] so the shared
/// Logger (`--quiet`/`-o`) applies to the interrupt-drain diagnostics.
#[cfg(test)]
fn run_jobs_concurrently<F>(jobs: Vec<F>, interrupted: impl Fn() -> bool) -> Result<()>
where
    F: FnOnce() -> Result<()> + Send + 'static,
{
    let logger = crate::logger::Logger::new("");
    run_jobs_concurrently_with_logger(jobs, interrupted, &logger)
}

fn run_jobs_concurrently_with_logger<F>(
    jobs: Vec<F>,
    interrupted: impl Fn() -> bool,
    logger: &crate::logger::Logger,
) -> Result<()>
where
    F: FnOnce() -> Result<()> + Send + 'static,
{
    // R16-2: reset the abort flag on entry so a second run in the same
    // process never reads a stale true left by a previous error.
    PROBE_ABORT.store(false, Ordering::SeqCst);
    if jobs.is_empty() {
        return Err(anyhow!("no stack probes to run"));
    }
    // R15-1: keep every probe thread's JoinHandle instead of dropping it, and
    // join on every exit path. A probe prints its "shutting down"/"TotalLost"
    // tail only at the very end of `run()`; returning earlier drops that
    // output. Every join is safe: the error/spawn paths stop peer probes via
    // PROBE_ABORT first, the interrupt path relies on the probes' own
    // interrupted() poll checks, and Disconnected means every sender is gone —
    // a panicked thread sends no message, so the joins below report its panic.
    let (tx, rx) = std::sync::mpsc::channel::<Result<()>>();
    let mut handles = Vec::new();
    for (i, job) in jobs.into_iter().enumerate() {
        let tx = tx.clone();
        match std::thread::Builder::new()
            .name(format!("stack-probe-{i}"))
            .spawn(move || {
                let _ = tx.send(job());
            }) {
            Ok(handle) => handles.push(handle),
            Err(e) => {
                // Stop the peers that already started (they sit in poll loops
                // that check PROBE_ABORT), then join them, so no probe is left
                // running after a spawn failure.
                PROBE_ABORT.store(true, Ordering::SeqCst);
                let panics = collect_probe_panics(handles);
                // R19-B2c: append peer panic texts (with names) to the spawn
                // failure, same shape as the other arms.
                return Err(spawn_failure_error(
                    Some(format!("failed to spawn stack probe thread: {e}")),
                    &panics,
                ));
            }
        }
    }
    drop(tx);
    loop {
        if interrupted() {
            // User interrupt: the probes exit through their own interrupted()
            // poll checks (shared INTERRUPTED); nothing errored, so do NOT set
            // PROBE_ABORT here — run_modules reports the interrupt as Ok.
            for handle in handles {
                let name = handle.thread().name().unwrap_or("stack-probe").to_string();
                if let Err(payload) = handle.join() {
                    eprintln!("stack probe {name} panicked: {}", panic_message(payload));
                }
            }
            // R25-E2: completions queued before the interrupt were silently
            // dropped with the channel; report them (diagnostic only).
            let errs = drain_peer_errors(&rx);
            #[cfg(test)]
            INTERRUPT_DRAIN_REPORTED.fetch_add(errs.len() as u64, Ordering::SeqCst);
            for err in errs {
                logger.println(&err);
            }
            return Ok(());
        }
        match rx.recv_timeout(std::time::Duration::from_millis(200)) {
            Ok(Ok(())) => {
                // A probe ended cleanly on its own — never legitimate unless we were
                // interrupted. Abort peers and surface it, mirroring the module-level
                // "stopped without a signal" semantics (R11-7).
                if interrupted() {
                    continue;
                }
                PROBE_ABORT.store(true, Ordering::SeqCst);
                let panics = collect_probe_panics(handles);
                // R22-A1/R23-B1: peers may have queued their Errs while the
                // clean-Ok probe was finishing; drain all of them so the real
                // failures are surfaced instead of the generic "stopped
                // without a signal", and panics (if any) are still included.
                let errs = drain_peer_errors(&rx);
                if let Some((first, rest)) = errs.split_first() {
                    let mut msg = if panics.is_empty() {
                        first.clone()
                    } else {
                        format!("{:#}", spawn_failure_error(Some(first.clone()), &panics))
                    };
                    if !rest.is_empty() {
                        msg.push_str(&format!("; also peer probe(s) failed: {}", rest.join("; ")));
                    }
                    return Err(anyhow!(msg));
                }
                // R24-C1: with several probes, the clean-Ok probe is never the
                // only one that stopped cleanly, so “a” under-counts; the
                // neutral plural matches the Disconnected arm's wording.
                return Err(spawn_failure_error(
                    Some("one or more stack probes stopped without a signal".to_string()),
                    &panics,
                ));
            }
            Ok(Err(e)) => {
                // First error: stop the peer probes before joining — their
                // trace loops only exit on interrupted()/PROBE_ABORT, and this
                // is not a user interrupt. The original error propagates as-is.
                PROBE_ABORT.store(true, Ordering::SeqCst);
                let panics = collect_probe_panics(handles);
                // R18-B2: append peer panic texts (with names) to the first
                // error instead of leaving them only on stderr (matches the
                // Disconnected arm).
                if panics.is_empty() {
                    return Err(e);
                }
                return Err(spawn_failure_error(Some(format!("{e:#}")), &panics));
            }
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                // R20-J1: a probe can panic (its tx drops, no message) while
                // a sibling still runs, so recv_timeout would spin forever.
                // Sweep for finished handles; if any panicked, report it
                // immediately and abort the surviving probes. Joined handles
                // are removed so a later arm cannot re-join them (JoinHandle
                // is consumed by join).
                let mut finished = Vec::new();
                let mut remaining = Vec::new();
                for handle in handles {
                    if handle.is_finished() {
                        finished.push(handle);
                    } else {
                        remaining.push(handle);
                    }
                }
                handles = remaining;
                if finished.is_empty() {
                    continue;
                }
                let panics = collect_probe_panics(finished);
                if panics.is_empty() {
                    // A probe finished cleanly without sending, e.g. it
                    // exited Ok but its tx clone was dropped; keep waiting
                    // for the rest.
                    continue;
                }
                PROBE_ABORT.store(true, Ordering::SeqCst);
                let mut panics = panics;
                panics.extend(collect_probe_panics(handles));
                // R22-A2: a peer can exit during wind-down and queue its Err
                // (e.g. a setup-stage `?`) without panicking; drain it so
                // that failure is also reported.
                let errs = drain_peer_errors(&rx);
                if !errs.is_empty() {
                    let base = spawn_failure_error(None, &panics);
                    return Err(anyhow!(format!(
                        "{base:#}; also peer probe(s) failed: {}",
                        errs.join("; ")
                    )));
                }
                return Err(spawn_failure_error(None, &panics));
            }
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                // every thread is gone (a panicked thread sent no message)
                let panics = collect_probe_panics(handles);
                return Err(spawn_failure_error(None, &panics));
            }
        }
    }
}

/// Run the stack module(s).
pub fn run(
    global: &GlobalConfig,
    target: &TargetConfig,
    w_points: Option<(ResolvedLib, Vec<UprobeArgs>)>,
    logger: Arc<crate::logger::Logger>,
    resume: Arc<crate::signal::ConsoleResume>,
) -> Result<()> {
    // Required before any argtype/point-arg work.
    crate::argtype::init_argtypes();

    let stack_conf = build_stack_config(global, target)?;
    let probes = build_probes_with_logger(global, target, w_points, &logger)?;

    // Round 10 / M3 + round 12 / R11-7: every probe gets its own module thread
    // (`module.run()` blocks in its poll loop), so a multi-probe `-c` config no
    // longer runs only the first probe. Round 14 / R13-2: the dropped-lines
    // warning is presented exactly once by `run_modules` after its wait loop,
    // not here — `finish_run` here would print it once per module.
    let result = {
        let jobs: Vec<_> = probes
            .into_iter()
            .map(|(probe, hook_points)| {
                logger.println(&format!(
                    "{}\thook info:{}",
                    MODULE_NAME_STACK,
                    probe.info()
                ));
                let module = StackProbeModule::new(probe)
                    .with_hook_points(hook_points)
                    .with_signals(
                        stack_conf.kill_signal,
                        stack_conf.tkill_signal,
                        global.auto_resume,
                    )
                    // W17: all filter maps are written from this carrier.
                    .with_stack_config(stack_conf.clone());
                // The outer `map` closure is `FnMut`; clone the Arcs into the
                // per-probe `move` job closure so nothing is moved out of it.
                let logger = logger.clone();
                let resume = resume.clone();
                move || {
                    module
                        .run(logger, resume)
                        .with_context(|| format!("{MODULE_NAME_STACK} module failed"))
                }
            })
            .collect();
        run_jobs_concurrently_with_logger(jobs, crate::cli::interrupted, &logger)
    };
    // Round 7 / F1: the drop counter added in round 6 had no reader, so a
    // full disk / closed stdout stayed silent. Round 14 / R13-2: the warning
    // is NO LONGER presented here — `finish_run` ran once per module, so a
    // dual-module run printed it twice (the second count including the
    // first's). Presentation moved to `run_modules`, after its wait loop,
    // where it runs exactly once for the whole process.
    result
}

/// Find `needle` in `haystack`, returning the first offset, or `None`
/// (Go `bytes.Index` returns -1; `None` plays that role here).
fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

/// Go `util.FindIns` (`helper.go:79-88`): the offsets (as `0x%x` strings,
/// joined with `,`) of the `ret` instruction inside a symbol's bytes.
///
/// Faithful quirk: the loop slices the haystack to start AT the first hit,
/// so the next search returns offset 0 and the loop exits — at most ONE
/// offset is ever returned, and a `ret` at the symbol's very first byte
/// yields nothing (the `> 0` guard). The second hit's offset would also be
/// mis-computed (Go never accumulates the slice base), but that path is
/// unreachable because the loop always exits after the first append.
fn find_ins(sym_offset: u64, sym_data: &[u8], ins: &[u8]) -> String {
    let mut result: Vec<String> = Vec::new();
    let mut data = sym_data;
    while let Some(off) = find_subslice(data, ins) {
        if off == 0 {
            break;
        }
        result.push(format!("0x{:x}", sym_offset + off as u64));
        data = &data[off..];
    }
    result.join(",")
}

/// Go `util.FindRet` (`helper.go:57-77`): read a symbol's bytes from the
/// library file and find the ARM64 `ret` instruction (`0xd65f03c0`,
/// little-endian bytes `C0 03 5F D6`).
///
/// Go seeks to the symbol's `st_value` directly (treating it as a file
/// offset, which holds for the usual first-LOAD layout); this does the same.
fn find_ret(lib_path: &str, sym_offset: u64, sym_size: u64) -> Result<String> {
    use std::io::{Read, Seek, SeekFrom};
    let mut file = std::fs::File::open(lib_path)?;
    file.seek(SeekFrom::Start(sym_offset))?;
    let mut buf = vec![0u8; sym_size as usize];
    // Go's FindRet does a single Read and proceeds on a short read (only
    // errors if Read errors); match that instead of read_exact. Truncate
    // to the bytes actually read so the RET search never scans a zero tail
    // (clippy::unused_io_amount: the read count must be handled).
    let n = file.read(&mut buf)?;
    buf.truncate(n);
    const RET: &[u8; 4] = &[0xC0, 0x03, 0x5F, 0xD6];
    Ok(find_ins(sym_offset, &buf, RET))
}

/// Parse one `readelf -s` symbol line into `(value, size, name)`.
///
/// Go `DumpSymbolRet` (`root.go:543-549`) scans each line with
/// `Fscanf("%d: %x %d %s %s %s %s %s")` and only proceeds when all 8 fields
/// scan: `Num: Value Size Type Bind Vis Ndx Name`. The name is a single
/// token (Go `%s`), so a line with fewer than 8 whitespace-separated fields
/// is skipped.
fn parse_readelf_sym_line(line: &str) -> Option<(u64, u64, String)> {
    let fields: Vec<&str> = line.split_whitespace().collect();
    if fields.len() < 8 {
        return None;
    }
    let value = u64::from_str_radix(fields[1], 16).ok()?;
    let size: u64 = fields[2].parse().ok()?;
    Some((value, size, fields[7].to_string()))
}

/// FIX4 item 2: `--dumpret` — Go `DumpSymbolRet` (`root.go:525-572`).
///
/// Setup-time action, not a render mode: for every hook point with a symbol,
/// run `readelf -s <lib> | grep <symbol>`, parse each symbol line, and scan
/// the symbol's bytes for the ARM64 `ret` instruction via [`find_ret`].
/// Results go through the Logger exactly like Go's `Logger.Printf` lines.
/// A point with no symbol is skipped; a failed readelf logs a warning and
/// continues with the next point. The caller returns early without starting
/// any module (Go `os.Exit(0)` at the end of `DumpSymbolRet`).
pub(crate) fn dump_symbol_ret<'a>(
    points: impl Iterator<Item = &'a UprobeArgs>,
    logger: &crate::logger::Logger,
) {
    for point in points {
        if point.symbol.is_empty() {
            continue;
        }
        let lib_path = if point.lib_path.is_empty() {
            point.real_file_path.clone()
        } else {
            point.lib_path.clone()
        };
        let output = std::process::Command::new("sh")
            .arg("-c")
            .arg(format!("readelf -s {lib_path} | grep {}", point.symbol))
            .output();
        let content = match output {
            Ok(out) if out.status.success() => String::from_utf8_lossy(&out.stdout).into_owned(),
            _ => {
                logger.println(&format!(
                    "warn, readelf parse for {} failed, lib:{}",
                    point.symbol, lib_path
                ));
                continue;
            }
        };
        for line in content.lines() {
            let line = line.trim();
            if line.is_empty() {
                continue;
            }
            let Some((sym_value, sym_size, sym_name)) = parse_readelf_sym_line(line) else {
                continue;
            };
            match find_ret(&lib_path, sym_value, sym_size) {
                Ok(ret_info) if !ret_info.is_empty() => {
                    logger.println(&format!(
                        "FindRet for {} -> [{}] sym:{} offset:0x{:x}",
                        point.symbol, ret_info, sym_name, sym_value
                    ));
                }
                _ => {
                    logger.println(&format!(
                        "FindRet for {} failed, sym:{} offset:0x{:x}",
                        point.symbol, sym_name, sym_value
                    ));
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::PointArg;

    fn temp_cfg_path(tag: &str) -> std::path::PathBuf {
        let mut p = std::env::temp_dir();
        p.push(format!(
            "stackplz-uprobe-cfg-{tag}-{}.json",
            std::process::id()
        ));
        p
    }

    fn global_with_configs(paths: Vec<std::path::PathBuf>) -> GlobalConfig {
        GlobalConfig {
            config_files: paths
                .iter()
                .map(|p| p.to_string_lossy().to_string())
                .collect(),
            ..Default::default()
        }
    }

    /// FIX4 item 2: `find_ins` mirrors Go's `FindIns` quirk — the loop
    /// slices the haystack to start AT the first hit, so at most one offset
    /// is ever returned, and a `ret` at offset 0 yields nothing.
    #[test]
    fn find_ins_returns_first_ret_only() {
        const RET: &[u8; 4] = &[0xC0, 0x03, 0x5F, 0xD6];
        // ret at 1, another at 5: only the first is reported.
        let data = [0x00, 0xC0, 0x03, 0x5F, 0xD6, 0xC0, 0x03, 0x5F, 0xD6];
        assert_eq!(find_ins(0x1000, &data, RET), "0x1001");
        // ret at offset 0: the `> 0` guard yields nothing.
        let data = [0xC0, 0x03, 0x5F, 0xD6, 0x00];
        assert_eq!(find_ins(0x1000, &data, RET), "");
        // no ret at all.
        assert_eq!(find_ins(0x1000, &[0x00, 0x01, 0x02], RET), "");
    }

    /// FIX4 item 2: `find_ret` reads a symbol's bytes from a file and
    /// finds the `ret` instruction in them.
    #[test]
    fn find_ret_scans_symbol_bytes() {
        let p = temp_cfg_path("findret");
        std::fs::write(&p, [0x00, 0xC0, 0x03, 0x5F, 0xD6, 0x00]).unwrap();
        let got = find_ret(p.to_str().unwrap(), 0, 6).unwrap();
        assert_eq!(got, "0x1");
        // A short read (size past EOF) still finds the RET in the bytes
        // actually read: Go's single Read proceeds without error.
        assert_eq!(find_ret(p.to_str().unwrap(), 0, 99).unwrap(), "0x1");
        std::fs::remove_file(&p).unwrap();
    }

    /// FIX4 item 2: `readelf -s` lines parse as Go's
    /// `Fscanf("%d: %x %d %s %s %s %s %s")` — 8 fields, value hex, size
    /// decimal, name a single token.
    #[test]
    fn readelf_sym_line_parses() {
        let (value, size, name) = parse_readelf_sym_line(
            "    12: 0000000000012340    42 FUNC    GLOBAL DEFAULT   12 malloc",
        )
        .unwrap();
        assert_eq!(value, 0x12340);
        assert_eq!(size, 42);
        assert_eq!(name, "malloc");
        assert!(parse_readelf_sym_line("garbage line").is_none());
        assert!(parse_readelf_sym_line("    12: 0000000000012340").is_none());
    }

    #[test]
    fn has_uprobe_config_detects_uprobe_type() {
        let p = temp_cfg_path("uprobe");
        std::fs::write(&p, r#"{"type":"uprobe"}"#).unwrap();
        assert!(has_uprobe_config(&global_with_configs(vec![p.clone()])).unwrap());
        std::fs::remove_file(&p).unwrap();
    }

    #[test]
    fn has_uprobe_config_rejects_other_types() {
        let p = temp_cfg_path("syscall");
        std::fs::write(&p, r#"{"type":"syscall"}"#).unwrap();
        assert!(!has_uprobe_config(&global_with_configs(vec![p.clone()])).unwrap());
        std::fs::remove_file(&p).unwrap();
    }

    /// R26-S1: a typo in `type` must error (Go LoadConfig default arm)
    /// instead of silently returning false.
    #[test]
    fn has_uprobe_config_unknown_type_errors() {
        let p = temp_cfg_path("unknown-type");
        std::fs::write(&p, r#"{"type":"uprob"}"#).unwrap();
        let err = has_uprobe_config(&global_with_configs(vec![p.clone()])).unwrap_err();
        assert!(
            format!("{err:#}").contains("unrecognized config type"),
            "{err:#}"
        );
        std::fs::remove_file(&p).unwrap();
    }

    #[test]
    fn has_uprobe_config_surfaces_parse_errors_with_path() {
        let p = temp_cfg_path("badjson");
        std::fs::write(&p, "not json").unwrap();
        let err = has_uprobe_config(&global_with_configs(vec![p.clone()])).unwrap_err();
        assert!(
            format!("{err:#}").contains(p.to_string_lossy().as_ref()),
            "error must name the offending path: {err:#}"
        );
        std::fs::remove_file(&p).unwrap();
    }

    #[test]
    fn has_uprobe_config_surfaces_read_errors() {
        let p = temp_cfg_path("missing");
        assert!(has_uprobe_config(&global_with_configs(vec![p])).is_err());
    }

    /// Round 11 / O1: a master-era file (`libs`, no `type` key — the shipped
    /// `config.json` shape) is a uprobe source: the gate accepts it and
    /// `build_probes` produces one probe per symbol.
    #[test]
    fn has_uprobe_config_accepts_master_shape() {
        let p = temp_cfg_path("master-gate");
        std::fs::write(
            &p,
            r#"{"library_dirs": [], "libs": [{"library": "libc.so", "configs": []}]}"#,
        )
        .unwrap();
        assert!(has_uprobe_config(&global_with_configs(vec![p.clone()])).unwrap());
        std::fs::remove_file(&p).unwrap();
    }

    /// R27-S1X: a syscall file that also carries a master-era `libs` key
    /// is not a uprobe source (type-first dispatch — the `libs` pre-filter
    /// used to report a phantom uprobe selection).
    #[test]
    fn has_uprobe_config_syscall_with_libs_is_false() {
        let p = temp_cfg_path("syscall-libs");
        std::fs::write(
            &p,
            r#"{"type":"syscall","libs":[],"points":[{"nr":9999,"name":"custom_call"}]}"#,
        )
        .unwrap();
        assert!(!has_uprobe_config(&global_with_configs(vec![p.clone()])).unwrap());
        std::fs::remove_file(&p).unwrap();
    }

    /// R27-S1X: a dev uprobe file that also carries a master-era `libs`
    /// key must still build its points (type-first dispatch — the `libs`
    /// branch used to take the master HookConfig path, where empty `libs`
    /// produced zero probes and bailed). Offset points keep the empty stub
    /// library ELF-free.
    #[test]
    fn build_probes_uprobe_with_libs_produces_probes() {
        crate::argtype::init_argtypes();
        let dir = std::env::temp_dir().join(format!("stackplz-dev-libs-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("libnative-lib.so"), b"").unwrap();
        let cfg = temp_cfg_path("dev-libs");
        std::fs::write(
            &cfg,
            r#"{"type":"uprobe","libs":[],"library":"libnative-lib.so","points":[{"name":"0x20","params":[]}]}"#,
        )
        .unwrap();
        let target = TargetConfig {
            library_dirs: vec![dir.to_string_lossy().to_string()],
            ..Default::default()
        };
        let probes = build_probes(&global_with_configs(vec![cfg.clone()]), &target, None).unwrap();
        assert_eq!(probes.len(), 1, "one probe per dev point");
        assert!(probes[0].1.iter().any(|p| p.offset == 0x20));
        std::fs::remove_file(&cfg).unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// Round 11 / O1: the shipped `config.json` shape (master-era `libs`,
    /// no `type` key) used to be silently skipped (`continue`) and, with no
    /// `-w`, `run_func` answered `NothingToHook`. It now yields probes. The
    /// offsets (not symbols) keep the fixtures ELF-free: symbol resolution now
    /// runs inside `build_probes` and would fail on the empty stub files.
    #[test]
    fn build_probes_master_config_loads_probes() {
        crate::argtype::init_argtypes();
        let dir = std::env::temp_dir().join(format!("stackplz-master-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("bionic")).unwrap();
        std::fs::write(dir.join("bionic/libc.so"), b"").unwrap();
        let cfg = temp_cfg_path("master");
        std::fs::write(
            &cfg,
            format!(
                r#"{{"library_dirs": [{}], "libs": [{{"library": "bionic/libc.so", "disable": false, "configs": [{{"symbols": [], "offsets": ["0x10", "0x20", "0x30", "0x40"]}}]}}]}}"#,
                serde_json::to_string(&dir.to_string_lossy()).unwrap()
            ),
        )
        .unwrap();
        let global = global_with_configs(vec![cfg.clone()]);
        assert!(has_uprobe_config(&global).unwrap());
        let probes = build_probes(&global, &TargetConfig::default(), None).unwrap();
        let mut offsets: Vec<u64> = probes
            .iter()
            .flat_map(|(probe, points)| {
                assert!(
                    probe.library.ends_with("bionic/libc.so"),
                    "unexpected library: {}",
                    probe.library
                );
                points.iter().map(|p| p.offset).collect::<Vec<_>>()
            })
            .collect();
        offsets.sort();
        assert_eq!(offsets, [0x10, 0x20, 0x30, 0x40]);
        std::fs::remove_file(&cfg).unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// R18-F1 end-to-end: a malformed double-prefix offset must not silently
    /// become address `0x1020` — `hex2int` yields 0 and `ProbeConfig::check`
    /// bails on an empty symbol + zero offset.
    #[test]
    fn build_probes_master_double_prefix_offset_errors() {
        crate::argtype::init_argtypes();
        let dir = std::env::temp_dir().join(format!("stackplz-hexdup-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("bionic")).unwrap();
        std::fs::write(dir.join("bionic/libc.so"), b"").unwrap();
        let cfg = temp_cfg_path("hexdup");
        std::fs::write(
            &cfg,
            format!(
                r#"{{"library_dirs": [{}], "libs": [{{"library": "bionic/libc.so", "disable": false, "configs": [{{"symbols": [], "offsets": ["0x10x20"]}}]}}]}}"#,
                serde_json::to_string(&dir.to_string_lossy()).unwrap()
            ),
        )
        .unwrap();
        let err = build_probes(
            &global_with_configs(vec![cfg.clone()]),
            &TargetConfig::default(),
            None,
        )
        .unwrap_err();
        assert!(
            format!("{err:#}").contains("must set symbol or offset"),
            "{err:#}"
        );
        std::fs::remove_file(&cfg).unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// R17-C1: offset dedup compares values, not spellings — `0x10`/`0x010`
    /// and `0xAB`/`0xab` collapse to one probe each, while distinct offsets
    /// still both build.
    #[test]
    fn build_probes_master_config_dedups_offsets_by_value() {
        crate::argtype::init_argtypes();
        let dir = std::env::temp_dir().join(format!("stackplz-offdup-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("bionic")).unwrap();
        std::fs::write(dir.join("bionic/libc.so"), b"").unwrap();
        for (i, (offsets, want)) in [
            (r#"["0x10", "0x010"]"#, 1),
            (r#"["0xAB", "0xab"]"#, 1),
            (r#"["0x10", "0x20"]"#, 2),
        ]
        .iter()
        .enumerate()
        {
            let cfg = temp_cfg_path(&format!("offdup{i}"));
            std::fs::write(
                &cfg,
                format!(
                    r#"{{"library_dirs": [{}], "libs": [{{"library": "bionic/libc.so", "disable": false, "configs": [{{"symbols": [], "offsets": {offsets}}}]}}]}}"#,
                    serde_json::to_string(&dir.to_string_lossy()).unwrap()
                ),
            )
            .unwrap();
            let probes = build_probes(
                &global_with_configs(vec![cfg.clone()]),
                &TargetConfig::default(),
                None,
            )
            .unwrap();
            assert_eq!(probes.len(), *want, "offsets {offsets}");
            std::fs::remove_file(&cfg).unwrap();
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// R17-C2: dedup spans the whole `libs` list keyed by resolved library —
    /// the same library listed twice builds one probe per value, while the
    /// same value in two different libraries still builds two. Offsets (not
    /// symbols) keep the empty stub libraries ELF-free.
    #[test]
    fn build_probes_master_config_dedups_offsets_per_library() {
        crate::argtype::init_argtypes();
        let dir = std::env::temp_dir().join(format!("stackplz-offdup2-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("bionic")).unwrap();
        std::fs::write(dir.join("bionic/libc.so"), b"").unwrap();
        std::fs::write(dir.join("libnative-lib.so"), b"").unwrap();

        let same = temp_cfg_path("offdup2-same");
        std::fs::write(
            &same,
            format!(
                r#"{{"library_dirs": [{}], "libs": [{{"library": "bionic/libc.so", "disable": false, "configs": [{{"symbols": [], "offsets": ["0x20"]}}]}}, {{"library": "bionic/libc.so", "disable": false, "configs": [{{"symbols": [], "offsets": ["0x20"]}}]}}]}}"#,
                serde_json::to_string(&dir.to_string_lossy()).unwrap()
            ),
        )
        .unwrap();
        let probes = build_probes(
            &global_with_configs(vec![same.clone()]),
            &TargetConfig::default(),
            None,
        )
        .unwrap();
        assert_eq!(
            probes.len(),
            1,
            "repeated library entry builds no duplicate probe"
        );
        std::fs::remove_file(&same).unwrap();

        let diff = temp_cfg_path("offdup2-diff");
        std::fs::write(
            &diff,
            format!(
                r#"{{"library_dirs": [{}], "libs": [{{"library": "bionic/libc.so", "disable": false, "configs": [{{"symbols": [], "offsets": ["0x20"]}}]}}, {{"library": "libnative-lib.so", "disable": false, "configs": [{{"symbols": [], "offsets": ["0x20"]}}]}}]}}"#,
                serde_json::to_string(&dir.to_string_lossy()).unwrap()
            ),
        )
        .unwrap();
        let probes = build_probes(
            &global_with_configs(vec![diff.clone()]),
            &TargetConfig::default(),
            None,
        )
        .unwrap();
        assert_eq!(
            probes.len(),
            2,
            "same value in different libraries builds two probes"
        );
        std::fs::remove_file(&diff).unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// Round 11 / O1 + N1: the upstream dev fixture
    /// (`tests/config_uprobe_test_symbol.json` shape) parses through the `-c`
    /// path and the per-point `signal` reaches `UprobeArgs.kill_signal`
    /// (SIGSTOP → 19, lowercase likewise, absent → 0). Before this round the
    /// file was rejected at the door (`unknown field 'type'`). Offset points
    /// keep the empty stub library ELF-free (symbols would be resolved now).
    #[test]
    fn build_probes_dev_config_wires_signal() {
        crate::argtype::init_argtypes();
        let dir = std::env::temp_dir().join(format!("stackplz-dev-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("libnative-lib.so"), b"").unwrap();
        let cfg = temp_cfg_path("dev");
        std::fs::write(
            &cfg,
            r#"{"type": "uprobe", "library": "libnative-lib.so", "points": [
                {"name": "0x10", "signal": "SIGSTOP", "params": []},
                {"name": "0x20", "signal": "sigstop", "params": []},
                {"name": "0x30", "params": []}
            ]}"#,
        )
        .unwrap();
        let global = global_with_configs(vec![cfg.clone()]);
        let target = TargetConfig {
            library_dirs: vec![dir.to_string_lossy().to_string()],
            ..Default::default()
        };
        let probes = build_probes(&global, &target, None).unwrap();
        assert_eq!(probes.len(), 3, "one probe per dev point");
        let points: Vec<&UprobeArgs> = probes.iter().flat_map(|(_, ps)| ps.iter()).collect();
        assert_eq!(points[0].offset, 0x10);
        assert_eq!(points[0].kill_signal, 19, "SIGSTOP");
        assert_eq!(points[1].kill_signal, 19, "lowercase sigstop");
        assert_eq!(points[2].kill_signal, 0, "absent signal means none");
        std::fs::remove_file(&cfg).unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// Round 11 / O1: a `-c` file that is neither shape (no `points`, no
    /// `libs`) must fail loudly instead of being silently skipped. R26-S1
    /// routes such files through strict `UprobeFileConfig` deserialization,
    /// so a dev-shaped file whose library cannot be resolved fails here.
    /// N3: zero plain hits now fall through to the APK search, so the error
    /// is Go's `FindLibInApk` message, not the old "library not found".
    /// FIX1 R-N3-1: that message now carries the searched-dirs list
    /// (`can not find %s in these paths`).
    #[test]
    fn build_probes_unrecognized_shape_errors() {
        let cfg = temp_cfg_path("shape");
        std::fs::write(&cfg, r#"{"type": "uprobe", "library": "x.so"}"#).unwrap();
        let err = build_probes(
            &global_with_configs(vec![cfg.clone()]),
            &TargetConfig::default(),
            None,
        )
        .unwrap_err();
        assert!(
            format!("{err:#}").contains("can not find x.so in these paths"),
            "{err:#}"
        );
        std::fs::remove_file(&cfg).unwrap();
    }

    /// R26-S1: an unknown config type must error via the decoded type
    /// validation, not silently skip.
    #[test]
    fn build_probes_unknown_type_errors() {
        let cfg = temp_cfg_path("unknown-type");
        std::fs::write(
            &cfg,
            r#"{"type": "uprob", "library": "libc.so", "points": []}"#,
        )
        .unwrap();
        let err = build_probes(
            &global_with_configs(vec![cfg.clone()]),
            &TargetConfig::default(),
            None,
        )
        .unwrap_err();
        assert!(
            format!("{err:#}").contains("unexpected config type"),
            "{err:#}"
        );
        std::fs::remove_file(&cfg).unwrap();
    }

    /// Round 11 / O1: a dev point name with three `+` segments is rejected
    /// (Go `Parse_FileConfig` rejects it the same way).
    #[test]
    fn build_probes_dev_three_segment_name_errors() {
        crate::argtype::init_argtypes();
        let dir = std::env::temp_dir().join(format!("stackplz-dev3-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("libnative-lib.so"), b"").unwrap();
        let cfg = temp_cfg_path("dev3");
        std::fs::write(
            &cfg,
            r#"{"type": "uprobe", "library": "libnative-lib.so", "points": [
                {"name": "a+b+c", "params": []}
            ]}"#,
        )
        .unwrap();
        let target = TargetConfig {
            library_dirs: vec![dir.to_string_lossy().to_string()],
            ..Default::default()
        };
        let err = build_probes(&global_with_configs(vec![cfg.clone()]), &target, None).unwrap_err();
        assert!(
            format!("{err:#}").contains("too many '+' segments"),
            "{err:#}"
        );
        std::fs::remove_file(&cfg).unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
    }

    // Round 22: the runner tests share the process-global PROBE_ABORT flag,
    // and run_jobs_concurrently resets it on entry — a parallel test can
    // clear another test's abort signal while its coordinator is joining an
    // abort-aware sibling, which then loops forever (CI hang, reproduced
    // locally 4/10 runs). Hold this lock for the whole of every test that
    // runs the runner.
    static RUN_JOBS_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    // ---- Round 12 / R11-7: concurrent probe runner (no BPF needed) ----

    fn sleep_job(ms: u64) -> Box<dyn FnOnce() -> Result<()> + Send> {
        Box::new(move || {
            std::thread::sleep(std::time::Duration::from_millis(ms));
            Ok(())
        })
    }

    /// N jobs run concurrently: 3 × 60ms jobs finish in ~60ms, not ~180ms.
    #[test]
    fn run_jobs_concurrently_runs_jobs_in_parallel() {
        let _guard = RUN_JOBS_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let start = std::time::Instant::now();
        let jobs: Vec<_> = vec![sleep_job(60), sleep_job(60), sleep_job(60)];
        let err = run_jobs_concurrently(jobs, || false).unwrap_err();
        let elapsed = start.elapsed();
        assert!(
            format!("{err:#}").contains("stopped without a signal"),
            "{err:#}"
        );
        assert!(
            elapsed < std::time::Duration::from_millis(120),
            "3×60ms jobs ran concurrently, took {elapsed:?}"
        );
    }

    /// The first job error stops the peer probe and waits for it to finish
    /// (join) before returning: the 800ms job completes, and the error text
    /// survives.
    #[test]
    fn run_jobs_concurrently_short_circuits_on_first_error() {
        let _guard = RUN_JOBS_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let start = std::time::Instant::now();
        let done = Arc::new(AtomicBool::new(false));
        let done_flag = Arc::clone(&done);
        let jobs: Vec<Box<dyn FnOnce() -> Result<()> + Send>> = vec![
            Box::new(move || -> Result<()> {
                std::thread::sleep(std::time::Duration::from_millis(800));
                done_flag.store(true, Ordering::Relaxed);
                Ok(())
            }),
            Box::new(move || -> Result<()> { Err(anyhow!("probe boom")) }),
        ];
        let err = run_jobs_concurrently(jobs, || false).unwrap_err();
        assert!(done.load(Ordering::Relaxed), "800ms job finished");
        assert!(start.elapsed() >= std::time::Duration::from_millis(800));
        assert!(format!("{err:#}").contains("probe boom"), "{err:#}");
        // This path set PROBE_ABORT; reset it so sibling tests stay clean.
        PROBE_ABORT.store(false, Ordering::Relaxed);
    }

    /// All jobs finishing Ok without an interrupt is an error: a trace module
    /// never legitimately ends on its own (R24-C1: with several clean stops
    /// the neutral plural wording counts correctly).
    #[test]
    fn run_jobs_concurrently_all_ok_without_interrupt_is_error() {
        let _guard = RUN_JOBS_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let jobs: Vec<_> = vec![sleep_job(1), sleep_job(1)];
        let err = run_jobs_concurrently(jobs, || false).unwrap_err();
        assert!(
            format!("{err:#}").contains("one or more stack probes stopped without a signal"),
            "{err:#}"
        );
    }

    /// An interrupt returns Ok once the running jobs have finished (joined):
    /// both 2s jobs complete before the call returns.
    #[test]
    fn run_jobs_concurrently_interrupt_returns_ok() {
        let _guard = RUN_JOBS_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let start = std::time::Instant::now();
        let done = Arc::new(AtomicBool::new(false));
        let done_a = Arc::clone(&done);
        let done_b = Arc::clone(&done);
        let jobs: Vec<Box<dyn FnOnce() -> Result<()> + Send>> = vec![
            Box::new(move || -> Result<()> {
                std::thread::sleep(std::time::Duration::from_millis(2000));
                done_a.store(true, Ordering::Relaxed);
                Ok(())
            }),
            Box::new(move || -> Result<()> {
                std::thread::sleep(std::time::Duration::from_millis(2000));
                done_b.store(true, Ordering::Relaxed);
                Ok(())
            }),
        ];
        let result = run_jobs_concurrently(jobs, || true);
        assert!(result.is_ok(), "{result:?}");
        assert!(done.load(Ordering::Relaxed), "both 2s jobs finished");
        assert!(start.elapsed() >= std::time::Duration::from_millis(2000));
    }

    /// A job that panics before sending its result must surface the panic text
    /// instead of the generic "all probes stopped" error (R16-1).
    #[test]
    fn run_jobs_concurrently_panic_job_reports_panic() {
        let _guard = RUN_JOBS_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let jobs: Vec<Box<dyn FnOnce() -> Result<()> + Send>> =
            vec![Box::new(move || -> Result<()> {
                panic!("probe boom panic")
            })];
        let err = run_jobs_concurrently(jobs, || false).unwrap_err();
        assert!(format!("{err:#}").contains("probe boom panic"), "{err:#}");
        assert!(
            !format!("{err:#}").contains("all stack probes stopped"),
            "{err:#}"
        );
    }

    /// R17-B2: the Disconnected arm surfaces every panicked job, not only the
    /// first — each panic's text appears in the returned error.
    #[test]
    fn run_jobs_concurrently_two_panics_both_reported() {
        let _guard = RUN_JOBS_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let jobs: Vec<Box<dyn FnOnce() -> Result<()> + Send>> = vec![
            Box::new(move || -> Result<()> { panic!("probe boom panic") }),
            Box::new(move || -> Result<()> { panic!("probe bang panic") }),
        ];
        let err = run_jobs_concurrently(jobs, || false).unwrap_err();
        let msg = format!("{err:#}");
        assert!(msg.contains("probe boom panic"), "{msg}");
        assert!(msg.contains("probe bang panic"), "{msg}");
    }

    /// R18-B2: when the first job errors and a peer panics, the returned Err
    /// carries both texts — the peer panic appends to the primary error.
    #[test]
    fn run_jobs_concurrently_first_error_appends_peer_panic() {
        let _guard = RUN_JOBS_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let jobs: Vec<Box<dyn FnOnce() -> Result<()> + Send>> = vec![
            Box::new(move || -> Result<()> { Err(anyhow!("probe boom")) }),
            Box::new(move || -> Result<()> { panic!("probe bang panic") }),
        ];
        let err = run_jobs_concurrently(jobs, || false).unwrap_err();
        let msg = format!("{err:#}");
        assert!(msg.contains("probe boom"), "{msg}");
        assert!(msg.contains("probe bang panic"), "{msg}");
        // This path set PROBE_ABORT; reset it so sibling tests stay clean.
        PROBE_ABORT.store(false, Ordering::Relaxed);
    }

    /// R19-B2c: the spawn-failure error merges peer panic texts, carrying
    /// each probe's name (R20-B2c-2); without panics the message is exactly
    /// the existing one. (A real spawn failure is impossible to force
    /// portably, so the formatting helper — used by the spawn-failure arm —
    /// is unit-tested directly.)
    #[test]
    fn spawn_failure_error_merges_peer_panics() {
        let err = spawn_failure_error(
            Some("failed to spawn stack probe thread: boom".to_string()),
            &[
                ("stack-probe-0".to_string(), "probe boom panic".to_string()),
                ("stack-probe-1".to_string(), "probe bang panic".to_string()),
            ],
        );
        let msg = format!("{err:#}");
        assert!(
            msg.contains("failed to spawn stack probe thread: boom"),
            "{msg}"
        );
        assert!(
            msg.contains("also stack probe(s) panicked: stack-probe-0: probe boom panic; stack-probe-1: probe bang panic"),
            "{msg}"
        );
        assert!(msg.contains("stack-probe-0"), "{msg}");
        assert!(msg.contains("stack-probe-1"), "{msg}");
        assert!(msg.contains("probe boom panic"), "{msg}");
        assert!(msg.contains("probe bang panic"), "{msg}");
        let err = spawn_failure_error(
            Some("failed to spawn stack probe thread: boom".to_string()),
            &[],
        );
        assert_eq!(
            format!("{err:#}"),
            "failed to spawn stack probe thread: boom"
        );
    }

    /// R18-B2: no peer panic leaves the first error text exactly as before.
    #[test]
    fn run_jobs_concurrently_first_error_without_panic_is_unchanged() {
        let _guard = RUN_JOBS_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let jobs: Vec<Box<dyn FnOnce() -> Result<()> + Send>> = vec![
            Box::new(move || -> Result<()> { Err(anyhow!("probe boom")) }),
            Box::new(sleep_job(50)),
        ];
        let err = run_jobs_concurrently(jobs, || false).unwrap_err();
        let msg = format!("{err:#}");
        assert!(msg.contains("probe boom"), "{msg}");
        assert!(!msg.contains("panicked"), "{msg}");
        PROBE_ABORT.store(false, Ordering::Relaxed);
    }

    /// Round 21 / R20-J1: a probe that panics while a sibling still runs must
    /// surface promptly via the Timeout sweep (not spin forever), carrying the
    /// panicking probe's name, and abort the surviving probe.
    #[test]
    fn run_jobs_concurrently_sweeps_panicked_probe() {
        let _guard = RUN_JOBS_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let start = std::time::Instant::now();
        let done = Arc::new(AtomicBool::new(false));
        let done_flag = Arc::clone(&done);
        let jobs: Vec<Box<dyn FnOnce() -> Result<()> + Send>> = vec![
            Box::new(move || -> Result<()> {
                std::thread::sleep(std::time::Duration::from_millis(50));
                panic!("probe boom panic")
            }),
            Box::new(move || -> Result<()> {
                while !crate::cli::stack_cmd::probe_abort_requested() {
                    std::thread::sleep(std::time::Duration::from_millis(100));
                }
                done_flag.store(true, Ordering::Relaxed);
                Ok(())
            }),
        ];
        let err = run_jobs_concurrently(jobs, || false).unwrap_err();
        let elapsed = start.elapsed();
        let msg = format!("{err:#}");
        assert!(done.load(Ordering::Relaxed), "sibling joined and exited");
        assert!(msg.contains("probe boom panic"), "{msg}");
        assert!(msg.contains("stack-probe-0"), "{msg}");
        assert!(
            elapsed < std::time::Duration::from_millis(500),
            "sweep took {elapsed:?}"
        );
        PROBE_ABORT.store(false, Ordering::Relaxed);
    }

    /// R22-A1: when one probe ends Ok and a peer errored just before
    /// wind-down, the peer's Err must be surfaced instead of the generic
    /// "stopped without a signal" text (it was previously dropped with the
    /// channel).
    #[test]
    fn run_jobs_concurrently_clean_ok_drains_peer_error() {
        let _guard = RUN_JOBS_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let jobs: Vec<Box<dyn FnOnce() -> Result<()> + Send>> = vec![
            Box::new(move || -> Result<()> {
                std::thread::sleep(std::time::Duration::from_millis(50));
                Err(anyhow!("probe boom"))
            }),
            Box::new(move || -> Result<()> { Ok(()) }),
        ];
        let err = run_jobs_concurrently(jobs, || false).unwrap_err();
        let msg = format!("{err:#}");
        assert!(msg.contains("probe boom"), "{msg}");
        assert!(!msg.contains("stopped without a signal"), "{msg}");
        PROBE_ABORT.store(false, Ordering::Relaxed);
    }

    /// R22-A2: when a probe panics first (sweep arm) and a peer exits during
    /// wind-down with an Err, both the panic text and the peer error must
    /// appear in the returned error.
    #[test]
    fn run_jobs_concurrently_sweep_appends_peer_error() {
        let _guard = RUN_JOBS_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let jobs: Vec<Box<dyn FnOnce() -> Result<()> + Send>> = vec![
            Box::new(move || -> Result<()> { panic!("probe boom panic") }),
            Box::new(move || -> Result<()> {
                std::thread::sleep(std::time::Duration::from_millis(300));
                Err(anyhow!("setup failed"))
            }),
        ];
        let err = run_jobs_concurrently(jobs, || false).unwrap_err();
        let msg = format!("{err:#}");
        assert!(msg.contains("probe boom panic"), "{msg}");
        assert!(msg.contains("setup failed"), "{msg}");
        assert!(msg.starts_with("stack probe(s) panicked: "), "{msg}");
        PROBE_ABORT.store(false, Ordering::Relaxed);
    }

    /// R23-B1: when a probe ends Ok and several peers error during
    /// wind-down, all peer errors (first + rest) must be surfaced, and the
    /// generic "stopped without a signal" text must not appear.
    #[test]
    fn run_jobs_concurrently_ok_drains_all_peer_errors() {
        let _guard = RUN_JOBS_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let jobs: Vec<Box<dyn FnOnce() -> Result<()> + Send>> = vec![
            Box::new(move || -> Result<()> { Ok(()) }),
            Box::new(move || -> Result<()> {
                std::thread::sleep(std::time::Duration::from_millis(50));
                Err(anyhow!("boom-A"))
            }),
            Box::new(move || -> Result<()> {
                std::thread::sleep(std::time::Duration::from_millis(60));
                Err(anyhow!("boom-C"))
            }),
        ];
        let err = run_jobs_concurrently(jobs, || false).unwrap_err();
        let msg = format!("{err:#}");
        assert!(msg.contains("boom-A"), "{msg}");
        assert!(msg.contains("boom-C"), "{msg}");
        assert!(!msg.contains("stopped without a signal"), "{msg}");
        PROBE_ABORT.store(false, Ordering::Relaxed);
    }

    /// A probe ending cleanly on its own is an error: peers are aborted and
    /// joined, and the error carries the "stopped without a signal" text.
    #[test]
    fn run_jobs_concurrently_clean_ok_errors_and_joins_peers() {
        let _guard = RUN_JOBS_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let start = std::time::Instant::now();
        let done = Arc::new(AtomicBool::new(false));
        let done_flag = Arc::clone(&done);
        let jobs: Vec<Box<dyn FnOnce() -> Result<()> + Send>> = vec![
            Box::new(move || -> Result<()> { Ok(()) }),
            Box::new(move || -> Result<()> {
                while !crate::cli::stack_cmd::probe_abort_requested() {
                    std::thread::sleep(std::time::Duration::from_millis(100));
                }
                done_flag.store(true, Ordering::Relaxed);
                Ok(())
            }),
        ];
        let err = run_jobs_concurrently(jobs, || false).unwrap_err();
        let elapsed = start.elapsed();
        assert!(
            format!("{err:#}").contains("stopped without a signal"),
            "{err:#}"
        );
        assert!(done.load(Ordering::Relaxed), "sibling joined and exited");
        assert!(
            elapsed < std::time::Duration::from_millis(500),
            "took {elapsed:?}"
        );
        PROBE_ABORT.store(false, Ordering::Relaxed);
    }

    /// Control: an interrupt that fires as a job returns Ok keeps the result Ok.
    #[test]
    fn run_jobs_concurrently_interrupt_at_clean_ok_is_ok() {
        let _guard = RUN_JOBS_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let flag = Arc::new(AtomicBool::new(false));
        let job_flag = Arc::clone(&flag);
        let interrupt_flag = Arc::clone(&flag);
        let jobs: Vec<Box<dyn FnOnce() -> Result<()> + Send>> =
            vec![Box::new(move || -> Result<()> {
                job_flag.store(true, Ordering::Relaxed);
                Ok(())
            })];
        let result = run_jobs_concurrently(jobs, move || interrupt_flag.load(Ordering::Relaxed));
        assert!(result.is_ok(), "{result:?}");
    }

    /// A panicking job under an immediate interrupt is still Ok (user interrupt
    /// semantics); the panic is only logged to stderr, which unit tests cannot
    /// capture — this test asserts the Ok contract (R16-1).
    #[test]
    fn run_jobs_concurrently_panic_job_interrupt_still_ok() {
        let _guard = RUN_JOBS_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let jobs: Vec<Box<dyn FnOnce() -> Result<()> + Send>> =
            vec![Box::new(move || -> Result<()> {
                panic!("probe boom panic")
            })];
        let result = run_jobs_concurrently(jobs, || true);
        assert!(result.is_ok(), "{result:?}");
    }

    /// R26-E2P: the interrupt arm must drain queued peer errors; the counter
    /// is the only observable (eprintln is hidden by libtest capture).
    /// Removing the drain loop leaves the counter at 0, failing this test
    /// (negative control built in by asserting the delta).
    #[test]
    fn run_jobs_concurrently_interrupt_drains_queued_errors() {
        let _guard = RUN_JOBS_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let done = Arc::new(AtomicBool::new(false));
        let done_flag = Arc::clone(&done);
        let jobs: Vec<Box<dyn FnOnce() -> Result<()> + Send>> = vec![
            Box::new(move || -> Result<()> { Err(anyhow!("boom")) }),
            Box::new(move || -> Result<()> {
                std::thread::sleep(std::time::Duration::from_millis(200));
                done_flag.store(true, Ordering::Relaxed);
                Ok(())
            }),
        ];
        let before = INTERRUPT_DRAIN_REPORTED.load(Ordering::SeqCst);
        let result = run_jobs_concurrently(jobs, || true);
        assert!(result.is_ok(), "{result:?}");
        assert!(
            done.load(Ordering::Relaxed),
            "slow job finished before return"
        );
        assert_eq!(
            INTERRUPT_DRAIN_REPORTED.load(Ordering::SeqCst) - before,
            1,
            "interrupt arm must report the one queued error"
        );
    }

    // ---- Round 12 / R11-8: probe point renumbering ----

    fn blank_point(index: u32, enter_key: u32, exit_offset: u64) -> UprobeArgs {
        UprobeArgs {
            index,
            enter_key,
            exit_offset,
            ..Default::default()
        }
    }

    fn blank_probe() -> ProbeConfig {
        ProbeConfig {
            sconfig: crate::config::SConfig::default(),
            lib_name: String::new(),
            library: String::new(),
            symbol: String::new(),
            offset: 0,
            real_file_path: String::new(),
            non_elf_offset: 0,
        }
    }

    /// N3: a plain on-disk `ResolvedLib` for `-w` test fixtures (no APK).
    fn resolved_lib(path: &str) -> ResolvedLib {
        ResolvedLib {
            lib_path: path.to_string(),
            real_file_path: path.to_string(),
            non_elf_offset: 0,
        }
    }

    /// The invariant the BPF side relies on: `point.index` equals its position
    /// in the probe's vec. Round 14 / R13-3: a lone non-zero `enter_key` (a
    /// companion whose main is gone — no `exit_offset` point carries that
    /// key) is an ORPHAN, not a main: it gets `0` (C pass branch, live
    /// registers), NOT `pos + 1` (C SAVE branch, which would store exit-time
    /// registers as if they were entry-time ones). The round-12 expectation
    /// `[1, 0, 3]` pinned the buggy fresh-key behaviour.
    #[test]
    fn renumber_probe_points_aligns_index_and_enter_key() {
        let mut probes: Vec<(ProbeConfig, Vec<UprobeArgs>)> = vec![
            (
                blank_probe(),
                vec![
                    blank_point(1, 2, 0),
                    blank_point(4, 0, 0),
                    blank_point(9, 10, 0),
                ],
            ),
            (blank_probe(), vec![blank_point(3, 7, 0)]),
        ];
        renumber_probe_points(&mut probes);
        let points = &probes[0].1;
        let idx: Vec<u32> = points.iter().map(|p| p.index).collect();
        let keys: Vec<u32> = points.iter().map(|p| p.enter_key).collect();
        assert_eq!(idx, vec![0, 1, 2]);
        assert_eq!(
            keys,
            vec![0, 0, 0],
            "orphaned enter_keys go to 0 (C pass branch), zeros stay zero"
        );
        assert_eq!(probes[1].1[0].index, 0);
        assert_eq!(probes[1].1[0].enter_key, 0);
    }

    /// A companion exit point keeps its main point's `enter_key` (C pairs by
    /// key, not by position — `stack.c:59-70`): main at pos 0 → key 1,
    /// companion at pos 1 → key 1 too; the second main at pos 3 → key 4,
    /// its companion at pos 4 → key 4.
    #[test]
    fn renumber_probe_points_keeps_companion_enter_key_pairing() {
        let mut probes: Vec<(ProbeConfig, Vec<UprobeArgs>)> = vec![(
            blank_probe(),
            vec![
                blank_point(0, 5, 0x40), // main (exit companion follows)
                blank_point(1, 5, 0),    // companion
                blank_point(2, 0, 0),    // plain point, no exit
                blank_point(3, 9, 0x20), // main
                blank_point(4, 9, 0),    // companion
            ],
        )];
        renumber_probe_points(&mut probes);
        let points = &probes[0].1;
        let idx: Vec<u32> = points.iter().map(|p| p.index).collect();
        let keys: Vec<u32> = points.iter().map(|p| p.enter_key).collect();
        assert_eq!(idx, vec![0, 1, 2, 3, 4]);
        assert_eq!(keys, vec![1, 1, 0, 4, 4]);
    }

    /// Round 14 / R13-3: the parser's REAL layout is non-adjacent —
    /// `parse_hook_point` appends ALL companions at the end
    /// (`[main1, main2, comp1, comp2]`), never interleaved. The round-12
    /// adjacency assumption mis-paired these: `comp1` LOADed `main2`'s
    /// registers and `comp2` took the SAVE branch with exit-time registers.
    /// Pairing must follow the companions' ORIGINAL `enter_key`, so the keys
    /// stay `[1, 2, 1, 2]`. (The adjacent-layout test above stays as
    /// regression, but it no longer counts as evidence that the real layout
    /// is covered.)
    #[test]
    fn renumber_probe_points_pairs_non_adjacent_companions_by_original_key() {
        crate::argtype::init_argtypes();
        let points = crate::config::point_parser::parse_hook_point(
            &["foo[ptr]0x20".to_string(), "bar[ptr]0x30".to_string()],
            "/lib/libc.so",
            false,
        )
        .unwrap();
        // Real parser layout: mains first, companions appended at the end.
        assert_eq!(points.len(), 4);
        assert_eq!(
            points.iter().map(|p| p.name.as_str()).collect::<Vec<_>>(),
            vec!["foo", "bar", "0x20", "0x30"]
        );
        let mut probes: Vec<(ProbeConfig, Vec<UprobeArgs>)> = vec![(blank_probe(), points)];
        renumber_probe_points(&mut probes);
        let points = &probes[0].1;
        let idx: Vec<u32> = points.iter().map(|p| p.index).collect();
        let keys: Vec<u32> = points.iter().map(|p| p.enter_key).collect();
        assert_eq!(idx, vec![0, 1, 2, 3]);
        assert_eq!(
            keys,
            vec![1, 2, 1, 2],
            "each companion keeps its own main's key"
        );
    }

    /// Scenario A: a 3-point dev file produces one probe per point; each
    /// probe's single point must carry index 0 (= its position), not its file
    /// position (1/2), which used to make probes 2+ look up the wrong map key.
    /// Offset points keep the empty stub library ELF-free.
    #[test]
    fn build_probes_renumbers_dev_points() {
        crate::argtype::init_argtypes();
        let dir = std::env::temp_dir().join(format!("stackplz-dev-renum-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("libnative-lib.so"), b"").unwrap();
        let cfg = temp_cfg_path("dev-renum");
        std::fs::write(
            &cfg,
            r#"{"type": "uprobe", "library": "libnative-lib.so", "points": [
                {"name": "0x10", "params": []},
                {"name": "0x20", "params": []},
                {"name": "0x30", "params": []}
            ]}"#,
        )
        .unwrap();
        let target = TargetConfig {
            library_dirs: vec![dir.to_string_lossy().to_string()],
            ..Default::default()
        };
        let probes = build_probes(&global_with_configs(vec![cfg.clone()]), &target, None).unwrap();
        assert_eq!(probes.len(), 3, "one probe per dev point");
        for (i, (_, points)) in probes.iter().enumerate() {
            assert_eq!(points.len(), 1);
            assert_eq!(
                points[0].index, 0,
                "probe {i} point index must equal its position"
            );
        }
        std::fs::remove_file(&cfg).unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// Scenario B: `dispatch_w_points` keeps stale indexes on the remaining
    /// `-w` points (e.g. `openat` at index 1 after a bound `write` was
    /// removed); the `-w` branch renumbers them to 0..m-1 and remaps
    /// `enter_key`. Round 14 / R13-3: the stale keys here are orphans (no
    /// `exit_offset` main carries them), so they go to `0` (C pass branch),
    /// not to `pos + 1` (C SAVE branch) as round 12 pinned. FIX1: the
    /// points use distinct offsets so the cross-probe dedup (by final
    /// attach target) keeps all three — the test is about renumbering.
    #[test]
    fn build_probes_renumbers_w_points_remaining() {
        let mut p1 = blank_point(1, 3, 0);
        p1.offset = 0x10;
        let mut p2 = blank_point(4, 0, 0);
        p2.offset = 0x20;
        let mut p3 = blank_point(7, 8, 0);
        p3.offset = 0x30;
        let w_points = Some((resolved_lib("libtest.so"), vec![p1, p2, p3]));
        let probes =
            build_probes(&GlobalConfig::default(), &TargetConfig::default(), w_points).unwrap();
        assert_eq!(probes.len(), 1);
        let points = &probes[0].1;
        let idx: Vec<u32> = points.iter().map(|p| p.index).collect();
        let keys: Vec<u32> = points.iter().map(|p| p.enter_key).collect();
        assert_eq!(idx, vec![0, 1, 2]);
        assert_eq!(keys, vec![0, 0, 0]);
    }

    /// R15-5 / R15-7: remaining `-w` points and `-c` dev uprobe points must
    /// merge — the `-w` branch used to return early, silently dropping every
    /// `-c` probe. Offset points keep the empty stub libraries ELF-free.
    #[test]
    fn build_probes_merges_w_points_with_dev_config() {
        crate::argtype::init_argtypes();
        let dir = std::env::temp_dir().join(format!("stackplz-merge-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("libnative-lib.so"), b"").unwrap();
        let cfg = temp_cfg_path("merge");
        std::fs::write(
            &cfg,
            r#"{"type": "uprobe", "library": "libnative-lib.so", "points": [
                {"name": "0x10", "params": []},
                {"name": "0x20", "params": []}
            ]}"#,
        )
        .unwrap();
        let lib = "libtest.so";
        let w_points = Some((
            resolved_lib(lib),
            crate::config::point_parser::parse_hook_point(&["0x30".to_string()], lib, false)
                .unwrap(),
        ));
        let target = TargetConfig {
            library_dirs: vec![dir.to_string_lossy().to_string()],
            ..Default::default()
        };
        let probes =
            build_probes(&global_with_configs(vec![cfg.clone()]), &target, w_points).unwrap();
        assert_eq!(probes.len(), 3, "-w probe + one probe per dev point");
        let mut names: Vec<String> = probes
            .iter()
            .flat_map(|(_, points)| points.iter().map(|p| p.name.clone()))
            .collect();
        names.sort();
        assert_eq!(names, ["0x10", "0x20", "0x30"]);
        std::fs::remove_file(&cfg).unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// R15-5: with no remaining `-w` points (all bound — `w_points` None plus
    /// `global.hook_point` set), the pre-P1 fallback used to resurrect the
    /// bound points via `hook_point`; it must now be ignored and only the
    /// `-c` dev points survive, with no `bind_syscall` point anywhere.
    #[test]
    fn build_probes_none_no_resurrection_of_bound_hook_points() {
        crate::argtype::init_argtypes();
        let dir = std::env::temp_dir().join(format!("stackplz-none-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("libnative-lib.so"), b"").unwrap();
        let cfg = temp_cfg_path("none");
        std::fs::write(
            &cfg,
            r#"{"type": "uprobe", "library": "libnative-lib.so", "points": [
                {"name": "0x20", "params": []}
            ]}"#,
        )
        .unwrap();
        let global = GlobalConfig {
            hook_point: vec!["write[int]s".to_string()],
            ..global_with_configs(vec![cfg.clone()])
        };
        let target = TargetConfig {
            library_dirs: vec![dir.to_string_lossy().to_string()],
            ..Default::default()
        };
        let probes = build_probes(&global, &target, None).unwrap();
        assert_eq!(probes.len(), 1, "only the -c probe survives");
        let points: Vec<&UprobeArgs> = probes.iter().flat_map(|(_, ps)| ps.iter()).collect();
        assert_eq!(points.len(), 1);
        assert_eq!(points[0].offset, 0x20);
        assert!(
            points.iter().all(|p| !p.bind_syscall),
            "no resurrected bound point"
        );
        std::fs::remove_file(&cfg).unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// Two dev files must not collide: every probe keeps the invariant
    /// `index == pos` regardless of which file (or position within it) it came
    /// from.
    #[test]
    fn build_probes_two_dev_files_no_collision() {
        crate::argtype::init_argtypes();
        let dir = std::env::temp_dir().join(format!("stackplz-dev2-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("liba.so"), b"").unwrap();
        std::fs::write(dir.join("libb.so"), b"").unwrap();
        let cfg_a = temp_cfg_path("dev-a");
        let cfg_b = temp_cfg_path("dev-b");
        std::fs::write(
            &cfg_a,
            r#"{"type": "uprobe", "library": "liba.so", "points": [
                {"name": "0x10", "params": []},
                {"name": "0x20", "params": []}
            ]}"#,
        )
        .unwrap();
        std::fs::write(
            &cfg_b,
            r#"{"type": "uprobe", "library": "libb.so", "points": [
                {"name": "0x30", "params": []}
            ]}"#,
        )
        .unwrap();
        let target = TargetConfig {
            library_dirs: vec![dir.to_string_lossy().to_string()],
            ..Default::default()
        };
        let probes = build_probes(
            &global_with_configs(vec![cfg_a.clone(), cfg_b.clone()]),
            &target,
            None,
        )
        .unwrap();
        assert_eq!(probes.len(), 3);
        for (i, (_, points)) in probes.iter().enumerate() {
            assert_eq!(points.len(), 1);
            assert_eq!(points[0].index, 0, "probe {i}");
        }
        std::fs::remove_file(&cfg_a).unwrap();
        std::fs::remove_file(&cfg_b).unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// Shared dev-point harness: writes a temp config with `points`, resolves a
    /// temp library, and returns the `build_probes` result.
    fn build_dev_probes(
        tag: &str,
        points_json: &str,
    ) -> anyhow::Result<Vec<(ProbeConfig, Vec<UprobeArgs>)>> {
        crate::argtype::init_argtypes();
        let dir = std::env::temp_dir().join(format!("stackplz-{tag}-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("libnative-lib.so"), b"").unwrap();
        let cfg = temp_cfg_path(tag);
        std::fs::write(
            &cfg,
            format!(
                r#"{{"type": "uprobe", "library": "libnative-lib.so", "points": {points_json}}}"#
            ),
        )
        .unwrap();
        let target = TargetConfig {
            library_dirs: vec![dir.to_string_lossy().to_string()],
            ..Default::default()
        };
        let result = build_probes(&global_with_configs(vec![cfg.clone()]), &target, None);
        std::fs::remove_file(&cfg).unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
        result
    }

    /// R11-1: an unknown signal name in a dev config must fail loudly instead
    /// of silently becoming 0 (no signal).
    #[test]
    fn build_probes_dev_config_rejects_unknown_signal() {
        let err = build_dev_probes(
            "dev-sig",
            r#"[{"name": "sym", "signal": "SIGBOGUS", "params": []}]"#,
        )
        .unwrap_err();
        assert!(format!("{err:#}").contains("unknown signal"), "{err:#}");
    }

    /// R11-1: numeric signals stay accepted in dev configs (documented
    /// extension — same as `parse_signal_name("19") == 19`). Offset point
    /// keeps the empty stub library ELF-free.
    #[test]
    fn build_probes_dev_config_numeric_signal() {
        let probes = build_dev_probes(
            "dev-sig-num",
            r#"[{"name": "0x40", "signal": "19", "params": []}]"#,
        )
        .unwrap();
        let points: Vec<&UprobeArgs> = probes.iter().flat_map(|(_, ps)| ps.iter()).collect();
        assert_eq!(points[0].kill_signal, 19, "raw number signal");
    }

    /// R11-2: uppercase `0X…` is a symbol, never an offset (policy: only
    /// lowercase `0x` marks an offset; Go's `HasPrefix(..., "0x")` behaves the
    /// same). Direct unit check (a symbol point would need a real ELF to
    /// resolve, so we assert the parse shape without touching build_probes).
    #[test]
    fn build_probes_dev_config_uppercase_0x_is_symbol() {
        crate::argtype::init_argtypes();
        let point = PointConfig {
            name: "0X10".to_string(),
            signal: String::new(),
            params: Vec::new(),
        };
        let ua = dev_point_to_uprobe_args(
            &resolved_lib("libnative-lib.so"),
            0,
            &point,
            &crate::logger::Logger::new(""),
        )
        .unwrap();
        assert_eq!(ua.symbol, "0X10");
        assert_eq!(ua.offset, 0);
    }

    /// R12-2: a two-segment dev name `symbol+0xoffset` parses to a point that
    /// keeps both attach attributes (the old code copied both into a
    /// `ProbeConfig` and `check()` rejected the pair with "set symbol or
    /// offset, not both"). Direct unit check: a symbol point would need a
    /// real ELF to resolve, so we assert the parse shape without touching
    /// build_probes.
    #[test]
    fn build_probes_dev_two_segment_symbol_offset_loads() {
        crate::argtype::init_argtypes();
        let point = PointConfig {
            name: "open+0x10".to_string(),
            signal: String::new(),
            params: Vec::new(),
        };
        let ua = dev_point_to_uprobe_args(
            &resolved_lib("libnative-lib.so"),
            0,
            &point,
            &crate::logger::Logger::new(""),
        )
        .unwrap();
        assert_eq!(ua.symbol, "open");
        assert_eq!(ua.offset, 0x10);
    }

    /// R12-2: uppercase `0X` in a two-segment offset is rejected loudly with
    /// the master gate wording (it used to be silently hex-parsed).
    #[test]
    fn build_probes_dev_uppercase_0x_offset_errors() {
        let err =
            build_dev_probes("dev-0X-off", r#"[{"name": "open+0X10", "params": []}]"#).unwrap_err();
        assert!(format!("{err:#}").contains("must start with 0x"), "{err:#}");
    }

    /// R11-3: a master config whose offsets contain an uppercase `0X` entry
    /// must fail loudly (it used to be silently skipped).
    #[test]
    fn build_probes_master_uppercase_0x_offset_errors() {
        let dir = std::env::temp_dir().join(format!("stackplz-master-0X-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("bionic")).unwrap();
        std::fs::write(dir.join("bionic/libc.so"), b"").unwrap();
        let cfg = temp_cfg_path("master-0X");
        std::fs::write(
            &cfg,
            format!(
                r#"{{"library_dirs": [{}], "libs": [{{"library": "bionic/libc.so", "disable": false, "configs": [{{"symbols": [], "offsets": ["0X10"]}}]}}]}}"#,
                serde_json::to_string(&dir.to_string_lossy()).unwrap()
            ),
        )
        .unwrap();
        let global = global_with_configs(vec![cfg.clone()]);
        let err = build_probes(&global, &TargetConfig::default(), None).unwrap_err();
        assert!(format!("{err:#}").contains("must start with 0x"), "{err:#}");
        std::fs::remove_file(&cfg).unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// R11-3: mixed `["0X10", "0x20"]` errors loudly too — no silent partial
    /// drop of the uppercase entry.
    #[test]
    fn build_probes_master_mixed_case_offsets_error() {
        let dir = std::env::temp_dir().join(format!("stackplz-master-mix-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("bionic")).unwrap();
        std::fs::write(dir.join("bionic/libc.so"), b"").unwrap();
        let cfg = temp_cfg_path("master-mix");
        std::fs::write(
            &cfg,
            format!(
                r#"{{"library_dirs": [{}], "libs": [{{"library": "bionic/libc.so", "disable": false, "configs": [{{"symbols": [], "offsets": ["0X10", "0x20"]}}]}}]}}"#,
                serde_json::to_string(&dir.to_string_lossy()).unwrap()
            ),
        )
        .unwrap();
        let global = global_with_configs(vec![cfg.clone()]);
        let err = build_probes(&global, &TargetConfig::default(), None).unwrap_err();
        assert!(format!("{err:#}").contains("must start with 0x"), "{err:#}");
        std::fs::remove_file(&cfg).unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// R11-3: lowercase `0x` offsets still attach (gate is not over-strict).
    #[test]
    fn build_probes_master_lowercase_offset_loads() {
        let dir = std::env::temp_dir().join(format!("stackplz-master-ok-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("bionic")).unwrap();
        std::fs::write(dir.join("bionic/libc.so"), b"").unwrap();
        let cfg = temp_cfg_path("master-ok");
        std::fs::write(
            &cfg,
            format!(
                r#"{{"library_dirs": [{}], "libs": [{{"library": "bionic/libc.so", "disable": false, "configs": [{{"symbols": [], "offsets": ["0x20"]}}]}}]}}"#,
                serde_json::to_string(&dir.to_string_lossy()).unwrap()
            ),
        )
        .unwrap();
        let global = global_with_configs(vec![cfg.clone()]);
        let probes = build_probes(&global, &TargetConfig::default(), None).unwrap();
        assert_eq!(probes.len(), 1);
        assert_eq!(probes[0].0.offset, 0x20);
        std::fs::remove_file(&cfg).unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
    }

    // ---- FIX1 R-N3A3: cross-probe dedup ----

    /// P1: two `-c` master config files, each attaching the same library offset,
    /// collapse to one attach — the old attach-loop dedup could only see
    /// duplicates within a single probe.
    #[test]
    fn build_probes_cross_probe_dedup_collapses_same_address() {
        crate::argtype::init_argtypes();
        let dir = std::env::temp_dir().join(format!("stackplz-xpdup-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("bionic")).unwrap();
        std::fs::write(dir.join("bionic/libc.so"), b"").unwrap();
        let cfg_a = temp_cfg_path("xpdup-a");
        let cfg_b = temp_cfg_path("xpdup-b");
        let json = format!(
            r#"{{"library_dirs": [{}], "libs": [{{"library": "bionic/libc.so", "disable": false, "configs": [{{"symbols": [], "offsets": ["0x20"]}}]}}]}}"#,
            serde_json::to_string(&dir.to_string_lossy()).unwrap()
        );
        std::fs::write(&cfg_a, &json).unwrap();
        std::fs::write(&cfg_b, &json).unwrap();
        let probes = build_probes(
            &global_with_configs(vec![cfg_a.clone(), cfg_b.clone()]),
            &TargetConfig::default(),
            None,
        )
        .unwrap();
        let points: Vec<&UprobeArgs> = probes.iter().flat_map(|(_, ps)| ps.iter()).collect();
        assert_eq!(
            points.len(),
            1,
            "same address across two probes attaches once"
        );
        std::fs::remove_file(&cfg_a).unwrap();
        std::fs::remove_file(&cfg_b).unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// P1 dev shape: two same-offset points in one dev file each build their own
    /// probe; the cross-probe dedup collapses them to one attach.
    #[test]
    fn build_probes_dev_config_cross_probe_dedup_same_offset() {
        let probes = build_dev_probes(
            "dev-xpdup",
            r#"[{"name": "0x20", "signal": "", "params": []},
                 {"name": "0x20", "signal": "", "params": []}]"#,
        )
        .unwrap();
        let points: Vec<&UprobeArgs> = probes.iter().flat_map(|(_, ps)| ps.iter()).collect();
        assert_eq!(
            points.len(),
            1,
            "duplicate offset in dev config attaches once"
        );
    }

    /// P1 `-w` shape: `-w` remaining points merge with a `-c` probe; a duplicate
    /// address across the two sources attaches once.
    #[test]
    fn build_probes_w_points_cross_probe_dedup_same_address() {
        crate::argtype::init_argtypes();
        let dir = std::env::temp_dir().join(format!("stackplz-wxpdup-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let lib = dir.join("libnative-lib.so");
        std::fs::write(&lib, b"").unwrap();
        // `-w` point at offset 0x20 (canonical path so it matches the dev side).
        let lib_canon = std::fs::canonicalize(&lib)
            .unwrap()
            .to_string_lossy()
            .into_owned();
        let mut w_point = UprobeArgs::new();
        w_point.offset = 0x20;
        let resolved = resolved_lib(&lib_canon);
        // `-c` dev file with the same offset.
        let cfg = temp_cfg_path("w-xpdup");
        std::fs::write(
            &cfg,
            r#"{"type": "uprobe", "library": "libnative-lib.so", "points": [{"name": "0x20", "signal": "", "params": []}]}"#,
        )
        .unwrap();
        let target = TargetConfig {
            library_dirs: vec![dir.to_string_lossy().to_string()],
            ..Default::default()
        };
        let probes = build_probes(
            &global_with_configs(vec![cfg.clone()]),
            &target,
            Some((resolved, vec![w_point])),
        )
        .unwrap();
        let points: Vec<&UprobeArgs> = probes.iter().flat_map(|(_, ps)| ps.iter()).collect();
        assert_eq!(points.len(), 1, "-w and -c same address attaches once");
        std::fs::remove_file(&cfg).unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// R-N3A3-2 / FIX2 R-FIX1-2: when a SAVE main is dropped as a duplicate,
    /// its exit companion (LOAD, same `enter_key`) is dropped with it. The
    /// companion sits at a *different* attach target (0x30) than the dropped
    /// main (0x20), so it can only be dropped by the key pairing — never by a
    /// pass-1 target collision.
    #[test]
    fn dedup_cross_probe_drops_companion_with_dropped_main() {
        let mut probes: Vec<(ProbeConfig, Vec<UprobeArgs>)> = vec![
            // First-seen SAVE main at offset 0x20.
            (blank_probe(), vec![blank_point(0, 1, 0x20)]),
            (
                blank_probe(),
                vec![
                    // Duplicate SAVE main at the same address/role.
                    blank_point(0, 1, 0x20),
                    // Its exit companion: LOAD, same enter_key, different target.
                    UprobeArgs {
                        offset: 0x30,
                        name: "exit0".to_string(),
                        ..blank_point(1, 1, 0)
                    },
                ],
            ),
        ];
        let logger = crate::logger::Logger::new("");
        dedup_cross_probe_targets(&mut probes, &logger).unwrap();
        assert_eq!(probes[0].1.len(), 1, "first-seen main kept");
        assert_eq!(
            probes[1].1.len(),
            0,
            "duplicate main and its companion both dropped"
        );
    }

    /// FIX2 R-FIX1-1: a SAVE main and a LOAD companion at the same address are
    /// different operations, not duplicates — both survive. (Both points carry
    /// an explicit `offset: 0x20`: `blank_point` leaves `offset` at Default 0,
    /// so a bare `blank_point(0, 1, 0x20)` would sit at target 0 and this test
    /// would pass vacuously without exercising dedup at all.)
    #[test]
    fn dedup_cross_probe_keeps_save_main_and_load_companion_same_address() {
        let mut probes: Vec<(ProbeConfig, Vec<UprobeArgs>)> = vec![
            (
                blank_probe(),
                vec![UprobeArgs {
                    offset: 0x20,
                    ..blank_point(0, 1, 0x20)
                }],
            ),
            (
                blank_probe(),
                vec![UprobeArgs {
                    offset: 0x20,
                    ..blank_point(0, 5, 0)
                }],
            ),
        ];
        let logger = crate::logger::Logger::new("");
        dedup_cross_probe_targets(&mut probes, &logger).unwrap();
        assert_eq!(probes[0].1.len(), 1, "SAVE main kept");
        assert_eq!(probes[1].1.len(), 1, "LOAD companion kept");
    }

    /// FIX2 R-FIX1-1: two SAVE mains at the same address are a real duplicate —
    /// the later one is dropped (existing behaviour preserved).
    #[test]
    fn dedup_cross_probe_drops_second_save_same_address() {
        let mut probes: Vec<(ProbeConfig, Vec<UprobeArgs>)> = vec![
            (blank_probe(), vec![blank_point(0, 1, 0x20)]),
            (blank_probe(), vec![blank_point(0, 1, 0x20)]),
        ];
        let logger = crate::logger::Logger::new("");
        dedup_cross_probe_targets(&mut probes, &logger).unwrap();
        assert_eq!(probes[0].1.len(), 1, "first SAVE kept");
        assert_eq!(probes[1].1.len(), 0, "second SAVE dropped");
    }

    /// FIX2 R-FIX1-1: LOAD companions dedup among themselves by `enter_key` —
    /// the same key twice collapses to one, different keys (different mains)
    /// both survive.
    #[test]
    fn dedup_cross_probe_drops_identical_load_companions_keeps_distinct() {
        let mut probes: Vec<(ProbeConfig, Vec<UprobeArgs>)> = vec![(
            blank_probe(),
            vec![
                UprobeArgs {
                    offset: 0x20,
                    ..blank_point(1, 5, 0)
                },
                UprobeArgs {
                    offset: 0x20,
                    ..blank_point(1, 7, 0)
                },
                UprobeArgs {
                    offset: 0x20,
                    ..blank_point(1, 5, 0)
                },
            ],
        )];
        let logger = crate::logger::Logger::new("");
        dedup_cross_probe_targets(&mut probes, &logger).unwrap();
        assert_eq!(
            probes[0].1.len(),
            2,
            "same key collapses, different keys kept"
        );
    }

    /// FIX2 R-FIX1-5: the skip warning is a pure function that names the
    /// dropped point, its args, and its kill_signal — both paths (duplicate
    /// attach and exit companion) carry the same details.
    #[test]
    fn skip_warning_names_point_args_and_signal() {
        let mut point = blank_point(0, 1, 0x20);
        point.name = "memcpy_enter".to_string();
        point.point_args.push(PointArg::new_uprobe("arg_0", 0, 0));
        point.point_args.push(PointArg::new_uprobe("arg_1", 0, 1));
        point.kill_signal = 9;

        let dup = skip_warning("duplicate attach to", "/lib/libc.so", 0x20, &point);
        assert!(dup.contains("memcpy_enter"), "{dup}");
        assert!(dup.contains("arg_0, arg_1"), "{dup}");
        assert!(dup.contains("kill_signal 9"), "{dup}");

        let comp = skip_warning(
            "exit companion of dropped main",
            "/lib/libc.so",
            0x30,
            &point,
        );
        assert!(comp.contains("exit companion of dropped main"), "{comp}");
        assert!(comp.contains("memcpy_enter"), "{comp}");
        assert!(comp.contains("arg_0, arg_1"), "{comp}");
        assert!(comp.contains("kill_signal 9"), "{comp}");
    }

    /// Different libraries with the same offset are distinct attach targets —
    /// both kept (no cross-library dedup).
    #[test]
    fn dedup_cross_probe_keeps_same_offset_different_libs() {
        let mut probes: Vec<(ProbeConfig, Vec<UprobeArgs>)> = vec![
            (
                ProbeConfig {
                    library: "/lib/liba.so".to_string(),
                    ..blank_probe()
                },
                vec![blank_point(0, 0, 0)],
            ),
            (
                ProbeConfig {
                    library: "/lib/libb.so".to_string(),
                    ..blank_probe()
                },
                vec![blank_point(0, 0, 0)],
            ),
        ];
        let logger = crate::logger::Logger::new("");
        dedup_cross_probe_targets(&mut probes, &logger).unwrap();
        assert_eq!(probes[0].1.len(), 1);
        assert_eq!(probes[1].1.len(), 1);
    }
}
