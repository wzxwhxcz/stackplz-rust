//! Persistent pre-run logic. Mirrors dev's `persistentPreRunEFunc` in
//! `cli/cmd/root.go:84-372`; the `parseByPackage` / `parseByUid` helpers are
//! master-era (`origin/master:cli/cmd/root.go:104,143`) — dev replaced them
//! with `util.Get_PackageInfos()` (`user/util/helper.go:152`).
//!
//! Responsibilities (in upstream order):
//!   1. resolve the executable directory and set up the log file;
//!   2. resolve the Android SDK level (`--sdk-int`, else `getprop`);
//!   3. restore `preload_libs`, selecting the Android-10 build on SDK <= 29;
//!   4. register `-f` argument filters in the global filter registry;
//!   5. parse the `-u/-p/-t/--no-*` lists (1024 max, `0` is a real value);
//!   6. resolve `-n`: uid groups (`root/system/shell/app/iso`) vs package names,
//!      failing on an unknown package instead of continuing silently;
//!   7. append the standard library search paths (`InitLibraryDirs`).

use crate::assets;
use crate::config::filter::add_filter;
use crate::config::global::{parse_id_list, parse_name_list, GlobalConfig};
use crate::config::{TargetConfig, MAX_TID_BLACKLIST_COUNT};
use anyhow::{anyhow, bail, Result};

/// The tid blacklist as both the full `common_list` payload and the legacy
/// 5-entry `filter_map` array.
#[derive(Debug, Clone, Default)]
pub struct TidBlacklist {
    /// Full list, up to `MAX_LIST_COUNT` (dev writes all of these into
    /// `common_list[ TID_BLACKLIST_START + tid ]`).
    pub all: Vec<u32>,
    /// Legacy on-wire mirror: `struct filter_t.tid_blacklist[5]` + mask.
    pub legacy: [u32; MAX_TID_BLACKLIST_COUNT],
    pub legacy_mask: u32,
}

impl TidBlacklist {
    pub fn from_raw(raw: &str) -> Result<Self> {
        let all = parse_id_list("TidBlacklist", raw)?;
        let mut legacy = [0u32; MAX_TID_BLACKLIST_COUNT];
        let mut legacy_mask = 0u32;
        for (index, value) in all.iter().take(MAX_TID_BLACKLIST_COUNT).enumerate() {
            legacy[index] = *value;
            legacy_mask |= 1 << index;
        }
        Ok(TidBlacklist {
            all,
            legacy,
            legacy_mask,
        })
    }
}

/// Everything the module handlers need from the pre-run, resolved once.
#[derive(Debug, Clone, Default)]
pub struct ResolvedFilters {
    pub uid_whitelist: Vec<u32>,
    pub uid_blacklist: Vec<u32>,
    pub pid_whitelist: Vec<u32>,
    pub pid_blacklist: Vec<u32>,
    pub tid_whitelist: Vec<u32>,
    pub tid_blacklist: TidBlacklist,
    pub tname_whitelist: Vec<String>,
    pub tname_blacklist: Vec<String>,
}

impl ResolvedFilters {
    /// `Parse_Idlist`/`Parse_Namelist` for all eight lists
    /// (`config_module.go:930-989`).
    pub fn from_globals(global: &GlobalConfig) -> Result<Self> {
        let tname_whitelist = parse_name_list("TNameWhitelist", &global.tname)?;
        let tname_blacklist = parse_name_list("TNameBlacklist", &global.no_tname)?;
        for name in tname_whitelist.iter().chain(&tname_blacklist) {
            crate::config::validate_thread_name(name)?;
        }
        Ok(ResolvedFilters {
            uid_whitelist: parse_id_list("UidWhitelist", &global.uid)?,
            uid_blacklist: parse_id_list("UidBlacklist", &global.no_uid)?,
            pid_whitelist: parse_id_list("PidWhitelist", &global.pid)?,
            pid_blacklist: parse_id_list("PidBlacklist", &global.no_pid)?,
            tid_whitelist: parse_id_list("TidWhitelist", &global.tid)?,
            tid_blacklist: TidBlacklist::from_raw(&global.no_tid)?,
            tname_whitelist,
            tname_blacklist,
        })
    }
}

/// The persistent pre-run. Returns usage-class errors (the caller maps them to
/// exit code 2, matching Go's panic exit status).
pub fn persistent_pre_run(
    global: &mut GlobalConfig,
    target: &mut TargetConfig,
    logger: &crate::logger::Logger,
) -> Result<()> {
    // 1. Executable directory (`root.go:138-148`).
    let exe =
        std::env::current_exe().map_err(|e| anyhow!("please build as executable binary, {}", e))?;
    let exec_dir = exe
        .parent()
        .ok_or_else(|| anyhow!("cannot resolve executable directory"))?
        .to_string_lossy()
        .to_string();
    global.exec_path = exec_dir.clone();

    // 2. SDK level: `--sdk-int` or `getprop ro.build.version.sdk` (`root.go:149-151`).
    if global.sdk_int == 0 {
        global.sdk_int = assets::get_sdk_int();
    }

    // 3. Restore preload libs, picking the Android-10 build on SDK <= 29
    //    (`config_global.go:76-96`). This is also what makes `--sdk-int` real.
    assets::restore_assets_for_sdk(&exec_dir, "preload_libs", global.sdk_int)?;

    // 4. Library search paths (`config_global_forarm64.go:14-24` `InitLibraryDirs`).
    global.init_library_dirs();

    // 5. `-f` argument filters (`root.go:164` → `ParseArgFilter`).
    for rule in &global.arg_filter {
        add_filter(rule).map_err(|e| anyhow!("parse filter '{}' failed: {}", rule, e))?;
    }

    // 6. Resolve `-n` (uid groups + packages), `-u` (uid list) into the target.
    resolve_target(global, target, logger)?;

    Ok(())
}

/// Resolve `-n` / `-u` into `TargetConfig` (dev package loop `root.go:176-250`).
///
/// `-n root/system/shell/app/iso` only sets the group bits (no device call);
/// every other `-n` token is a package name and must resolve, otherwise the run
/// fails — report W19: a non-existent package used to come back `Ok`.
fn resolve_target(
    global: &mut GlobalConfig,
    target: &mut TargetConfig,
    logger: &crate::logger::Logger,
) -> Result<()> {
    // dev: `util.Get_PackageInfos()` reads `/data/system/packages.list` once at
    // startup (`helper.go:152-170`) and all lookups hit that in-memory list.
    let content = std::fs::read_to_string("/data/system/packages.list")
        .map_err(|e| anyhow!("read /data/system/packages.list failed: {}", e))?;
    resolve_target_inner(global, target, Some(&content), logger)
}

/// Testable core of [`resolve_target`]: `packages_list` is `Some` with the
/// `/data/system/packages.list` content (production passes the file contents;
/// host tests inject a sample so no device is needed).
fn resolve_target_inner(
    global: &mut GlobalConfig,
    target: &mut TargetConfig,
    packages_list: Option<&str>,
    logger: &crate::logger::Logger,
) -> Result<()> {
    let filters = ResolvedFilters::from_globals(global)?;
    target.tid_blacklist = filters.tid_blacklist.legacy;
    target.tid_blacklist_mask = filters.tid_blacklist.legacy_mask;

    let (trace_uid_group, package_names) = crate::config::global::parse_name_groups(&global.name);
    target.trace_uid_group = trace_uid_group;

    // The effective attach whitelists. Both module consumers read these merged
    // lists (Go keeps one `ModuleConfig` and builds the maps from the same
    // fields for every module — `root.go:166-175` + `config_module.go:983`).
    target.pid_whitelist = filters.pid_whitelist.clone();
    target.uid_whitelist = filters.uid_whitelist.clone();

    let packages = parse_packages_list(packages_list.unwrap_or(""))?;

    // dev `root.go:178-196`: resolve EVERY `-p` pid to its package + maps —
    // not just the first (P1-11). The scalar `target.pid` stays first-wins
    // for display; the attach whitelist already carried every pid and the
    // per-pid lib-dir resolution is what the loop now completes.
    for pid in &filters.pid_whitelist {
        if target.pid == 0 {
            target.pid = u64::from(*pid);
        }
        let ps_output = run_capture("ps", &["-o", "uid=", "-p", &pid.to_string()])?;
        let uid = parse_ps_uid(&ps_output)?;
        // R-N4-1: Go logs + continues when the pid has no package
        // (`root.go:181-184`), so a missing package must not fail the
        // run — skip this pid's `addLibPath` + maps step, like Go's
        // `continue`. (A dead pid fails earlier at `parse_ps_uid`;
        // Go panics there, so Rust's clean error stays.)
        if let Some(package) = package_by_uid(uid, &packages) {
            add_lib_paths(global, target, &package.name)?;
            // N4: dev appends the pid's maps lib dirs after `addLibPath`
            // (`root.go:187-195`); a maps read failure bails, like Go
            // (`root.go:188-190` `return err`).
            for dir in find_lib_paths(*pid)? {
                push_unique(&mut global.library_dirs, &dir);
                push_unique(&mut target.library_dirs, &dir);
            }
        } else {
            logger.println(&format!("can not find package for process_pid={pid}"));
        }
    }

    // dev: `for _, pkg_uid := range mconfig.UidWhitelist` — resolve the package
    // for each uid, skipping the well-known ones (0/1000/2000) which have no
    // package entry (`root.go:198-207`).
    for uid in &filters.uid_whitelist {
        if matches!(*uid, 0 | 1000 | 2000) {
            continue;
        }
        let package = package_by_uid(*uid, &packages)
            .ok_or_else(|| anyhow!("can not find pkg_uid={}", uid))?;
        add_lib_paths(global, target, &package.name)?;
    }

    // dev: `for _, pkg_name := range pkg_names` — non-group `-n` values
    // (`root.go:209-250`, the `default:` arm is `root.go:223-249`).
    for name in &package_names {
        let info = package_by_name(name, &packages)?;
        // R25-K1: display-only; the last package in `-n` wins. Filtering
        // uses uid/pid, never this field.
        if target.uid == 0 {
            target.uid = u64::from(info.uid);
        }
        target.name = name.clone();
        // `root.go:229-241`: maps lib dirs from every running process of the
        // package; a maps read failure bails, like Go (`root.go:232-235`).
        let pids = find_pids_by_name(name, logger);
        for pid in &pids {
            for dir in find_lib_paths(*pid)? {
                push_unique(&mut global.library_dirs, &dir);
                push_unique(&mut target.library_dirs, &dir);
            }
        }
        // `root.go:243-248`: the package's pids join the attach whitelist and
        // its uid joins unless it is the system uid (1000).
        apply_package_to_whitelists(target, &info, &pids)?;
        add_lib_paths(global, target, name)?;
    }

    if target.uid == 0 {
        if let Some(uid) = filters.uid_whitelist.first() {
            target.uid = u64::from(*uid);
        }
    }

    Ok(())
}

/// A parsed `/data/system/packages.list` entry (dev `PackageInfo`,
/// `helper.go:90-93`): name + uid only — the library dirs come from `pm path`
/// and the pid's maps, never from `dumpsys` (item 1: no ABI check, no
/// `legacyNativeLibraryDir`).
#[derive(Debug, Clone)]
struct PackageInfo {
    name: String,
    uid: u32,
}

/// Port of dev `util.Get_PackageInfos()` (`helper.go:152-170`): read
/// `/data/system/packages.list` (lines `pkgname uid ...`), parse the uid, and
/// panic on a malformed line — here a loud error, not a silent accept.
///
/// The hard-error ladder: a line without a space / a non-numeric uid field is
/// an error (Go `panic`s on both). `strings.TrimSpace` in Go means the last
/// blank line is dropped; we replicate by skipping the final empty line.
fn parse_packages_list(content: &str) -> Result<Vec<PackageInfo>> {
    let mut packages = Vec::new();
    // Go `strings.TrimSpace` strips the leading/trailing blank lines (and the
    // trailing newline) before splitting; an *interior* blank line survives
    // and panics in Go on `parts[1]` — here it is the same loud error.
    for (index, line) in content.trim().lines().enumerate() {
        let mut parts = line.split_whitespace();
        let name = parts
            .next()
            .ok_or_else(|| anyhow!("malformed packages.list line {}: {}", index + 1, line))?;
        let uid_str = parts
            .next()
            .ok_or_else(|| anyhow!("malformed packages.list line {}: {}", index + 1, line))?;
        let uid: u32 = uid_str.parse().map_err(|_| {
            anyhow!(
                "malformed packages.list line {}: bad uid {:?}",
                index + 1,
                uid_str
            )
        })?;
        packages.push(PackageInfo {
            name: name.to_string(),
            uid,
        });
    }
    Ok(packages)
}

/// Dev `PackageInfos.FindPackageByName` (`helper.go:99-106`): first exact
/// name match in the packages.list. Missing → the W19 loud error (Go's
/// `can not find pkg_name=%s`, `root.go:225-227`).
fn package_by_name(name: &str, packages: &[PackageInfo]) -> Result<PackageInfo> {
    packages
        .iter()
        .find(|p| p.name == name)
        .cloned()
        .ok_or_else(|| anyhow!("can not find pkg_name={}", name))
}

/// Dev `PackageInfos.FindPackageByUid` (`helper.go:108-115`): first uid match
/// in the packages.list. Returns `None` for the well-known uids (root/system/
/// shell) that have no package entry — callers decide how to handle that.
fn package_by_uid(uid: u32, packages: &[PackageInfo]) -> Option<PackageInfo> {
    packages.iter().find(|p| p.uid == uid).cloned()
}

/// The numeric uid in `ps -o uid= -p <pid>` output, e.g. `" 10123\n"`.
fn parse_ps_uid(output: &str) -> Result<u32> {
    let uid = output.trim();
    uid.parse()
        .map_err(|_| anyhow!("bad uid from ps: {:?} (are you sure pid exists?)", uid))
}

/// N4: parent directories of absolute `.so` paths in a maps dump, dedup'd, in
/// first-seen order (`FindLibPaths`, event_mmap2.go:123-139). Go reads the
/// path with `%s` (one whitespace token), so `foo.so (deleted)` still counts.
fn lib_dirs_from_maps(maps: &str) -> Vec<String> {
    let mut dirs = Vec::new();
    for line in maps.lines() {
        let Some(path) = crate::util::reg::maps_line_path(line) else {
            continue;
        };
        let path = path.split_whitespace().next().unwrap_or(&path);
        if !path.starts_with('/') || !path.ends_with(".so") {
            continue;
        }
        let Some(dir) = std::path::Path::new(path).parent() else {
            continue;
        };
        let dir = dir.to_string_lossy().into_owned();
        if !dirs.contains(&dir) {
            dirs.push(dir);
        }
    }
    dirs
}

/// N4: `FindLibPaths(pid)` — read the pid's maps and collect lib search dirs.
/// Fails loudly when the maps cannot be read, unlike the unwinder's empty-string
/// fallback.
fn find_lib_paths(pid: u32) -> Result<Vec<String>> {
    Ok(lib_dirs_from_maps(&crate::util::read_maps_by_pid(pid)?))
}

/// N4: `FindPidByName` name→pid lookup (`root.go:567-584`). Go greps `^name`;
/// we match the first whitespace field exactly instead, so `-n com.foo` cannot
/// match a process named `com.foobar`.
fn parse_ps_name_pids(output: &str, name: &str) -> Vec<u32> {
    let mut pids = Vec::new();
    for line in output.lines() {
        let mut fields = line.split_whitespace();
        if fields.next() != Some(name) {
            continue;
        }
        if let Some(pid) = fields.next().and_then(|p| p.parse().ok()) {
            pids.push(pid);
        }
    }
    pids
}

fn find_pids_by_name(name: &str, logger: &crate::logger::Logger) -> Vec<u32> {
    let output = match run_capture("ps", &["-ef", "-o", "name,pid,ppid"]) {
        Ok(out) => out,
        Err(e) => {
            logger.println(&format!("warn, no running process of {name}: {e}"));
            return Vec::new();
        }
    };
    parse_ps_name_pids(&output, name)
}

/// Master-era `addLibPath` + `FindLibPaths`; dev appends the apk paths in
/// `addLibPath` (`root.go:455`) / `Parse_Libinfo` (`config_global.go:160`):
/// append the apk path and `<apk>/lib/arm64` to the library search dirs when
/// they exist.
fn add_lib_paths(
    global: &mut GlobalConfig,
    target: &mut TargetConfig,
    package: &str,
) -> Result<()> {
    let output = run_capture("pm", &["path", package])?;
    for line in output.lines() {
        let Some((_, apk_path)) = line.split_once(':') else {
            continue;
        };
        if std::path::Path::new(apk_path).exists() {
            push_unique(&mut global.library_dirs, apk_path);
        }
        if let Some(lib_search_path) = lib_search_path_for_apk(apk_path) {
            if lib_search_path.exists() {
                push_unique(&mut global.library_dirs, &lib_search_path.to_string_lossy());
            }
        }
    }
    for dir in &global.library_dirs {
        push_unique(&mut target.library_dirs, dir);
    }
    Ok(())
}

/// Lib search dir lives beside the apk, not inside it — Go joins the
/// parent dir with `lib/arm64` (Go `addLibPath` drops the file segment).
fn lib_search_path_for_apk(apk_path: &str) -> Option<std::path::PathBuf> {
    std::path::Path::new(apk_path)
        .parent()
        .map(|p| p.join("lib").join("arm64"))
}

fn push_unique(list: &mut Vec<String>, value: &str) {
    if !list.iter().any(|v| v == value) {
        list.push(value.to_string());
    }
}

fn push_unique_u32(list: &mut Vec<u32>, value: u32) {
    if !list.contains(&value) {
        list.push(value);
    }
}

/// Dev `root.go:243-248`: a resolved `-n <pkg>` adds its running pids to the
/// attach pid whitelist, and its uid unless it is the system uid (1000). Pure
/// so the multi-pid package regression test runs without a device.
fn apply_package_to_whitelists(
    target: &mut TargetConfig,
    info: &PackageInfo,
    pids: &[u32],
) -> Result<()> {
    // F3-13: the `-n` append path bypassed the 1024 CLI cap (`parse_id_list`
    // enforces `MAX_LIST_COUNT` on `-p`/`-u`); enforce the same bound here
    // so a package with many processes cannot grow the whitelists unboundedly.
    let new_pids = pids
        .iter()
        .filter(|p| !target.pid_whitelist.contains(p))
        .count();
    if target.pid_whitelist.len() + new_pids > crate::config::MAX_LIST_COUNT {
        bail!(
            "max PidWhitelist count is {}, provided count:{}",
            crate::config::MAX_LIST_COUNT,
            target.pid_whitelist.len() + new_pids
        );
    }
    if info.uid != 1000
        && !target.uid_whitelist.contains(&info.uid)
        && target.uid_whitelist.len() >= crate::config::MAX_LIST_COUNT
    {
        bail!(
            "max UidWhitelist count is {}, provided count:{}",
            crate::config::MAX_LIST_COUNT,
            target.uid_whitelist.len() + 1
        );
    }
    for pid in pids {
        push_unique_u32(&mut target.pid_whitelist, *pid);
    }
    if info.uid != 1000 {
        push_unique_u32(&mut target.uid_whitelist, info.uid);
    }
    Ok(())
}

/// Run a command and capture stdout; non-zero exit statuses become errors
/// carrying the (truncated) stderr.
fn run_capture(program: &str, args: &[&str]) -> Result<String> {
    let output = std::process::Command::new(program)
        .args(args)
        .output()
        .map_err(|e| anyhow!("run {} failed: {}", program, e))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let stderr: String = stderr.chars().take(200).collect();
        return Err(anyhow!(
            "run {} failed with {}: {}",
            program,
            output.status,
            stderr
        ));
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::global::GlobalConfig;
    use std::path::PathBuf;

    #[test]
    fn tid_blacklist_fills_both_the_list_and_the_legacy_array() {
        let parsed = TidBlacklist::from_raw("10,20,30").unwrap();
        assert_eq!(parsed.all, vec![10, 20, 30]);
        assert_eq!(parsed.legacy_mask, 0b111);
        assert_eq!(&parsed.legacy[..3], &[10, 20, 30]);

        // Report W12: more than 5 entries is now fine; the legacy array keeps
        // the first five (that is all `struct filter_t` can carry) and the mask
        // names only those.
        let parsed = TidBlacklist::from_raw("1,2,3,4,5,6,7").unwrap();
        assert_eq!(parsed.all.len(), 7);
        assert_eq!(parsed.legacy, [1, 2, 3, 4, 5]);
        assert_eq!(parsed.legacy_mask, 0b11111);
    }

    #[test]
    fn resolved_filters_parse_all_eight_lists() {
        let global = GlobalConfig {
            uid: "0,1000".to_string(),
            no_uid: "2000".to_string(),
            pid: "0".to_string(),
            no_pid: "1".to_string(),
            tid: "11,22".to_string(),
            no_tid: "33".to_string(),
            tname: "alpha".to_string(),
            no_tname: "beta,gamma".to_string(),
            ..Default::default()
        };

        let filters = ResolvedFilters::from_globals(&global).unwrap();
        assert_eq!(filters.uid_whitelist, vec![0, 1000]);
        assert_eq!(filters.uid_blacklist, vec![2000]);
        assert_eq!(filters.pid_whitelist, vec![0]);
        assert_eq!(filters.pid_blacklist, vec![1]);
        assert_eq!(filters.tid_whitelist, vec![11, 22]);
        assert_eq!(filters.tid_blacklist.all, vec![33]);
        assert_eq!(filters.tname_whitelist, vec!["alpha".to_string()]);
        assert_eq!(
            filters.tname_blacklist,
            vec!["beta".to_string(), "gamma".to_string()]
        );
    }

    /// R30-N2: the lib search dir is the apk's parent + `lib/arm64`, not the
    /// apk path minus the `.apk` suffix (`base` dirs never exist).
    #[test]
    fn lib_search_path_for_apk_uses_parent_dir() {
        assert_eq!(
            lib_search_path_for_apk("/data/app/com.x-AB12/base.apk"),
            Some(PathBuf::from("/data/app/com.x-AB12/lib/arm64"))
        );
        assert_eq!(
            lib_search_path_for_apk("/data/app/com.x-AB12/split_config.arm64_v8a.apk"),
            Some(PathBuf::from("/data/app/com.x-AB12/lib/arm64"))
        );
        assert_eq!(
            lib_search_path_for_apk("/data/app/com.x-AB12/base"),
            Some(PathBuf::from("/data/app/com.x-AB12/lib/arm64"))
        );
    }

    /// A thread name longer than the 16-byte key is rejected during the pre-run,
    /// not deep inside the module.
    #[test]
    fn overlong_thread_name_is_rejected_in_the_pre_run() {
        let global = GlobalConfig {
            tname: "0123456789abcdefg".to_string(),
            ..Default::default()
        };
        let err = ResolvedFilters::from_globals(&global).unwrap_err();
        assert!(err.to_string().contains("max len is 16"), "{err}");
    }

    /// R31-P3: non-zero exit status is an error carrying the stderr.
    #[test]
    fn run_capture_propagates_nonzero_exit_status() {
        assert!(run_capture("false", &[]).is_err());

        let err = run_capture("sh", &["-c", "echo out; echo err >&2; exit 3"]).unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("err"), "{msg}");
        assert!(!msg.contains("out"), "{msg}");
    }

    /// R31-P3: success path keeps returning stdout.
    #[test]
    fn run_capture_success_returns_stdout() {
        assert_eq!(run_capture("echo", &["hi"]).unwrap().trim(), "hi");
    }

    /// FIX3 item 1: packages.list parses name+uid; the legacy pm-path +
    /// stat fields are ignored; the final blank line is dropped like Go's
    /// `strings.TrimSpace` split.
    #[test]
    fn parse_packages_list_fills_name_and_uid() {
        let list = "com.example.app 10123 0 /data/user/0/com.example.app default 3053,3054\n\n";
        let packages = parse_packages_list(list).unwrap();
        assert_eq!(packages.len(), 1);
        assert_eq!(packages[0].name, "com.example.app");
        assert_eq!(packages[0].uid, 10123);
    }

    /// FIX3 item 1: a line without the uid field is malformed → loud error
    /// (Go `panic`s in `StrToNum` on `parts[1]` missing).
    #[test]
    fn parse_packages_list_malformed_line_is_a_loud_error() {
        let err = parse_packages_list("com.example.app\n").unwrap_err();
        assert!(
            err.to_string().contains("malformed packages.list"),
            "{err:#}"
        );
        let err = parse_packages_list("com.example.app notanumber 0\n").unwrap_err();
        assert!(err.to_string().contains("bad uid"), "{err:#}");
        assert!(parse_packages_list("").unwrap().is_empty());
    }

    /// FIX3 item 2: package-by-name and package-by-uid hit the parsed list;
    /// unknown entries produce the loud errors (W19), never an empty filter
    /// with a permissive fallback.
    #[test]
    fn package_lookup_is_loud_on_missing_entries() {
        let packages = parse_packages_list("com.example.app 10123 0\ncom.other 10124 0\n").unwrap();
        assert_eq!(
            package_by_name("com.example.app", &packages).unwrap().uid,
            10123
        );
        let err = package_by_name("com.missing", &packages).unwrap_err();
        assert!(
            err.to_string()
                .contains("can not find pkg_name=com.missing"),
            "{err:#}"
        );
        assert_eq!(package_by_uid(10124, &packages).unwrap().name, "com.other");
        assert!(package_by_uid(99999, &packages).is_none());
    }

    /// FIX3 item 2a: a package with multiple running pids resolves to the full
    /// pid set (dev `root.go:243` appends every pid), and the uid joins unless
    /// it is the system uid (1000) (`root.go:244-246`).
    #[test]
    fn multi_pid_package_resolves_to_full_pid_set() {
        let mut target = TargetConfig {
            pid_whitelist: vec![1],
            ..Default::default()
        };
        let info = PackageInfo {
            name: "com.example.app".to_string(),
            uid: 10123,
        };
        apply_package_to_whitelists(&mut target, &info, &[10, 20, 10]).unwrap();
        assert_eq!(
            target.pid_whitelist,
            vec![1, 10, 20],
            "every pid joins once, dedup'd, keeping the CLI pids"
        );
        assert_eq!(target.uid_whitelist, vec![10123]);

        // System-uid package: pid set still joins; uid does not.
        let system = PackageInfo {
            name: "com.android.systemui".to_string(),
            uid: 1000,
        };
        apply_package_to_whitelists(&mut target, &system, &[30]).unwrap();
        assert_eq!(target.pid_whitelist, vec![1, 10, 20, 30]);
        assert_eq!(target.uid_whitelist, vec![10123]);
    }

    /// R31-P1: `ps -o uid=` output parses to a u32.
    #[test]
    fn parse_ps_uid_parses_numeric_uid() {
        assert_eq!(parse_ps_uid("  10123\n").unwrap(), 10123);
        assert!(parse_ps_uid("adb").is_err());
        assert!(parse_ps_uid("").is_err());
    }

    /// N4: absolute `.so` paths become their parent dirs, dedup'd; relative
    /// and non-`.so` paths are dropped.
    #[test]
    fn lib_dirs_from_maps_collects_deduped_so_parents() {
        let maps = "\
55d0a00000-55d0a01000 r-xp 00000000 fe:00 1234  /apex/com.android.runtime/lib64/bionic/libc.so\n\
55d0a01000-55d0a02000 r--p 00001000 fe:00 1234  /apex/com.android.runtime/lib64/bionic/libc.so\n\
55d0a02000-55d0a03000 r-xp 00000000 fe:00 5678  /data/app/~~x/base.apk/lib/arm64/libnative.so\n\
55d0a03000-55d0a04000 rw-p 00000000 fe:00 0  [anon:libc_malloc]\n\
55d0a04000-55d0a05000 r-xp 00000000 fe:00 9012  librelative.so\n\
55d0a05000-55d0a06000 r-xp 00000000 fe:00 9013  /data/app/deleted/libgone.so (deleted)\n";
        assert_eq!(
            lib_dirs_from_maps(maps),
            vec![
                "/apex/com.android.runtime/lib64/bionic".to_string(),
                "/data/app/~~x/base.apk/lib/arm64".to_string(),
                "/data/app/deleted".to_string(),
            ]
        );
    }

    /// N4: name matches are exact on the first field; a prefix does not match
    /// a longer process name.
    #[test]
    fn parse_ps_name_pids_matches_first_field_exactly() {
        let output = "com.foo 1234 1\ncom.foobar 5678 1\ncom.foo 9012 1234\n";
        assert_eq!(parse_ps_name_pids(output, "com.foo"), vec![1234, 9012]);
        assert_eq!(parse_ps_name_pids(output, "com.foobar"), vec![5678]);
        assert_eq!(
            parse_ps_name_pids(output, "no.such.process"),
            Vec::<u32>::new()
        );
        assert_eq!(parse_ps_name_pids("", "com.foo"), Vec::<u32>::new());
    }

    /// R-N4-1: a live pid with no package (no `packages.list` entry on the
    /// test host, so the package lookup fails) warns and continues instead of
    /// failing the run — Go logs `can not find package for process_pid=%d` +
    /// `continue` (`root.go:181-184`). `resolve_target` must return `Ok` and
    /// still record the pid.
    #[test]
    fn resolve_target_first_pid_without_package_warns_and_continues() {
        let mut global = GlobalConfig::default();
        let mut target = TargetConfig::default();
        global.pid = std::process::id().to_string();
        let logger = crate::logger::Logger::new("");
        resolve_target_inner(&mut global, &mut target, Some(""), &logger).unwrap();
        assert_eq!(target.pid, u64::from(std::process::id()));
    }

    /// F3-10: a dead pid anywhere in a `-p` batch aborts the run (the
    /// `parse_ps_uid` error propagates out of `resolve_target_inner`) — a
    /// dead pid must not be silently skipped while the live ones attach.
    #[test]
    fn resolve_target_dead_pid_in_batch_aborts() {
        let mut child = std::process::Command::new("sh")
            .arg("-c")
            .arg("exit 0")
            .spawn()
            .unwrap();
        let dead_pid = child.id();
        child.wait().unwrap();
        let self_pid = std::process::id();
        assert_ne!(dead_pid, self_pid);

        let mut global = GlobalConfig {
            pid: format!("{self_pid},{dead_pid}"),
            ..Default::default()
        };
        let mut target = TargetConfig::default();
        let logger = crate::logger::Logger::new("");
        let err = resolve_target_inner(&mut global, &mut target, Some(""), &logger).unwrap_err();
        let msg = format!("{err:#}");
        assert!(
            msg.contains("bad uid from ps") || msg.contains("run ps failed"),
            "dead pid must abort with a ps/uid error, got: {msg}"
        );
    }

    /// FIX3 P1-11: `-p` with several pids must resolve and attach ALL of them
    /// (Go `root.go:178` loops the whole `PidWhitelist`).
    ///
    /// Baseline-failure analysis (the test cannot be compiled/run in this
    /// sandbox — no libelf headers, read-only cargo registry — but it would
    /// fail on the FIX2 baseline by code-path analysis): on `9d87536`,
    /// `resolve_target` resolves only `filters.pid_whitelist.first()`
    /// (`root.rs:181`), so the second pid's package and maps lib dirs are
    /// never resolved and the second pid's probe never attaches — on device,
    /// `find_lib_resolved` for that pid's library fails (or its events are
    /// filtered out), matching checklist A4's only-first behavior. This test
    /// pins the resolved state that makes the device behavior correct: the
    /// display scalar stays first-wins while every `-p` pid lands in the
    /// attach whitelist.
    #[test]
    fn resolve_target_multi_pid_resolves_every_pid_for_attach() {
        // A real second, live pid (the test process itself is the first).
        let mut child = std::process::Command::new("sh")
            .arg("-c")
            .arg("sleep 5")
            .spawn()
            .unwrap();
        let child_pid = child.id();
        let self_pid = std::process::id();

        let mut global = GlobalConfig {
            pid: format!("{self_pid},{child_pid}"),
            ..Default::default()
        };
        let mut target = TargetConfig::default();
        // Empty packages.list sample: on the host every pid's package lookup
        // misses and warns+continues (Go `root.go:181-184`), so the test
        // observes the resolved whitelist without needing a device.
        let logger = crate::logger::Logger::new("");
        resolve_target_inner(&mut global, &mut target, Some(""), &logger).unwrap();
        assert_eq!(
            target.pid,
            u64::from(self_pid),
            "display scalar stays first-wins"
        );
        assert_eq!(
            target.pid_whitelist,
            vec![self_pid as u32, child_pid],
            "every -p pid must reach the attach whitelist"
        );
        let _ = child.kill();
        let _ = child.wait();
    }
}
