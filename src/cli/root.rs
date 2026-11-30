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
pub fn persistent_pre_run(global: &mut GlobalConfig, target: &mut TargetConfig) -> Result<()> {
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
    resolve_target(global, target)?;

    Ok(())
}

/// Resolve `-n` / `-u` into `TargetConfig` (dev package loop `root.go:176-250`).
///
/// `-n root/system/shell/app/iso` only sets the group bits (no device call);
/// every other `-n` token is a package name and must resolve, otherwise the run
/// fails — report W19: a non-existent package used to come back `Ok`.
fn resolve_target(global: &mut GlobalConfig, target: &mut TargetConfig) -> Result<()> {
    let filters = ResolvedFilters::from_globals(global)?;
    target.tid_blacklist = filters.tid_blacklist.legacy;
    target.tid_blacklist_mask = filters.tid_blacklist.legacy_mask;

    let (trace_uid_group, package_names) = crate::config::global::parse_name_groups(&global.name);
    target.trace_uid_group = trace_uid_group;
    target.package_names = package_names.clone();

    // dev: `for _, pkg_uid := range mconfig.UidWhitelist` — resolve the package
    // for each uid, skipping the well-known ones (0/1000/2000) which have no
    // package entry (`root.go:198-207`).
    for uid in &filters.uid_whitelist {
        if matches!(*uid, 0 | 1000 | 2000) {
            continue;
        }
        let package =
            package_by_uid(*uid).map_err(|e| anyhow!("can not find pkg_uid={}: {}", uid, e))?;
        add_lib_paths(global, target, &package)?;
    }

    // dev: `for _, pkg_name := range pkg_names` — non-group `-n` values
    // (`root.go:209-250`, the `default:` arm is `root.go:223-249`).
    for name in &package_names {
        let info = package_by_name(name)?;
        // dev skips packages owned by the system uid (1000): they are never added
        // to the whitelist (`root.go:244-246`). Nothing is recorded or mutated here;
        // the module lists are built from the CLI lists exactly as upstream does.
        if target.uid == 0 {
            target.uid = u64::from(info.uid);
        }
        // R25-K1: display-only; the last package in `-n` wins. Filtering
        // uses uid/pid (first-wins above), never this field.
        target.name = name.clone();
        if let Some(dir) = info.library_dir {
            if !target.library_dirs.contains(&dir) {
                target.library_dirs.push(dir);
            }
        }
        add_lib_paths(global, target, name)?;
        // N4: supplement lib dirs from each running process's maps
        // (`root.go:229-241`). Go also adds the pids to the whitelists; the
        // module configs rebuild their pid/uid filters from the CLI lists, so
        // those changes would be dead. A maps read failure bails, like Go
        // (`root.go:232-235` `return err`).
        for pid in find_pids_by_name(name) {
            for dir in find_lib_paths(pid)? {
                push_unique(&mut global.library_dirs, &dir);
                push_unique(&mut target.library_dirs, &dir);
            }
        }
    }

    if target.pid == 0 {
        if let Some(pid) = filters.pid_whitelist.first() {
            target.pid = u64::from(*pid);
            // Go resolves the first pid to its package — `FindUidByPid` via
            // `ps -o uid= -p <pid>` (`helper.go:126-150`) →
            // `FindPackageByUid` → `addLibPath` — so the app's apk/lib dirs
            // enter library_dirs. Only the first pid is resolved:
            // `TargetConfig.pid` is a single u64, while the eBPF-side filter
            // still sees all pids.
            let ps_output = run_capture("ps", &["-o", "uid=", "-p", &pid.to_string()])?;
            let uid = parse_ps_uid(&ps_output)?;
            // R-N4-1: Go logs + continues when the pid has no package
            // (`root.go:181-184`), so a missing package must not fail the
            // run — skip this pid's `addLibPath` + maps step, like Go's
            // `continue`. (A dead pid fails earlier at `parse_ps_uid`;
            // Go panics there, so Rust's clean error stays.)
            if let Ok(package) = package_by_uid(uid) {
                add_lib_paths(global, target, &package)?;
                // N4: dev appends the pid's maps lib dirs after `addLibPath`
                // (`root.go:187-195`); a maps read failure bails, like Go
                // (`root.go:188-190` `return err`).
                for dir in find_lib_paths(*pid)? {
                    push_unique(&mut global.library_dirs, &dir);
                    push_unique(&mut target.library_dirs, &dir);
                }
            } else {
                eprintln!("can not find package for process_pid={pid}");
            }
        }
    }
    if target.uid == 0 {
        if let Some(uid) = filters.uid_whitelist.first() {
            target.uid = u64::from(*uid);
        }
    }

    Ok(())
}

#[derive(Debug, Default)]
struct PackageInfo {
    uid: u32,
    library_dir: Option<String>,
}

/// Master-era `dumpsys package <name>` (`origin/master:cli/cmd/root.go:143`);
/// dev replaces this with `util.Get_PackageInfos()` (`helper.go:152`).
fn package_by_name(name: &str) -> Result<PackageInfo> {
    let output = run_capture("dumpsys", &["package", name])?;
    let mut info = PackageInfo::default();
    let mut saw_uid = false;
    for raw_line in output.lines() {
        let line = raw_line.trim();
        if let Some((key, value)) = line.split_once('=') {
            match key {
                "userId" => {
                    // A garbled `userId=` must not silently mean uid 0 (root).
                    info.uid = value.trim().parse().map_err(|_| {
                        anyhow!("bad userId for package {name}: {:?}", value.trim())
                    })?;
                    saw_uid = true;
                }
                "legacyNativeLibraryDir" => {
                    let value = value.trim();
                    if value.ends_with("/arm64") {
                        info.library_dir = Some(value.to_string());
                    } else {
                        info.library_dir = Some(format!("{}/arm64", value));
                    }
                    // Only an arm64-v8a package is supported (master-era
                    // `origin/master:cli/cmd/root.go:143-205`).
                    let abi_ok = output
                        .lines()
                        .any(|l| l.trim() == "primaryCpuAbi=arm64-v8a");
                    if !abi_ok {
                        bail!("not support package={} (primaryCpuAbi != arm64-v8a)", name);
                    }
                }
                "primaryCpuAbi" => {
                    let value = value.trim();
                    if value != "arm64-v8a" {
                        bail!("not support package={} primaryCpuAbi={}", name, value);
                    }
                }
                _ => {}
            }
        }
    }
    if !saw_uid && info.uid == 0 {
        // Report W19: a package that `dumpsys` knows nothing about used to be
        // accepted silently, leaving an empty filter and a permissive fallback.
        bail!("can not find pkg_name={}", name);
    }
    Ok(info)
}

/// Master-era `pm list package --uid <uid>` → `package:<name>`
/// (`origin/master:cli/cmd/root.go:104`).
fn package_by_uid(uid: u32) -> Result<String> {
    let output = run_capture("pm", &["list", "package", "--uid", &uid.to_string()])?;
    first_package_name(&output).ok_or_else(|| anyhow!("can not find package by uid={}", uid))
}

/// First `package:<name>` line of a `pm list package --uid` output. Go's
/// `FindPackageByUid` also returns the first match (`helper.go:108-115`);
/// shared-uid installs emit multiple lines, so taking only the first avoids a
/// package name containing newlines.
fn first_package_name(output: &str) -> Option<String> {
    let (_, name) = output.lines().next()?.split_once(':')?;
    Some(name.trim().to_string())
}

/// The numeric uid in `ps -o uid= -p <pid>` output, e.g. `" 10123\n"`.
fn parse_ps_uid(output: &str) -> Result<u32> {
    let uid = output.trim();
    uid.parse()
        .map_err(|_| anyhow!("bad uid from ps: {:?}", uid))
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

fn find_pids_by_name(name: &str) -> Vec<u32> {
    let output = match run_capture("ps", &["-ef", "-o", "name,pid,ppid"]) {
        Ok(out) => out,
        Err(e) => {
            eprintln!("warn, no running process of {name}: {e}");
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

    /// R31-P2: shared-uid pm output takes the first package line.
    #[test]
    fn first_package_name_takes_first_line() {
        assert_eq!(
            first_package_name("package:com.a\npackage:com.b"),
            Some("com.a".to_string())
        );
        assert_eq!(first_package_name(""), None);
        assert_eq!(first_package_name("no-colon"), None);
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

    /// R-N4-1: a live pid with no package (no `dumpsys` on host, so the
    /// package lookup fails) warns and continues instead of failing the
    /// run — Go logs `can not find package for process_pid=%d` + `continue`
    /// (`root.go:181-184`). `resolve_target` must return `Ok` and still
    /// record the pid.
    #[test]
    fn resolve_target_first_pid_without_package_warns_and_continues() {
        let mut global = GlobalConfig::default();
        let mut target = TargetConfig::default();
        global.pid = std::process::id().to_string();
        resolve_target(&mut global, &mut target).unwrap();
        assert_eq!(target.pid, u64::from(std::process::id()));
    }
}
