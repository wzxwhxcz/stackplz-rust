//! Filesystem helpers. Dev has no `util.FindLib`: library search lives in
//! `GlobalConfig.Parse_Libinfo` (`config_global.go:160`) / `FindLibInApk`
//! (`config_global.go:104`) / `MapsHelper.FindLib` (`event_mmap2.go:106`);
//! `ReadMapsByPid` is `user/util/helper.go:172-179`.

use anyhow::{anyhow, bail, Context, Result};
use std::collections::HashSet;
use std::path::PathBuf;

/// A library resolved to a single unambiguous on-disk location.
///
/// Mirrors Go's `Libinfo` (`config_global.go:160-215`): `lib_path` is the
/// file symbol resolution reads (and the attach target when no APK member is
/// involved); `real_file_path` is the file the target process actually maps,
/// and `non_elf_offset` is the member's data offset inside it. For a plain
/// on-disk library all three collapse: `real_file_path == lib_path` and
/// `non_elf_offset == 0`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedLib {
    pub lib_path: String,
    pub real_file_path: String,
    pub non_elf_offset: u64,
}

impl ResolvedLib {
    /// Plain on-disk resolution: the library itself is both the symbol source
    /// and the attach target.
    fn plain(path: String) -> Self {
        Self {
            real_file_path: path.clone(),
            lib_path: path,
            non_elf_offset: 0,
        }
    }
}

/// Resolve a library to a single unambiguous full path.
///
/// Mirrors master-era `util.FindLib(library, library_dirs)`
/// (`origin/master:pkg/util/helper.go:142-179`):
/// - If `library` starts with `/`, treat it as a full path and require it exist.
/// - Otherwise, join it with each entry of `library_dirs` (deduplicated),
///   `stat` each candidate, and require exactly one hit; zero plain hits
///   fall back to the APK search ([`find_lib_resolved`]), two-or-more
///   matches with the same name is an error.
///
/// The resolved path is the symbol-resolution file. When the library lives
/// only inside an APK, use [`find_lib_resolved`] instead: it falls back to
/// the APK search and returns the extracted path together with the APK path
/// and the member offset the attach side needs.
pub fn find_lib(library: &str, library_dirs: &[String]) -> Result<String> {
    Ok(find_lib_resolved(library, library_dirs)?.lib_path)
}

/// Resolve a library, falling back to an APK search when no plain file
/// matches.
///
/// Mirrors Go's `Parse_Libinfo` + `FindLibInApk`
/// (`config_global.go:104-215`):
/// - Plain-stat rules are the same as [`find_lib`], except zero hits do NOT
///   error here: they fall through to the APK search below. Ambiguity still
///   errors BEFORE the APK fallback, matching Go (which returns the "find N
///   libs" error from `Parse_Libinfo` without ever calling `FindLibInApk`).
/// - APK search: every `*.apk` entry of `library_dirs` is opened as a zip
///   and checked for `lib/arm64-v8a/<library>` (Go searches arm64-v8a only);
///   the first hit is extracted next to the running binary and returned with
///   `real_file_path` = the APK and `non_elf_offset` = the member's data
///   offset. No APK contains it → error `can not find <library> in these paths`
///   with the full searched-dirs list.
pub fn find_lib_resolved(library: &str, library_dirs: &[String]) -> Result<ResolvedLib> {
    if library.is_empty() {
        bail!("empty library path");
    }
    if library.starts_with('/') {
        let p = PathBuf::from(library);
        if !p.exists() {
            bail!("library not found: {}", library);
        }
        // R18-C3: canonicalize so equivalent path spellings collapse to one
        // dedup key; fall back to the original when that fails.
        return Ok(ResolvedLib::plain(canonicalize_or_original(&p)));
    }

    let mut hits: Vec<String> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    for dir in library_dirs {
        if !seen.insert(dir.clone()) {
            continue;
        }
        let candidate = PathBuf::from(dir).join(library);
        if candidate.exists() {
            hits.push(canonicalize_or_original(&candidate));
        }
    }
    // R19-C3b: dedup by canonical path, not raw dir spelling, so two
    // spellings of the same directory (trailing slash, symlink) collapse to
    // one hit instead of a false ambiguity.
    hits.sort();
    hits.dedup();
    match hits.len() {
        0 => find_in_apk(library, library_dirs),
        1 => Ok(ResolvedLib::plain(hits.remove(0))),
        n => bail!("find {n} libs with the same name\n\t{}", hits.join("\n\t")),
    }
}

/// Search `*.apk` entries of `library_dirs` for `lib/arm64-v8a/<library>`
/// and extract the first hit next to the running binary.
///
/// Mirrors Go's `FindLibInApk` (`config_global.go:104-155`): only
/// `lib/arm64-v8a` is searched (armeabi-v7a is ignored, like Go); the member
/// is extracted to `filepath.Join(ExecPath, library)` — the directory of the
/// running binary — and the result carries `RealFilePath` = the APK path and
/// `NonElfOffset` = the zip member's data offset. Go's two panics (extract
/// target open failure, `io.Copy` failure) are Go quirks: here both are loud
/// errors (`?`), matching the codebase's fail-loud rule. A `.apk` entry that
/// cannot be opened as a zip bails like Go's `zip.OpenReader` error
/// (`return err`); only a missing member moves on to the next APK.
///
/// No compression-method check: Go never checks it, and APK `.so` entries
/// are stored uncompressed in practice (so the process can map the member
/// directly); the zip reader decompresses either way, so a deflated member
/// extracts correctly too.
fn find_in_apk(library: &str, library_dirs: &[String]) -> Result<ResolvedLib> {
    let member = format!("lib/arm64-v8a/{library}");
    let mut seen: HashSet<String> = HashSet::new();
    for dir in library_dirs {
        if !seen.insert(dir.clone()) || !dir.ends_with(".apk") {
            continue;
        }
        let file = std::fs::File::open(dir).with_context(|| format!("cannot open apk {dir}"))?;
        let mut archive =
            zip::ZipArchive::new(file).with_context(|| format!("cannot read {dir} as zip"))?;
        let mut entry = match archive.by_name(&member) {
            Ok(e) => e,
            Err(zip::result::ZipError::FileNotFound) => continue,
            Err(e) => return Err(anyhow!("cannot open {member} in {dir}: {e}")),
        };
        let data_offset = entry
            .data_start()
            .ok_or_else(|| anyhow!("no data offset for {member} in {dir}"))?;
        // Go extracts to the binary's own directory (`ExecPath`); Rust has
        // no `global.exec_path` here, so derive it the same way Go does
        // (`filepath.Abs(os.Args[0])` → the running executable's directory).
        let exe_dir = std::env::current_exe()
            .ok()
            .and_then(|p| p.parent().map(|d| d.to_path_buf()))
            .ok_or_else(|| anyhow!("cannot resolve current executable directory"))?;
        let target = exe_dir.join(library);
        let mut out = std::fs::File::create(&target).with_context(|| {
            format!("cannot extract {member} from {dir} to {}", target.display())
        })?;
        std::io::copy(&mut entry, &mut out)?;
        return Ok(ResolvedLib {
            lib_path: target.to_string_lossy().into_owned(),
            real_file_path: dir.clone(),
            non_elf_offset: data_offset,
        });
    }
    bail!(
        "can not find {} in these paths\n\t{}",
        library,
        library_dirs.join("\n\t")
    )
}

/// R18-C3: reduce a resolved path to its canonical form; on failure keep the
/// original string (the file already exists, so this is only a fallback).
fn canonicalize_or_original(path: &std::path::Path) -> String {
    std::fs::canonicalize(path)
        .map(|c| c.to_string_lossy().into_owned())
        .unwrap_or_else(|_| path.to_string_lossy().into_owned())
}

/// Read `/proc/{pid}/maps` as a UTF-8 string. Mirrors `ReadMapsByPid`
/// (`user/util/helper.go:172-179`). Returns the raw text; the native unwinder
/// parses it.
pub fn read_maps_by_pid(pid: u32) -> Result<String> {
    let path = format!("/proc/{}/maps", pid);
    std::fs::read_to_string(&path).map_err(|e| anyhow!("read {} failed: {}", path, e))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn find_lib_absolute_path() {
        // Existing absolute file.
        let p = env!("CARGO_MANIFEST_DIR").to_string() + "/Cargo.toml";
        let r = find_lib(&p, &[]).unwrap();
        let want = std::fs::canonicalize(&p)
            .unwrap()
            .to_string_lossy()
            .into_owned();
        assert_eq!(r, want);
    }

    #[test]
    fn find_lib_missing_absolute() {
        assert!(find_lib("/no/such/lib.so", &[]).is_err());
    }

    #[test]
    fn find_lib_by_name_single_hit() {
        let dir = env!("CARGO_MANIFEST_DIR");
        let r = find_lib("Cargo.toml", &[dir.to_string()]).unwrap();
        assert!(r.ends_with("Cargo.toml"));
    }

    #[test]
    fn find_lib_ambiguous_is_error() {
        // Build two temp dirs that both contain a file named the same, so the
        // ambiguity is deterministic regardless of the host layout (CI runners
        // don't have a `../stackplz` sibling).
        let tmp = std::env::temp_dir();
        let a = tmp.join("stackplz_find_lib_a");
        let b = tmp.join("stackplz_find_lib_b");
        std::fs::create_dir_all(&a).unwrap();
        std::fs::create_dir_all(&b).unwrap();
        std::fs::write(a.join("libsame.so"), b"").unwrap();
        std::fs::write(b.join("libsame.so"), b"").unwrap();
        let dirs = [
            a.to_string_lossy().into_owned(),
            b.to_string_lossy().into_owned(),
        ];
        let r = find_lib("libsame.so", &dirs);
        assert!(r.is_err(), "expected ambiguity error, got {:?}", r);
        // cleanup so re-runs are clean
        let _ = std::fs::remove_dir_all(&a);
        let _ = std::fs::remove_dir_all(&b);
    }

    /// R18-C3: equivalent spellings of the same file (two symlinks to one real
    /// file) yield one canonical path string, so dedup keys collapse. Hard
    /// links share an inode but keep distinct directory entries, so they would
    /// NOT collapse — symlinks are the right vehicle for "same file, two
    /// spellings".
    #[cfg(unix)]
    #[test]
    fn find_lib_canonicalizes_equivalent_spellings() {
        let tmp =
            std::env::temp_dir().join(format!("stackplz_find_lib_canon-{}", std::process::id()));
        std::fs::create_dir_all(tmp.join("real")).unwrap();
        std::fs::write(tmp.join("real/libsame.so"), b"").unwrap();
        std::fs::create_dir_all(tmp.join("spell-a")).unwrap();
        std::fs::create_dir_all(tmp.join("spell-b")).unwrap();
        std::os::unix::fs::symlink("../real/libsame.so", tmp.join("spell-a/libsame.so")).unwrap();
        std::os::unix::fs::symlink("../real/libsame.so", tmp.join("spell-b/libsame.so")).unwrap();
        let a = tmp.join("spell-a/libsame.so");
        let b = tmp.join("spell-b/libsame.so");
        let ra = find_lib(a.to_str().unwrap(), &[]).unwrap();
        let rb = find_lib(b.to_str().unwrap(), &[]).unwrap();
        assert_eq!(ra, rb, "equivalent spellings must yield one dedup key");
        let want = std::fs::canonicalize(tmp.join("real/libsame.so"))
            .unwrap()
            .to_string_lossy()
            .into_owned();
        assert_eq!(ra, want);
        std::fs::remove_dir_all(&tmp).unwrap();
    }

    /// R18-C3: canonicalization must not merge distinct files — two real
    /// files still resolve to two distinct paths.
    #[test]
    fn find_lib_distinct_files_stay_distinct() {
        let tmp =
            std::env::temp_dir().join(format!("stackplz_find_lib_distinct-{}", std::process::id()));
        std::fs::create_dir_all(&tmp).unwrap();
        std::fs::write(tmp.join("libone.so"), b"").unwrap();
        std::fs::write(tmp.join("libtwo.so"), b"").unwrap();
        let one = find_lib(tmp.join("libone.so").to_str().unwrap(), &[]).unwrap();
        let two = find_lib(tmp.join("libtwo.so").to_str().unwrap(), &[]).unwrap();
        assert_ne!(one, two);
        assert!(one.ends_with("libone.so"), "{one}");
        assert!(two.ends_with("libtwo.so"), "{two}");
        std::fs::remove_dir_all(&tmp).unwrap();
    }

    #[test]
    fn find_lib_dedup_dirs() {
        let dir = env!("CARGO_MANIFEST_DIR").to_string();
        // Same dir twice should still resolve to one hit.
        let r = find_lib("Cargo.toml", &[dir.clone(), dir]).unwrap();
        assert!(r.ends_with("Cargo.toml"));
    }

    /// R19-C3b: two spellings of the same directory (with and without a
    /// trailing slash) yield one canonical hit, not a false ambiguity.
    #[test]
    fn find_lib_same_dir_two_spellings_one_hit() {
        let tmp =
            std::env::temp_dir().join(format!("stackplz_find_lib_spell-{}", std::process::id()));
        std::fs::create_dir_all(&tmp).unwrap();
        std::fs::write(tmp.join("libx.so"), b"").unwrap();
        let dirs = [
            tmp.to_string_lossy().into_owned(),
            format!("{}/", tmp.display()),
        ];
        let r = find_lib("libx.so", &dirs).unwrap();
        let want = std::fs::canonicalize(tmp.join("libx.so"))
            .unwrap()
            .to_string_lossy()
            .into_owned();
        assert_eq!(r, want);
        std::fs::remove_dir_all(&tmp).unwrap();
    }

    /// R19-C3b: distinct files with the same name in two different dirs
    /// still error as ambiguous — canonical dedup must not merge them.
    #[test]
    fn find_lib_distinct_dirs_same_name_still_ambiguous() {
        let tmp =
            std::env::temp_dir().join(format!("stackplz_find_lib_amb-{}", std::process::id()));
        let a = tmp.join("a");
        let b = tmp.join("b");
        std::fs::create_dir_all(&a).unwrap();
        std::fs::create_dir_all(&b).unwrap();
        std::fs::write(a.join("libsame.so"), b"").unwrap();
        std::fs::write(b.join("libsame.so"), b"").unwrap();
        let dirs = [
            a.to_string_lossy().into_owned(),
            b.to_string_lossy().into_owned(),
        ];
        let r = find_lib("libsame.so", &dirs);
        assert!(r.is_err(), "expected ambiguity error, got {:?}", r);
        std::fs::remove_dir_all(&tmp).unwrap();
    }

    /// Build a minimal APK (zip) with one stored and one deflated member.
    /// Member names carry the pid so parallel `cargo test` runs never extract
    /// the same filename next to the test binary.
    fn write_test_apk(path: &std::path::Path, x_name: &str, y_name: &str) {
        use std::io::Write;
        let file = std::fs::File::create(path).unwrap();
        let mut w = zip::ZipWriter::new(file);
        let opts = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Stored);
        w.start_file(format!("lib/arm64-v8a/{x_name}"), opts)
            .unwrap();
        w.write_all(b"fake-so-x").unwrap();
        let opts = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Deflated);
        w.start_file(format!("lib/arm64-v8a/{y_name}"), opts)
            .unwrap();
        w.write_all(b"fake-so-y-deflated").unwrap();
        w.finish().unwrap();
    }

    /// N3: a minimal APK containing `lib/arm64-v8a/libx.so` (stored) and
    /// `lib/arm64-v8a/liby.so` (deflated) resolves through the APK fallback:
    /// the extracted path is next to the running binary, the real file path
    /// is the APK, and the offset is the member's data offset.
    #[test]
    fn find_lib_resolved_apk_fallback_extracts_member() {
        let pid = std::process::id();
        let x_name = format!("libx-{pid}.so");
        let y_name = format!("liby-{pid}.so");
        let tmp = std::env::temp_dir().join(format!("stackplz_find_lib_apk-{pid}"));
        std::fs::create_dir_all(&tmp).unwrap();
        let apk = tmp.join("base.apk");
        write_test_apk(&apk, &x_name, &y_name);
        // The APK path itself is the library dir entry (root.rs adds the
        // apk path, not its parent dir).
        let dirs = [apk.to_string_lossy().into_owned()];

        let x = find_lib_resolved(&x_name, &dirs).unwrap();
        let exe_dir = std::env::current_exe()
            .unwrap()
            .parent()
            .unwrap()
            .to_path_buf();
        assert_eq!(x.lib_path, exe_dir.join(&x_name).to_string_lossy());
        assert_eq!(x.real_file_path, apk.to_string_lossy());
        assert!(
            x.non_elf_offset > 0,
            "stored member offset: {}",
            x.non_elf_offset
        );
        assert_eq!(std::fs::read(&x.lib_path).unwrap(), b"fake-so-x");
        // The offset is the zip member's data offset: re-open the APK and
        // compare against the entry's own data start.
        let f = std::fs::File::open(&apk).unwrap();
        let mut archive = zip::ZipArchive::new(f).unwrap();
        let entry = archive.by_name(&format!("lib/arm64-v8a/{x_name}")).unwrap();
        assert_eq!(x.non_elf_offset, entry.data_start().unwrap());

        // A deflated member extracts correctly too (the extractor never
        // assumes Stored).
        let y = find_lib_resolved(&y_name, &dirs).unwrap();
        assert_eq!(y.real_file_path, apk.to_string_lossy());
        assert_eq!(std::fs::read(&y.lib_path).unwrap(), b"fake-so-y-deflated");

        // cleanup: extracted files live next to the test binary
        let _ = std::fs::remove_file(exe_dir.join(&x_name));
        let _ = std::fs::remove_file(exe_dir.join(&y_name));
        std::fs::remove_dir_all(&tmp).unwrap();
    }

    /// N3: a plain-stat hit wins over the APK fallback — no extraction
    /// happens and the triple collapses to the plain path with offset 0.
    #[test]
    fn find_lib_resolved_plain_hit_wins_over_apk() {
        let pid = std::process::id();
        let name = format!("libplain-{pid}.so");
        let tmp = std::env::temp_dir().join(format!("stackplz_find_lib_plain-{pid}"));
        std::fs::create_dir_all(&tmp).unwrap();
        let plain = tmp.join(&name);
        std::fs::write(&plain, b"plain-so").unwrap();
        let apk = tmp.join("base.apk");
        write_test_apk(&apk, &format!("libx-{pid}.so"), &format!("liby-{pid}.so"));
        let dirs = [
            tmp.to_string_lossy().into_owned(),
            apk.to_string_lossy().into_owned(),
        ];

        let r = find_lib_resolved(&name, &dirs).unwrap();
        let want = std::fs::canonicalize(&plain)
            .unwrap()
            .to_string_lossy()
            .into_owned();
        assert_eq!(r.lib_path, want);
        assert_eq!(r.real_file_path, want);
        assert_eq!(r.non_elf_offset, 0);
        // No file extracted next to the test binary.
        let exe_dir = std::env::current_exe()
            .unwrap()
            .parent()
            .unwrap()
            .to_path_buf();
        assert!(!exe_dir.join(&name).exists());
        std::fs::remove_dir_all(&tmp).unwrap();
    }

    /// N3: an APK without the library errors with Go's message and the full
    /// searched-dirs list.
    #[test]
    fn find_lib_resolved_apk_without_lib_errors() {
        let pid = std::process::id();
        let tmp = std::env::temp_dir().join(format!("stackplz_find_lib_noapk-{pid}"));
        std::fs::create_dir_all(&tmp).unwrap();
        let apk = tmp.join("base.apk");
        write_test_apk(&apk, &format!("libx-{pid}.so"), &format!("liby-{pid}.so"));
        let dirs = [apk.to_string_lossy().into_owned()];

        let err = find_lib_resolved("libmissing.so", &dirs).unwrap_err();
        let msg = format!("{err:#}");
        assert!(
            msg.contains("can not find libmissing.so in these paths"),
            "{msg}"
        );
        // R-N3-1: the searched dirs must appear in the error.
        assert!(msg.contains(&dirs[0]), "{msg}");
        assert!(msg.contains("\n\t"), "{msg}");
        std::fs::remove_dir_all(&tmp).unwrap();
    }

    /// N3: ambiguity errors BEFORE the APK fallback — Go's `Parse_Libinfo`
    /// returns the "find N libs" error without ever calling `FindLibInApk`,
    /// even when an APK in the same dirs contains the library.
    #[test]
    fn find_lib_resolved_ambiguous_errors_before_apk() {
        let pid = std::process::id();
        let name = format!("libsame-{pid}.so");
        let tmp = std::env::temp_dir().join(format!("stackplz_find_lib_ambapk-{pid}"));
        let a = tmp.join("a");
        let b = tmp.join("b");
        std::fs::create_dir_all(&a).unwrap();
        std::fs::create_dir_all(&b).unwrap();
        std::fs::write(a.join(&name), b"").unwrap();
        std::fs::write(b.join(&name), b"").unwrap();
        let apk = tmp.join("base.apk");
        write_test_apk(&apk, &name, &format!("liby-{pid}.so"));
        let dirs = [
            a.to_string_lossy().into_owned(),
            b.to_string_lossy().into_owned(),
            apk.to_string_lossy().into_owned(),
        ];

        let err = find_lib_resolved(&name, &dirs).unwrap_err();
        let msg = format!("{err:#}");
        assert!(msg.contains("find 2 libs"), "{msg}");
        // R-N3-2: the deduped hit list must appear in the error.
        let want_a = std::fs::canonicalize(a.join(&name))
            .unwrap()
            .to_string_lossy()
            .into_owned();
        let want_b = std::fs::canonicalize(b.join(&name))
            .unwrap()
            .to_string_lossy()
            .into_owned();
        assert!(msg.contains(&want_a), "{msg}");
        assert!(msg.contains(&want_b), "{msg}");
        std::fs::remove_dir_all(&tmp).unwrap();
    }

    /// R-N3-3: an empty library name errors instead of resolving to a
    /// directory (Go rejects it with `empty library path`). `unwrap_err`
    /// also proves it never returns `Ok(dir)` — the pre-guard bail.
    #[test]
    fn find_lib_resolved_empty_library_name_errors() {
        let dir = env!("CARGO_MANIFEST_DIR");
        let err = find_lib_resolved("", &[dir.to_string()]).unwrap_err();
        assert!(format!("{err:#}").contains("empty library path"), "{err:#}");
    }
}
