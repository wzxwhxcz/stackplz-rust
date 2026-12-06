//! `--reg` offset resolution. Mirrors `util.ParseReg` (`helper.go:229-259`).
//!
//! Reads `/proc/{pid}/maps`, finds the segment containing the given register
//! value, and returns `"<path> + 0x<offset>"` where
//! `offset = seg_file_offset + (value - seg_start)`.

/// One parsed maps line.
#[derive(Debug, Clone)]
struct MapSegment {
    start: u64,
    end: u64,
    offset: u64,
    path: String,
}

/// Go `helper.go:249-252` returns the maps-line basename (the last `/`
/// element of the path), not the full path. `(deleted)` files drop their
/// suffix first so the basename doesn't become `"(deleted)"` itself.
fn segment_display_name(path: &str) -> &str {
    let path = path.split_whitespace().next().unwrap_or(path);
    path.rsplit('/').next().unwrap_or(path)
}

/// Why an address could not be resolved in `/proc/{pid}/maps`.
///
/// FIX5 item 3: Go distinguishes the two cases (`event_mmap2.go:378-407`
/// `GetOffset` and `util/helper.go:229-259` `ParseReg`) and the outputs
/// differ, so a single generic error collapses them:
///
/// - [`ParseRegError::NoMaps`] — the pid has no readable maps at all
///   (`ReadMapsByPid` fails: dead pid, unreadable `/proc` entry). Go's
///   `GetOffset` returns `UNNKOWN + 0x<addr>` (spelling as in Go) and
///   `ParseReg` returns an error.
/// - [`ParseRegError::NotFound`] — the pid has maps, but no segment contains
///   the address. Go's `GetOffset` returns `NOTFOUND + 0x<addr>`; `ParseReg`
///   returns `("UNKNOWN", nil)` — the `:=` inside its `Fscanf` loop shadows
///   the outer `err`, so a no-match leaves the outer `err` nil and the
///   caller (`GetStackTrace`) appends `name(0xval UNKNOWN)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParseRegError {
    NoMaps,
    NotFound,
}

/// Parse `/proc/{pid}/maps` and resolve `value` to the Go `GetOffset` shape:
/// every segment containing the value, as `"<basename> + 0x<offset>"` where
/// `offset = seg_file_offset + (value - seg_start)` and the basename is the
/// maps-line basename (Go `helper.go:249-252`), deduplicated and joined with
/// `","` (Go `event_mmap2.go:396-407` collects all matches; in practice
/// segments are disjoint so there is at most one).
///
/// Equivalent to Go's `fmt.Fscanf(reader, "%x-%x %s %x %s %d %s", ...)`.
pub fn parse_reg(pid: u32, value: u64) -> std::result::Result<String, ParseRegError> {
    let content = super::read_maps_by_pid(pid).map_err(|_| ParseRegError::NoMaps)?;
    resolve_in_maps(&content, value)
}

/// Resolve `value` against already-read maps content. Split out of
/// [`parse_reg`] so the multi-segment join is unit-testable with synthetic
/// content (real `/proc` maps never overlap, so a live-pid test cannot
/// produce two matches).
fn resolve_in_maps(content: &str, value: u64) -> std::result::Result<String, ParseRegError> {
    let mut off_list: Vec<String> = Vec::new();
    for line in content.lines() {
        if let Some(seg) = parse_maps_line(line) {
            if value >= seg.start && value < seg.end {
                let off = seg.offset + (value - seg.start);
                // Go `helper.go:249-252` returns the maps-line basename, not
                // the full path.
                let info = format!("{} + 0x{:x}", segment_display_name(&seg.path), off);
                if !off_list.contains(&info) {
                    off_list.push(info);
                }
            }
        }
    }
    if off_list.is_empty() {
        Err(ParseRegError::NotFound)
    } else {
        Ok(off_list.join(","))
    }
}

/// Parse a single `/proc/pid/maps` line.
///
/// Format: `start-end perm offset dev inode   path`
/// e.g.   `7e8a000000-7e8a010000 r-xp 00000000 fe:00 1234  /apex/.../libc.so`
fn parse_maps_line(line: &str) -> Option<MapSegment> {
    let line = line.trim();
    if line.is_empty() {
        return None;
    }
    // Split into address-range + perms + offset + dev + inode + path (6 tokens,
    // path may contain spaces).
    let mut parts = line.splitn(6, ' ').filter(|s| !s.is_empty());
    let range = parts.next()?;
    let _perms = parts.next()?;
    let offset = parts.next()?;
    let _dev = parts.next()?;
    let _inode = parts.next()?;
    let path = parts.next()?.trim().to_string();
    if path.is_empty() {
        return None;
    }
    let (start_s, end_s) = range.split_once('-')?;
    let start = u64::from_str_radix(start_s.trim(), 16).ok()?;
    let end = u64::from_str_radix(end_s.trim(), 16).ok()?;
    let offset = u64::from_str_radix(offset.trim(), 16).ok()?;
    Some(MapSegment {
        start,
        end,
        offset,
        path,
    })
}

/// Only the parsed path of a maps line — lets `root.rs` reuse the parser for
/// N4 without exposing [`MapSegment`].
pub(crate) fn maps_line_path(line: &str) -> Option<String> {
    parse_maps_line(line).map(|seg| seg.path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_simple_maps_line() {
        let seg =
            parse_maps_line("7e8a000000-7e8a010000 r-xp 00000000 fe:00 1234  /apex/.../libc.so")
                .unwrap();
        assert_eq!(seg.start, 0x7e8a000000);
        assert_eq!(seg.end, 0x7e8a010000);
        assert_eq!(seg.offset, 0);
        assert_eq!(seg.path, "/apex/.../libc.so");
    }

    #[test]
    fn parse_maps_line_with_offset() {
        let seg =
            parse_maps_line("7e8a010000-7e8a020000 r--p 00010000 fe:00 1234  /data/app/libfoo.so")
                .unwrap();
        assert_eq!(seg.offset, 0x00010000);
    }

    #[test]
    fn parse_maps_line_garbage_returns_none() {
        assert!(parse_maps_line("garbage line").is_none());
        assert!(parse_maps_line("").is_none());
    }

    #[test]
    fn maps_line_path_returns_parsed_path() {
        assert_eq!(
            maps_line_path("7e8a000000-7e8a010000 r-xp 00000000 fe:00 1234  /apex/.../libc.so"),
            Some("/apex/.../libc.so".to_string())
        );
        assert_eq!(maps_line_path("garbage"), None);
        assert_eq!(maps_line_path(""), None);
    }

    #[test]
    fn segment_display_name_takes_basename() {
        assert_eq!(segment_display_name("/apex/.../libc.so"), "libc.so");
        assert_eq!(segment_display_name("libc.so"), "libc.so");
        // `(deleted)` maps lines: strip the suffix before the basename so
        // the result is the deleted library's name, not `"(deleted)"`.
        assert_eq!(
            segment_display_name("/apex/.../libfoo.so (deleted)"),
            "libfoo.so"
        );
        // Paths with spaces are only the first token in the maps line.
        assert_eq!(segment_display_name("/path/with space.so"), "with");
    }

    #[test]
    fn resolve_offset_within_segment() {
        // Build the offset math directly: value = start + 0x1234, offset=0x1000.
        let seg = MapSegment {
            start: 0x1000,
            end: 0x2000,
            offset: 0x1000,
            path: "/lib.so".into(),
        };
        let value = 0x1234u64;
        let off = seg.offset + (value - seg.start);
        assert_eq!(off, 0x1234);
    }

    /// FIX5 item 3: no segment contains the value, but the maps are readable
    /// — `NotFound`, not `NoMaps` (Go's `GetOffset` returns `NOTFOUND`).
    #[test]
    fn resolve_in_maps_no_match_is_not_found() {
        let content = "7f00000000-7f00001000 r-xp 00000000 fe:00 1234  /lib/liba.so\n";
        assert_eq!(
            resolve_in_maps(content, 0x6000),
            Err(ParseRegError::NotFound)
        );
    }

    /// FIX5 item 3 (P3 #6): Go's `GetOffset` collects every matching segment
    /// (deduplicated) and joins them with `","`. Synthetic overlapping
    /// content, since real `/proc` maps never overlap.
    #[test]
    fn resolve_in_maps_joins_multiple_segments() {
        let content = concat!(
            "7f0000000000-7f0000001000 r-xp 00000000 fe:00 1234  /lib/liba.so\n",
            "7f0000000800-7f0000001800 r-xp 00001000 fe:00 1235  /lib/libb.so\n",
            // Same library + offset again: deduplicated by Go.
            "7f0000000000-7f0000001000 r-xp 00000000 fe:00 1234  /lib/liba.so\n",
        );
        // 0x7f0000000900 is in both segments (their overlap is
        // [0x7f0000000800, 0x7f0000001000)): liba offset 0x900, libb
        // offset 0x1000 + (0x900 - 0x800) = 0x1100.
        assert_eq!(
            resolve_in_maps(content, 0x7f00_0000_0900),
            Ok("liba.so + 0x900,libb.so + 0x1100".to_string())
        );
    }

    /// FIX5 item 3: a dead pid has no readable maps — `NoMaps` (Go's
    /// `GetOffset` returns `UNNKOWN`).
    #[test]
    fn parse_reg_dead_pid_is_no_maps() {
        assert_eq!(parse_reg(u32::MAX, 0x6000), Err(ParseRegError::NoMaps));
    }

    /// FIX5 item 3: a live pid's maps are readable, but the address is in no
    /// segment — `NotFound` (Go's `GetOffset` returns `NOTFOUND`).
    #[test]
    fn parse_reg_live_pid_unmapped_is_not_found() {
        assert_eq!(
            parse_reg(std::process::id(), 0x6000),
            Err(ParseRegError::NotFound)
        );
    }
}
