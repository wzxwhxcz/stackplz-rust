//! JSON hook-config DTOs for the `stack --config` file.
//! Master-era DTOs (`BaseHookConfig`, `LibHookConfig`, `HookConfig` in
//! `origin/master:cli/cmd/stack.go:28-44`; `parseConfig` at `stack.go:199-307`).
//! Dev has no such file: hook JSON there is parsed by `config_file.go` +
//! `GlobalConfig.Parse_Libinfo` (`config_global.go:160`).
//!
//! Schema (matches the shipped `config.json`):
//! ```jsonc
//! {
//!   "library_dirs": ["/apex/com.android.runtime/lib64"],
//!   "libs": [
//!     {
//!       "library": "bionic/libc.so",
//!       "disable": false,
//!       "configs": [
//!         { "symbols": ["open"], "offsets": [] },
//!         { "symbols": ["read"], "offsets": ["0xF37C"] }
//!       ]
//!     }
//!   ]
//! }
//! ```

use super::base0::{de_null_scalar, de_null_seq, underscore_ok};
use serde::{Deserialize, Serialize};

/// Symbols and offsets for one hook point. Unknown fields are rejected so an
/// old config carrying `"regs"`/`"stack"` fails loudly instead of being
/// silently ignored (master-era `BaseHookConfig` at
/// `origin/master:cli/cmd/stack.go:28-33` had those switches, but nothing in
/// this crate reads them).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BaseHookConfig {
    #[serde(default, deserialize_with = "de_null_seq")]
    pub symbols: Vec<String>,
    #[serde(default, deserialize_with = "de_null_seq")]
    pub offsets: Vec<String>,
}

/// A library's full hook config. Master-era `LibHookConfig`
/// (`origin/master:cli/cmd/stack.go:35-39`). Unknown fields are rejected, as
/// for [`BaseHookConfig`] — a stale `"regs"`/`"stack"` key at lib level must
/// fail loudly instead of being silently ignored (H7, round-8 G9 follow-up).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LibHookConfig {
    pub library: String,
    #[serde(default, deserialize_with = "de_null_scalar")]
    pub disable: bool,
    #[serde(default, deserialize_with = "de_null_seq")]
    pub configs: Vec<BaseHookConfig>,
}

/// Top-level hook config. Master-era `HookConfig`
/// (`origin/master:cli/cmd/stack.go:41-44`). Unknown fields are rejected, as
/// for [`BaseHookConfig`] (H7).
///
/// Policy boundary (H7/J1/N2): all six deserialization structs in
/// `file_parser.rs` (`ParamConfig`, `PointConfig`, `SyscallPointConfig`,
/// `FileConfig`, `UprobeFileConfig`, `SyscallFileConfig`) reject unknown
/// fields. The three non-flattening ones carry `#[serde(deny_unknown_fields)]`.
/// The other three used to carry `#[serde(flatten)]`, which silently absorbs
/// unknown keys (deny does nothing through a flatten boundary), so since
/// round 11 they use hand-written `Deserialize` impls that reject unknown
/// keys instead (`file_parser.rs`, N2).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HookConfig {
    #[serde(rename = "library_dirs", default, deserialize_with = "de_null_seq")]
    pub library_dirs: Vec<String>,
    #[serde(default, deserialize_with = "de_null_seq")]
    pub libs: Vec<LibHookConfig>,
}

/// Decode a hex offset string like `"0xF37C"` / `"0xf37c"` to a u64.
/// Master-era `hex2int` (`origin/master:cli/cmd/stack.go:46-50`): strip the
/// `0x` prefix then parse base-16.
/// Underscores follow Go integer-literal rules (shared `underscore_ok` with
/// `parse_base0_u64`); a leading `+` is rejected; invalid input yields 0.
pub fn hex2int(hex: &str) -> u64 {
    // R19-F1: Go-literal rules shared with parse_base0_u64 — '_' is only
    // legal right after the base prefix or between digits, and a leading
    // '+' is not a Go literal.
    if let Some(rest) = hex.strip_prefix("0x").or_else(|| hex.strip_prefix("0X")) {
        if !underscore_ok(hex) {
            return 0;
        }
        u64::from_str_radix(&rest.replace('_', ""), 16).unwrap_or(0)
    } else {
        if hex.starts_with('+') {
            return 0;
        }
        u64::from_str_radix(hex, 16).unwrap_or(0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_sample_config_json() {
        let json =
            std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/config.json")).unwrap();
        let cfg: HookConfig = serde_json::from_str(&json).unwrap();
        assert!(!cfg.library_dirs.is_empty());
        assert_eq!(cfg.libs.len(), 2);
        assert_eq!(cfg.libs[0].library, "bionic/libc.so");
        assert_eq!(cfg.libs[0].configs.len(), 2);
        assert_eq!(cfg.libs[0].configs[0].symbols, vec!["open"]);
        assert_eq!(cfg.libs[0].configs[1].symbols, vec!["read", "send", "recv"]);
        assert_eq!(cfg.libs[1].library, "libnative-lib.so");
        assert_eq!(cfg.libs[1].configs[0].symbols, vec!["_Z5func1v"]);
        assert_eq!(cfg.libs[1].configs[0].offsets, vec!["0xF37C"]);
    }

    #[test]
    fn hex2int_values() {
        assert_eq!(hex2int("0xF37C"), 0xF37C);
        assert_eq!(hex2int("0xf37c"), 0xF37C);
        assert_eq!(hex2int("F37C"), 0xF37C);
        assert_eq!(hex2int("0"), 0);
        assert_eq!(hex2int("garbage"), 0);
    }

    /// R18-F1: a repeated prefix must not be melted into a valid number — the
    /// strip is single-prefix, so malformed offsets parse as 0 while genuine
    /// bare hex (no prefix) still parses.
    #[test]
    fn hex2int_rejects_repeated_prefix() {
        assert_eq!(hex2int("0x10x20"), 0);
        assert_eq!(hex2int("0xAB0X12"), 0);
        assert_eq!(hex2int("0xF37C"), 0xF37C);
        assert_eq!(hex2int("F37C"), 0xF37C);
    }

    /// R19-F1b/F1c: Go's underscore rule (shared with `parse_base0_u64`) and
    /// rejection of a leading `+`.
    #[test]
    fn hex2int_go_literal_rules() {
        assert_eq!(hex2int("0x1_0"), 0x10);
        assert_eq!(hex2int("0x_10"), 0x10);
        assert_eq!(hex2int("0x1__0"), 0);
        assert_eq!(hex2int("0x10_"), 0);
        assert_eq!(hex2int("0x+10"), 0);
        assert_eq!(hex2int("+10"), 0);
    }

    #[test]
    fn serde_roundtrip() {
        let cfg = HookConfig {
            library_dirs: vec!["/a".into()],
            libs: vec![LibHookConfig {
                library: "libc.so".into(),
                disable: false,
                configs: vec![BaseHookConfig {
                    symbols: vec!["open".into()],
                    offsets: vec![],
                }],
            }],
        };
        let s = serde_json::to_string(&cfg).unwrap();
        let back: HookConfig = serde_json::from_str(&s).unwrap();
        assert_eq!(back.libs[0].configs[0].symbols, vec!["open"]);
    }

    /// `deny_unknown_fields` pins the round-8 decision: configs that carry the
    /// removed `"regs"`/`"stack"` switches fail parsing instead of being
    /// silently dropped.
    #[test]
    fn removed_hook_keys_are_rejected() {
        for json in [r#"{"regs": true}"#, r#"{"stack": true}"#] {
            let err = serde_json::from_str::<BaseHookConfig>(json).unwrap_err();
            assert!(err.to_string().contains("unknown field"), "{err}");
        }
    }

    /// H7: the same deny policy at the lib and top levels — an unknown key
    /// at either level fails with "unknown field" (round-8 G9 only covered
    /// the point level, `BaseHookConfig`).
    #[test]
    fn removed_hook_keys_are_rejected_at_lib_and_top_levels() {
        let err = serde_json::from_str::<LibHookConfig>(r#"{"library": "libc.so", "regs": true}"#)
            .unwrap_err();
        assert!(err.to_string().contains("unknown field"), "{err}");

        let err = serde_json::from_str::<HookConfig>(
            r#"{"library_dirs": [], "libs": [], "stack": true}"#,
        )
        .unwrap_err();
        assert!(err.to_string().contains("unknown field"), "{err}");
    }

    /// R32-N1H: explicit null on all five Vec fields must behave like Go
    /// `encoding/json` (null → nil slice → empty), not error.
    #[test]
    fn json_null_hook_slice_fields_parse_ok() {
        let base: BaseHookConfig =
            serde_json::from_str(r#"{"symbols":null}"#).expect("symbols:null must parse");
        assert!(base.symbols.is_empty());

        let base: BaseHookConfig =
            serde_json::from_str(r#"{"offsets":null}"#).expect("offsets:null must parse");
        assert!(base.offsets.is_empty());

        let lib: LibHookConfig = serde_json::from_str(r#"{"library":"libc.so","configs":null}"#)
            .expect("configs:null must parse");
        assert!(lib.configs.is_empty());

        let cfg: HookConfig = serde_json::from_str(r#"{"library_dirs":null,"libs":null}"#)
            .expect("library_dirs/libs:null must parse");
        assert!(cfg.library_dirs.is_empty());
        assert!(cfg.libs.is_empty());
    }

    /// R32-N1H contrast: missing keys and explicit `[]` still parse as empty
    /// vecs (the asymmetry was only explicit null).
    #[test]
    fn missing_and_empty_hook_slices_parse_ok() {
        let base: BaseHookConfig =
            serde_json::from_str("{}").expect("missing symbols/offsets must parse");
        assert!(base.symbols.is_empty());
        assert!(base.offsets.is_empty());

        let lib: LibHookConfig = serde_json::from_str(r#"{"library":"libc.so","configs":[]}"#)
            .expect("empty configs must parse");
        assert!(lib.configs.is_empty());

        let cfg: HookConfig = serde_json::from_str(r#"{"library_dirs":[],"libs":[]}"#)
            .expect("empty arrays must parse");
        assert!(cfg.library_dirs.is_empty());
        assert!(cfg.libs.is_empty());
    }

    /// R33-N1S: explicit JSON null on the optional scalar `disable` must
    /// behave like Go `encoding/json` (null → false), not error.
    #[test]
    fn json_null_disable_parses_false() {
        let lib: LibHookConfig = serde_json::from_str(r#"{"library":"libc.so","disable":null}"#)
            .expect("disable:null must parse");
        assert!(!lib.disable);
    }
}
