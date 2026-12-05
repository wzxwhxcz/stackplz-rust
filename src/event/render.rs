//! Dev-format event rendering (the output layer, report W7).
//!
//! One event is one line, byte-compatible with upstream `dev`'s printed output:
//!
//! - syscall enter: `[pid|tid|comm] name(args) LR:0x.. PC:0x.. SP:0x..`
//! - syscall exit:  `[pid|tid|comm] name(args)`
//! - uprobe enter:  `[pid|tid|comm] name(args) LR:0x.. PC:0x.. SP:0x..`
//!
//! Every `PointArg` starts with one 9-byte `Arg_reg` TLV `[u8 index][u64 value]`
//! (Go's `binary.Read` of `{Index uint8; Address uint64}`: no padding). The
//! value is the register value; the argtype layer then renders it and consumes
//! any type-specific payload TLVs that only exist when the arg is read at this
//! point (`PointArg::read_more`). Mirrors Go `SyscallPoint.ParseEnterPoint` /
//! `ParseExitPoint` (`user/config/config_syscall.go`) and `UprobeEvent`.
//!
//! FIX4 item 2: the nine Go output flags arrive here as
//! [`RenderOptions`] (`config/global.rs`). `--showtime`/`--showuid` extend
//! the uuid prefix, `--getoff`/`--reg` resolve addresses through
//! `/proc/{pid}/maps`, `--json` renders the event as JSON. `--regs` has no
//! render effect (no register buffer in the decoded events — see
//! `RenderOptions`); `--showpc` has none either (Go only feeds the native
//! unwinder); `--color` is carried but the argtype hex-dump coloring is not
//! threaded yet. The 3-argument `render_*` fns are default-options wrappers
//! so existing callers and tests keep today's byte-identical output.

use anyhow::{anyhow, bail, Result};

use crate::argtype::parse_point_arg;
use crate::argtype::render::b2s_trim;
use crate::config::point_arg::EBPF_UPROBE_ENTER;
use crate::config::point_arg::{PointArg, UprobeArgs, EBPF_SYS_ENTER, EBPF_SYS_EXIT};
use crate::config::syscall_points::SyscallPointTable;
use crate::config::RenderOptions;
use crate::contract::args::ArgsCursor;
use crate::contract::decode::{PerfRecord, UprobeEnterEvent};
use crate::contract::types::EventContext;
use crate::util::reg::parse_reg;

/// The leading `Arg_reg` TLV is `[u8 index][u64 value]` — 9 bytes on the wire,
/// so the cursor's `next_raw_borrow` (which takes the payload size after the
/// index byte) is asked for 8.
const ARG_REG_VALUE_LEN: usize = 8;

/// `[pid|tid|comm]` — the dev `ContextEvent.GetUUID()`
/// (`user/event/event_context.go:110`) with dev's default flags
/// (`--showtime` / `--showuid` are off, so neither is part of the prefix).
pub fn uuid(ctx: &EventContext) -> String {
    uuid_with_options(ctx, &RenderOptions::default())
}

/// Go `GetUUID()` (`event_uprobe.go:87-97`, `event_raw_syscalls.go:104-113`):
/// `--showtime` prepends the event boot timestamp, `--showuid` prepends the
/// uid (uid outermost, so `[uid|ts|pid|tid|comm]` with both on).
pub fn uuid_with_options(ctx: &EventContext, opts: &RenderOptions) -> String {
    let mut s = format!("{}|{}|{}", ctx.pid, ctx.tid, b2s_trim(&ctx.comm));
    if opts.show_time {
        s = format!("{}|{}", ctx.ts, s);
    }
    if opts.show_uid {
        s = format!("{}|{}", ctx.uid, s);
    }
    format!("[{s}]")
}

/// `--getoff`: the `(offset)` suffix Go appends to `LR:0x%x` / `PC:0x%x`
/// (`event_raw_syscalls.go:145-148`, `event_uprobe.go:133-136`). The offset
/// comes from `/proc/{pid}/maps` via [`parse_reg`] (Go
/// `maps_helper.GetOffset`); when the address is in no segment Go returns
/// `UNNKOWN + 0x<addr>` (spelling as in Go) and this does the same.
/// NOTE: `parse_reg` re-reads `/proc/{pid}/maps` on every call (Go caches
/// the pid's maps), so `--getoff` costs two maps reads per rendered event.
fn offset_suffix(pid: u32, addr: u64) -> String {
    match parse_reg(pid, addr) {
        Ok(info) => format!("({info})"),
        Err(_) => format!("(UNNKOWN + 0x{addr:x})"),
    }
}

/// `--reg`: `, RegsInfo:\n<name>(0x<val> <info>)` per named register (Go
/// `GetStackTrace`, `event_context.go:251-264`). Only `lr`/`sp`/`pc` are
/// resolvable — they are the registers the decoded event carries. `x0`–`x29`
/// need the full register buffer `--regs` needs (not emitted by the eBPF
/// side), so those names are skipped; an address that resolves to no segment
/// is skipped too (Go prints a `ParseReg ... failed` line to stdout and
/// skips the entry — this skips silently instead of polluting the event
/// stream). Only enter events carry lr/pc/sp, so syscall-exit never gets
/// this suffix (Go only calls `GetStackTrace` for `SYSCALL_ENTER` and
/// uprobe events).
fn regs_info_suffix(ctx: &EventContext, lr: u64, sp: u64, pc: u64, reg_name: &str) -> String {
    if reg_name.trim().is_empty() {
        return String::new();
    }
    let mut lines = Vec::new();
    for name in reg_name.split(',') {
        let name = name.trim();
        let value = match name {
            "lr" => Some(lr),
            "sp" => Some(sp),
            "pc" => Some(pc),
            _ => None,
        };
        if let Some(value) = value {
            if let Ok(info) = parse_reg(ctx.pid, value) {
                lines.push(format!("{name}(0x{value:x} {info})"));
            }
        }
    }
    if lines.is_empty() {
        String::new()
    } else {
        format!(", RegsInfo:\n{}", lines.join("\n"))
    }
}

/// The `ContextFields` part of Go's JSON (`config_fmt.go:10-21`): `ts`,
/// `event_id`, `host_tid`, `host_pid`, `tid`, `pid`, `uid`, `arg_num`.
/// `comm` is the trimmed string (Go's `ContextFields.MarshalJSON` overrides
/// the `[16]byte` with the trimmed string).
fn context_json(ctx: &EventContext) -> serde_json::Map<String, serde_json::Value> {
    let mut m = serde_json::Map::new();
    m.insert("comm".to_string(), serde_json::json!(b2s_trim(&ctx.comm)));
    m.insert("ts".to_string(), serde_json::json!(ctx.ts));
    m.insert("event_id".to_string(), serde_json::json!(ctx.eventid));
    m.insert("host_tid".to_string(), serde_json::json!(ctx.host_tid));
    m.insert("host_pid".to_string(), serde_json::json!(ctx.host_pid));
    m.insert("tid".to_string(), serde_json::json!(ctx.tid));
    m.insert("pid".to_string(), serde_json::json!(ctx.pid));
    m.insert("uid".to_string(), serde_json::json!(ctx.uid));
    m.insert("arg_num".to_string(), serde_json::json!(ctx.argnum));
    m
}

/// Join `(name, value)` pairs into Go's `(name=value, ...)` shape.
fn join_point_args(kv: &[(String, String)]) -> String {
    let parts: Vec<String> = kv
        .iter()
        .map(|(name, value)| format!("{name}={value}"))
        .collect();
    format!("({})", parts.join(", "))
}

/// `(name, rendered value)` pairs — the shared parse behind
/// [`render_point_args`] and the `--json` `point_value` object.
fn render_point_args_kv(
    args: &[PointArg],
    cur: &mut ArgsCursor<'_>,
    render_point: u32,
    dump_hex: bool,
) -> Result<Vec<(String, String)>> {
    let mut out = Vec::with_capacity(args.len());
    for pa in args {
        let (_, reg) = cur.next_raw_borrow(ARG_REG_VALUE_LEN)?;
        // FFI boundary: never panic on a malformed payload; surface as error.
        let ptr = u64::from_le_bytes(
            reg.try_into()
                .map_err(|_| anyhow!("Arg_reg payload is not 8 bytes"))?,
        );
        let value = parse_point_arg(pa, ptr, cur, render_point, dump_hex)?;
        out.push((pa.name.clone(), value));
    }
    Ok(out)
}

/// `(name=value, ...)` — Go's `ParseEnterPoint` / `ParseExitPoint`.
///
/// Reads one leading `Arg_reg` per configured argument, then lets the argtype
/// layer parse the rest. `render_point` is `EBPF_SYS_ENTER` / `EBPF_SYS_EXIT`
/// (or `EBPF_UPROBE_ENTER`); `dump_hex` is the global `--dumphex` flag.
pub fn render_point_args(
    args: &[PointArg],
    cur: &mut ArgsCursor<'_>,
    render_point: u32,
    dump_hex: bool,
) -> Result<String> {
    let kv = render_point_args_kv(args, cur, render_point, dump_hex)?;
    Ok(join_point_args(&kv))
}

/// Render one decoded perf record in dev's `SyscallEvent.String()` shape.
///
/// Takes `&mut` because the args cursor is consumed in place. Default
/// options: today's byte-identical output (`--showtime`/`--showuid`/
/// `--getoff`/`--reg`/`--json` all off).
pub fn render_syscall_event(
    table: &SyscallPointTable,
    rec: &mut PerfRecord<'_>,
    dump_hex: bool,
) -> Result<String> {
    render_syscall_event_with_options(
        table,
        rec,
        &RenderOptions {
            dump_hex,
            ..Default::default()
        },
    )
}

/// FIX4 item 2: `SyscallEvent.String()` (`event_raw_syscalls.go:130-162`)
/// with the render options applied.
///
/// - `--json`: the `MarshalJSON` shape (`:112-144`) — `event`, the
///   `ContextFields`, hex-string `lr`/`sp`/`pc` on enter only, `nr`,
///   `point_name`, `point_str` and `point_value`, `stack_str`. Divergence:
///   Go's `point_str` is empty in JSON mode (it calls `ParsePointJson`
///   instead of `ParseEnterPoint`) and its `point_value` holds typed
///   values; this crate has no structured arg JSON, so `point_str` carries
///   the rendered `(name=value, ...)` string and `point_value` maps each
///   arg name to its rendered string.
/// - `--getoff`: `LR:0x%x(<offset>)` / `PC:0x%x(<offset>)` on enter.
/// - `--reg`: `, RegsInfo:\n...` after the line on enter only.
/// - `--showtime`/`--showuid`: the uuid prefix.
/// - `--regs`/`--showpc`/`--color`: no render effect (see `RenderOptions`).
pub fn render_syscall_event_with_options(
    table: &SyscallPointTable,
    rec: &mut PerfRecord<'_>,
    opts: &RenderOptions,
) -> Result<String> {
    match rec {
        PerfRecord::SyscallEnter(e) => {
            let point = table
                .by_nr(e.sysno)
                .ok_or_else(|| anyhow!("unknown syscall nr:{}", e.sysno))?;
            let kv = render_point_args_kv(
                &point.enter_point_args,
                &mut e.args,
                EBPF_SYS_ENTER,
                opts.dump_hex,
            )?;
            let args_str = join_point_args(&kv);
            let regs_info = regs_info_suffix(&e.context, e.lr, e.sp, e.pc, &opts.reg_name);
            if opts.fmt_json {
                let mut m = context_json(&e.context);
                m.insert("event".to_string(), serde_json::json!("sys_enter"));
                m.insert("lr".to_string(), serde_json::json!(format!("0x{:x}", e.lr)));
                m.insert("sp".to_string(), serde_json::json!(format!("0x{:x}", e.sp)));
                m.insert("pc".to_string(), serde_json::json!(format!("0x{:x}", e.pc)));
                m.insert("nr".to_string(), serde_json::json!(e.sysno));
                m.insert(
                    "point_name".to_string(),
                    serde_json::json!(point.name.clone()),
                );
                m.insert("point_str".to_string(), serde_json::json!(args_str));
                let point_value: serde_json::Map<String, serde_json::Value> = kv
                    .into_iter()
                    .map(|(k, v)| (k, serde_json::Value::String(v)))
                    .collect();
                m.insert(
                    "point_value".to_string(),
                    serde_json::Value::Object(point_value),
                );
                m.insert("stack_str".to_string(), serde_json::json!(regs_info));
                return Ok(serde_json::Value::Object(m).to_string());
            }
            let lr_str = if opts.get_off {
                format!("LR:0x{:x}{}", e.lr, offset_suffix(e.context.pid, e.lr))
            } else {
                format!("LR:0x{:x}", e.lr)
            };
            let pc_str = if opts.get_off {
                format!("PC:0x{:x}{}", e.pc, offset_suffix(e.context.pid, e.pc))
            } else {
                format!("PC:0x{:x}", e.pc)
            };
            Ok(format!(
                "{} {}{} {} {} SP:0x{:x}{}",
                uuid_with_options(&e.context, opts),
                point.name,
                args_str,
                lr_str,
                pc_str,
                e.sp,
                regs_info
            ))
        }
        PerfRecord::SyscallExit(e) => {
            let point = table
                .by_nr(e.sysno)
                .ok_or_else(|| anyhow!("unknown syscall nr:{}", e.sysno))?;
            let kv = render_point_args_kv(
                &point.exit_point_args,
                &mut e.args,
                EBPF_SYS_EXIT,
                opts.dump_hex,
            )?;
            let args_str = join_point_args(&kv);
            if opts.fmt_json {
                let mut m = context_json(&e.context);
                m.insert("event".to_string(), serde_json::json!("sys_exit"));
                m.insert("nr".to_string(), serde_json::json!(e.sysno));
                m.insert(
                    "point_name".to_string(),
                    serde_json::json!(point.name.clone()),
                );
                m.insert("point_str".to_string(), serde_json::json!(args_str));
                let point_value: serde_json::Map<String, serde_json::Value> = kv
                    .into_iter()
                    .map(|(k, v)| (k, serde_json::Value::String(v)))
                    .collect();
                m.insert(
                    "point_value".to_string(),
                    serde_json::Value::Object(point_value),
                );
                m.insert("stack_str".to_string(), serde_json::json!(""));
                return Ok(serde_json::Value::Object(m).to_string());
            }
            Ok(format!(
                "{} {}{}",
                uuid_with_options(&e.context, opts),
                point.name,
                args_str
            ))
        }
        // The syscall module loads `syscall.o`, whose map only emits 456/457.
        PerfRecord::UprobeEnter(e) => bail!(
            "uprobe event in the syscall stream (point_key {})",
            e.point_key
        ),
    }
}

/// Render one `UPROBE_ENTER` record against its resolved hook point.
///
/// `dump_hex` is the global `--dumphex` flag, threaded from `StackConfig`
/// exactly like the syscall side threads `SyscallConfig.dump_hex` (round 11
/// / Q1). It used to be hard-coded `false` here on the claim that the uprobe
/// point parser had baked the flag into every registered argtype — untrue:
/// only `buf` args get `at.dump_hex` baked (`point_parser.rs`), so struct
/// args silently rendered pretty instead of hex-dumping. Default options:
/// today's byte-identical output.
pub fn render_uprobe_event(
    e: &mut UprobeEnterEvent<'_>,
    point: &UprobeArgs,
    dump_hex: bool,
) -> Result<String> {
    render_uprobe_event_with_options(
        e,
        point,
        &RenderOptions {
            dump_hex,
            ..Default::default()
        },
    )
}

/// FIX4 item 2: `UprobeEvent.String()` (`event_uprobe.go:124-146`) with the
/// render options applied. `--json` is the `MarshalJSON` shape (`:99-122`):
/// `event`, hex-string `lr`/`sp`/`pc`, the `ContextFields`,
/// `probe_index`, `arg_name` (the hook point name), `arg_str` (the rendered
/// `(name=value, ...)` string), `stack_str`. `--getoff`/`--reg`/
/// `--showtime`/`--showuid` behave as on the syscall side;
/// `--regs`/`--showpc`/`--color` have no render effect (see
/// `RenderOptions`).
pub fn render_uprobe_event_with_options(
    e: &mut UprobeEnterEvent<'_>,
    point: &UprobeArgs,
    opts: &RenderOptions,
) -> Result<String> {
    let kv = render_point_args_kv(
        &point.point_args,
        &mut e.args,
        EBPF_UPROBE_ENTER,
        opts.dump_hex,
    )?;
    let args_str = join_point_args(&kv);
    let regs_info = regs_info_suffix(&e.context, e.lr, e.sp, e.pc, &opts.reg_name);
    if opts.fmt_json {
        let mut m = context_json(&e.context);
        m.insert("event".to_string(), serde_json::json!("uprobe"));
        m.insert("lr".to_string(), serde_json::json!(format!("0x{:x}", e.lr)));
        m.insert("sp".to_string(), serde_json::json!(format!("0x{:x}", e.sp)));
        m.insert("pc".to_string(), serde_json::json!(format!("0x{:x}", e.pc)));
        m.insert("probe_index".to_string(), serde_json::json!(e.point_key));
        m.insert(
            "arg_name".to_string(),
            serde_json::json!(point.name.clone()),
        );
        m.insert("arg_str".to_string(), serde_json::json!(args_str));
        m.insert("stack_str".to_string(), serde_json::json!(regs_info));
        return Ok(serde_json::Value::Object(m).to_string());
    }
    let lr_str = if opts.get_off {
        format!("LR:0x{:x}{}", e.lr, offset_suffix(e.context.pid, e.lr))
    } else {
        format!("LR:0x{:x}", e.lr)
    };
    let pc_str = if opts.get_off {
        format!("PC:0x{:x}{}", e.pc, offset_suffix(e.context.pid, e.pc))
    } else {
        format!("PC:0x{:x}", e.pc)
    };
    Ok(format!(
        "{} {}{} {} {} SP:0x{:x}{}",
        uuid_with_options(&e.context, opts),
        point.name,
        args_str,
        lr_str,
        pc_str,
        e.sp,
        regs_info
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::argtype::{get_arg_type_by_name, init_argtypes};
    use crate::contract::decode::decode_perf_record;

    const DEMO_TABLE: &str = r#"{
        "type": "syscall",
        "points": [{
            "nr": 999,
            "name": "demo",
            "params": [
                {"name": "fd", "type": "int"},
                {"name": "path", "type": "str"},
                {"name": "ret", "type": "int"}
            ]
        }]
    }"#;

    fn demo_table() -> SyscallPointTable {
        init_argtypes();
        SyscallPointTable::from_json_str(DEMO_TABLE).expect("test table must parse")
    }

    fn header(eventid: u32, pid: u32, tid: u32, comm: &str) -> EventContext {
        let mut c = [0u8; 16];
        let n = comm.len().min(c.len());
        c[..n].copy_from_slice(&comm.as_bytes()[..n]);
        EventContext {
            ts: 0x1000,
            eventid,
            host_pid: pid,
            host_tid: tid,
            pid,
            tid,
            uid: 5,
            comm: c,
            argnum: 0,
            padding: [0; 7],
        }
    }

    fn record(ctx: &EventContext, args: &[u8]) -> Vec<u8> {
        let mut v = bytemuck::bytes_of(ctx).to_vec();
        v.extend_from_slice(args);
        v
    }

    fn raw_u32(idx: u8, value: u32) -> Vec<u8> {
        let mut v = vec![idx];
        v.extend_from_slice(&value.to_le_bytes());
        v
    }

    /// One leading `Arg_reg` TLV: `[idx][u64 value]`.
    fn reg(idx: u8, value: u64) -> Vec<u8> {
        let mut v = vec![idx];
        v.extend_from_slice(&value.to_le_bytes());
        v
    }

    /// A length-prefixed payload TLV: `[idx][i32 len][bytes]`.
    fn prefixed(idx: u8, payload: &[u8]) -> Vec<u8> {
        let mut v = vec![idx];
        v.extend_from_slice(&(payload.len() as i32).to_le_bytes());
        v.extend_from_slice(payload);
        v
    }

    #[test]
    fn syscall_enter_renders_uuid_name_args_and_regs() {
        let table = demo_table();
        let ctx = header(456, 40, 30, "app");
        let mut args = Vec::new();
        args.extend_from_slice(&raw_u32(0, 999)); // sysno
        args.extend_from_slice(&reg(1, 0x4000)); // lr
        args.extend_from_slice(&reg(2, 0x5000)); // sp
        args.extend_from_slice(&reg(3, 0x6000)); // pc
        args.extend_from_slice(&reg(4, 42)); // fd
        args.extend_from_slice(&reg(5, 0xdead_0000)); // path pointer
        args.extend_from_slice(&prefixed(5, b"./x\0")); // path payload
        let raw = record(&ctx, &args);
        let mut rec = decode_perf_record(&raw).unwrap();
        let line = render_syscall_event(&table, &mut rec, false).unwrap();
        assert_eq!(
            line,
            "[40|30|app] demo(fd=42, path=0xdead0000(./x)) LR:0x4000 PC:0x6000 SP:0x5000"
        );
    }

    /// On exit, enter-only args are rendered as their bare register value (the
    /// kernel writes the leading `Arg_reg` but no payload), and `ret` last.
    #[test]
    fn syscall_exit_renders_args_and_ret() {
        let table = demo_table();
        let ctx = header(457, 40, 30, "app");
        let mut args = Vec::new();
        args.extend_from_slice(&raw_u32(0, 999)); // sysno
        args.extend_from_slice(&reg(1, 42)); // fd
        args.extend_from_slice(&reg(2, 0xdead_0000)); // path (pointer only)
        args.extend_from_slice(&reg(3, 7)); // ret (save_index)
        let raw = record(&ctx, &args);
        let mut rec = decode_perf_record(&raw).unwrap();
        let line = render_syscall_event(&table, &mut rec, false).unwrap();
        assert_eq!(line, "[40|30|app] demo(fd=42, path=0xdead0000, ret=7)");
    }

    #[test]
    fn unknown_argtype_is_an_error() {
        let table = demo_table();
        let mut args = table.by_nr(999).unwrap().enter_point_args.clone();
        args[0].type_index = u32::MAX; // never registered
        let blob = reg(4, 42);
        let mut cur = ArgsCursor::new(&blob);
        let err = render_point_args(&args[..1], &mut cur, EBPF_SYS_ENTER, false).unwrap_err();
        assert!(format!("{err:#}").contains("unknown argtype"), "{err:#}");
    }

    #[test]
    fn missing_args_are_an_underflow_error() {
        let table = demo_table();
        let args = &table.by_nr(999).unwrap().enter_point_args;
        let mut cur = ArgsCursor::new(&[]);
        let err = render_point_args(args, &mut cur, EBPF_SYS_ENTER, false).unwrap_err();
        assert!(format!("{err:#}").contains("args underflow"), "{err:#}");
    }

    #[test]
    fn unknown_syscall_number_is_an_error() {
        let table = demo_table();
        let ctx = header(456, 1, 1, "x");
        let mut args = Vec::new();
        args.extend_from_slice(&raw_u32(0, 888));
        args.extend_from_slice(&reg(1, 0));
        args.extend_from_slice(&reg(2, 0));
        args.extend_from_slice(&reg(3, 0));
        let raw = record(&ctx, &args);
        let mut rec = decode_perf_record(&raw).unwrap();
        let err = render_syscall_event(&table, &mut rec, false).unwrap_err();
        assert!(
            format!("{err:#}").contains("unknown syscall nr:888"),
            "{err:#}"
        );
    }

    #[test]
    fn uprobe_enter_renders_point_name_and_args() {
        init_argtypes();
        let ctx = header(458, 40, 30, "app");
        let mut args = Vec::new();
        args.extend_from_slice(&raw_u32(0, 3)); // point_key
        args.extend_from_slice(&reg(1, 0xa)); // lr
        args.extend_from_slice(&reg(2, 0xb)); // sp
        args.extend_from_slice(&reg(3, 0xc)); // pc
        args.extend_from_slice(&reg(4, 42)); // arg_0
        let raw = record(&ctx, &args);
        let rec = decode_perf_record(&raw).unwrap();
        let PerfRecord::UprobeEnter(mut e) = rec else {
            panic!("expected UprobeEnter");
        };
        let mut point = UprobeArgs::new();
        point.name = "myhook".to_string();
        point.point_args.push(PointArg::new_uprobe(
            "arg_0",
            get_arg_type_by_name("int").type_index,
            0,
        ));
        let line = render_uprobe_event(&mut e, &point, false).unwrap();
        assert_eq!(line, "[40|30|app] myhook(arg_0=42) LR:0xa PC:0xc SP:0xb");
    }

    /// Round 11 / Q1: a struct argument without a formatter hits the
    /// lossless fallback in `parse_struct`; on the uprobe path it must honour
    /// `--dumphex` exactly like the syscall path does. Before this round
    /// `render_uprobe_event` hard-coded `dump_hex=false`, so the struct
    /// rendered pretty even with the flag on. `iovec_x2` is a registered
    /// struct type with no formatter (unlike `dirent`/`iovec`/`msghdr`,
    /// which have their own parse arms).
    #[test]
    fn uprobe_struct_fallback_honours_dump_hex() {
        init_argtypes();
        let ctx = header(458, 40, 30, "app");
        let mut args = Vec::new();
        args.extend_from_slice(&raw_u32(0, 3)); // point_key
        args.extend_from_slice(&reg(1, 0xa)); // lr
        args.extend_from_slice(&reg(2, 0xb)); // sp
        args.extend_from_slice(&reg(3, 0xc)); // pc
        args.extend_from_slice(&reg(4, 0x20)); // struct pointer
        args.extend_from_slice(&prefixed(4, b"hi\x00x")); // struct payload
        let raw = record(&ctx, &args);
        let rec = decode_perf_record(&raw).unwrap();
        let PerfRecord::UprobeEnter(mut e) = rec else {
            panic!("expected UprobeEnter");
        };
        let mut point = UprobeArgs::new();
        point.name = "myhook".to_string();
        point.point_args.push(PointArg::new_uprobe(
            "s",
            get_arg_type_by_name("iovec_x2").type_index,
            0,
        ));
        let line = render_uprobe_event(&mut e, &point, false).unwrap();
        assert_eq!(
            line,
            "[40|30|app] myhook(s=0x20(hi\\x00x)) LR:0xa PC:0xc SP:0xb"
        );
        let rec = decode_perf_record(&raw).unwrap();
        let PerfRecord::UprobeEnter(mut e) = rec else {
            panic!("expected UprobeEnter");
        };
        let line = render_uprobe_event(&mut e, &point, true).unwrap();
        assert_eq!(
            line,
            "[40|30|app] myhook(s=0x20(\n0000  68 69 00 78                                      |hi.x            |\n)) LR:0xa PC:0xc SP:0xb"
        );
    }

    /// Round 11 / Q1 (control): a `buf` argument hex-dumps when the flag is
    /// on and renders pretty when it is off, through the same uprobe path —
    /// the flag must flow for every arg kind, not just the struct fallback.
    #[test]
    fn uprobe_buf_honours_dump_hex() {
        init_argtypes();
        let ctx = header(458, 40, 30, "app");
        let mut args = Vec::new();
        args.extend_from_slice(&raw_u32(0, 3)); // point_key
        args.extend_from_slice(&reg(1, 0xa)); // lr
        args.extend_from_slice(&reg(2, 0xb)); // sp
        args.extend_from_slice(&reg(3, 0xc)); // pc
        args.extend_from_slice(&reg(4, 0x20)); // buffer pointer
        args.extend_from_slice(&prefixed(4, b"hi\x00x")); // buffer payload
        let raw = record(&ctx, &args);
        let rec = decode_perf_record(&raw).unwrap();
        let PerfRecord::UprobeEnter(mut e) = rec else {
            panic!("expected UprobeEnter");
        };
        let mut point = UprobeArgs::new();
        point.name = "myhook".to_string();
        point.point_args.push(PointArg::new_uprobe(
            "b",
            crate::argtype::r_buffer_len(256),
            0,
        ));
        let line = render_uprobe_event(&mut e, &point, false).unwrap();
        assert_eq!(
            line,
            "[40|30|app] myhook(b=0x20(hi\\x00x)) LR:0xa PC:0xc SP:0xb"
        );
        let rec = decode_perf_record(&raw).unwrap();
        let PerfRecord::UprobeEnter(mut e) = rec else {
            panic!("expected UprobeEnter");
        };
        let line = render_uprobe_event(&mut e, &point, true).unwrap();
        assert_eq!(
            line,
            "[40|30|app] myhook(b=0x20(\n0000  68 69 00 78                                      |hi.x            |\n)) LR:0xa PC:0xc SP:0xb"
        );
    }

    /// A cursor too short for the leading `Arg_reg` TLV must produce an Err
    /// (underflow), never a panic from `try_into().expect`.
    #[test]
    fn render_point_args_short_cursor_returns_err_not_panic() {
        init_argtypes();
        let mut cur = ArgsCursor::new(&[0u8; 2]); // index + 1 byte, not 8
        let pa = PointArg::new_uprobe("arg_0", get_arg_type_by_name("int").type_index, 0);
        let err = render_point_args(&[pa], &mut cur, EBPF_UPROBE_ENTER, false).unwrap_err();
        assert!(format!("{err:#}").contains("args underflow"), "{err:#}");
    }

    #[test]
    fn render_point_args_empty_args_renders_parens() {
        let mut cur = ArgsCursor::new(&[]);
        assert_eq!(
            render_point_args(&[], &mut cur, EBPF_SYS_ENTER, false).unwrap(),
            "()"
        );
    }

    /// FIX4 item 2: `--showtime` prepends the boot timestamp, `--showuid`
    /// prepends the uid (uid outermost). The `header()` helper sets
    /// ts 0x1000 and uid 5.
    #[test]
    fn uuid_showtime_and_showuid_prefix() {
        let ctx = header(456, 40, 30, "app");
        assert_eq!(uuid(&ctx), "[40|30|app]");
        let opts = RenderOptions {
            show_time: true,
            ..Default::default()
        };
        assert_eq!(uuid_with_options(&ctx, &opts), "[4096|40|30|app]");
        let opts = RenderOptions {
            show_uid: true,
            ..Default::default()
        };
        assert_eq!(uuid_with_options(&ctx, &opts), "[5|40|30|app]");
        let opts = RenderOptions {
            show_time: true,
            show_uid: true,
            ..Default::default()
        };
        assert_eq!(uuid_with_options(&ctx, &opts), "[5|4096|40|30|app]");
    }

    /// FIX4 item 2: `--getoff` appends the maps offset to LR/PC. Pid
    /// u32::MAX can never exist, so `parse_reg` fails and Go's
    /// `UNNKOWN + 0x<addr>` fallback is exercised deterministically.
    #[test]
    fn getoff_falls_back_to_unknown_for_dead_pid() {
        let table = demo_table();
        let ctx = header(456, u32::MAX, 30, "app");
        let mut args = Vec::new();
        args.extend_from_slice(&raw_u32(0, 999)); // sysno
        args.extend_from_slice(&reg(1, 0x4000)); // lr
        args.extend_from_slice(&reg(2, 0x5000)); // sp
        args.extend_from_slice(&reg(3, 0x6000)); // pc
        args.extend_from_slice(&reg(4, 42)); // fd
        args.extend_from_slice(&reg(5, 0xdead_0000)); // path pointer
        args.extend_from_slice(&prefixed(5, b"./x\0")); // path payload
        let raw = record(&ctx, &args);
        let mut rec = decode_perf_record(&raw).unwrap();
        let opts = RenderOptions {
            get_off: true,
            ..Default::default()
        };
        let line = render_syscall_event_with_options(&table, &mut rec, &opts).unwrap();
        assert_eq!(
            line,
            "[4294967295|30|app] demo(fd=42, path=0xdead0000(./x)) \
             LR:0x4000(UNNKOWN + 0x4000) PC:0x6000(UNNKOWN + 0x6000) SP:0x5000"
        );
    }

    /// FIX4 item 2: `--getoff` success path — the event pid is this test
    /// process and LR is an address inside its own mapping, so `parse_reg`
    /// resolves it to `<basename> + 0x<offset>`.
    #[test]
    fn getoff_resolves_an_address_in_own_maps() {
        static PROBE_STATIC: u8 = 0;
        let addr = &PROBE_STATIC as *const u8 as u64;
        let table = demo_table();
        let ctx = header(456, std::process::id(), 30, "app");
        let mut args = Vec::new();
        args.extend_from_slice(&raw_u32(0, 999)); // sysno
        args.extend_from_slice(&reg(1, addr)); // lr
        args.extend_from_slice(&reg(2, 0x5000)); // sp
        args.extend_from_slice(&reg(3, 0x6000)); // pc
        args.extend_from_slice(&reg(4, 42)); // fd
        args.extend_from_slice(&reg(5, 0xdead_0000)); // path pointer
        args.extend_from_slice(&prefixed(5, b"./x\0")); // path payload
        let raw = record(&ctx, &args);
        let mut rec = decode_perf_record(&raw).unwrap();
        let opts = RenderOptions {
            get_off: true,
            ..Default::default()
        };
        let line = render_syscall_event_with_options(&table, &mut rec, &opts).unwrap();
        // LR is an address in this process's own mapping: resolved.
        assert!(
            line.contains(&format!("LR:0x{addr:x}(")) && line.contains(" + 0x"),
            "{line}"
        );
        // PC (0x6000) is in no segment: Go's `UNNKOWN + 0x<addr>` fallback.
        assert!(line.contains("PC:0x6000(UNNKOWN + 0x6000)"), "{line}");
    }

    /// FIX4 item 2: `--reg lr` appends the resolved register line; `--reg
    /// x0` (no register buffer in the decoded event) appends nothing; a
    /// dead pid resolves nothing.
    #[test]
    fn reg_flag_resolves_lr_sp_pc_only() {
        init_argtypes();
        static PROBE_STATIC: u8 = 0;
        let addr = &PROBE_STATIC as *const u8 as u64;
        let ctx = header(458, std::process::id(), 30, "app");
        let mut args = Vec::new();
        args.extend_from_slice(&raw_u32(0, 3)); // point_key
        args.extend_from_slice(&reg(1, addr)); // lr
        args.extend_from_slice(&reg(2, 0xb)); // sp
        args.extend_from_slice(&reg(3, 0xc)); // pc
        args.extend_from_slice(&reg(4, 42)); // arg_0
        let raw = record(&ctx, &args);
        let mut point = UprobeArgs::new();
        point.name = "myhook".to_string();
        point.point_args.push(PointArg::new_uprobe(
            "arg_0",
            get_arg_type_by_name("int").type_index,
            0,
        ));

        let opts = RenderOptions {
            reg_name: "lr".to_string(),
            ..Default::default()
        };
        let rec = decode_perf_record(&raw).unwrap();
        let PerfRecord::UprobeEnter(mut e) = rec else {
            panic!("expected UprobeEnter");
        };
        let line = render_uprobe_event_with_options(&mut e, &point, &opts).unwrap();
        assert!(line.contains(", RegsInfo:\nlr(0x"), "{line}");
        assert!(line.contains(" + 0x"), "{line}");

        // x0 has no data in the decoded event: no suffix at all.
        let opts = RenderOptions {
            reg_name: "x0".to_string(),
            ..Default::default()
        };
        let rec = decode_perf_record(&raw).unwrap();
        let PerfRecord::UprobeEnter(mut e) = rec else {
            panic!("expected UprobeEnter");
        };
        let line = render_uprobe_event_with_options(&mut e, &point, &opts).unwrap();
        assert!(!line.contains("RegsInfo"), "{line}");

        // A dead pid resolves nothing either.
        let ctx = header(458, u32::MAX, 30, "app");
        let raw = record(&ctx, &args);
        let rec = decode_perf_record(&raw).unwrap();
        let PerfRecord::UprobeEnter(mut e) = rec else {
            panic!("expected UprobeEnter");
        };
        let opts = RenderOptions {
            reg_name: "lr".to_string(),
            ..Default::default()
        };
        let line = render_uprobe_event_with_options(&mut e, &point, &opts).unwrap();
        assert!(!line.contains("RegsInfo"), "{line}");
    }

    /// FIX4 item 2: `--json` renders the syscall enter/exit shapes (Go
    /// `SyscallEvent.MarshalJSON`): `event`, the `ContextFields`, hex-string
    /// `lr`/`sp`/`pc` on enter only, `nr`, `point_name`, `point_str`,
    /// `point_value`, `stack_str`.
    #[test]
    fn json_syscall_enter_and_exit_shapes() {
        let table = demo_table();
        let ctx = header(456, 40, 30, "app");
        let mut args = Vec::new();
        args.extend_from_slice(&raw_u32(0, 999)); // sysno
        args.extend_from_slice(&reg(1, 0x4000)); // lr
        args.extend_from_slice(&reg(2, 0x5000)); // sp
        args.extend_from_slice(&reg(3, 0x6000)); // pc
        args.extend_from_slice(&reg(4, 42)); // fd
        args.extend_from_slice(&reg(5, 0xdead_0000)); // path pointer
        args.extend_from_slice(&prefixed(5, b"./x\0")); // path payload
        let raw = record(&ctx, &args);
        let mut rec = decode_perf_record(&raw).unwrap();
        let opts = RenderOptions {
            fmt_json: true,
            ..Default::default()
        };
        let line = render_syscall_event_with_options(&table, &mut rec, &opts).unwrap();
        let v: serde_json::Value = serde_json::from_str(&line).unwrap();
        assert_eq!(v["event"], "sys_enter");
        assert_eq!(v["comm"], "app");
        assert_eq!(v["pid"], 40);
        assert_eq!(v["tid"], 30);
        assert_eq!(v["uid"], 5);
        assert_eq!(v["ts"], 0x1000);
        assert_eq!(v["lr"], "0x4000");
        assert_eq!(v["sp"], "0x5000");
        assert_eq!(v["pc"], "0x6000");
        assert_eq!(v["nr"], 999);
        assert_eq!(v["point_name"], "demo");
        assert_eq!(v["point_str"], "(fd=42, path=0xdead0000(./x))");
        assert_eq!(v["point_value"]["fd"], "42");
        assert_eq!(v["stack_str"], "");

        // Exit: no lr/sp/pc keys, `ret` in the args.
        let ctx = header(457, 40, 30, "app");
        let mut args = Vec::new();
        args.extend_from_slice(&raw_u32(0, 999)); // sysno
        args.extend_from_slice(&reg(1, 42)); // fd
        args.extend_from_slice(&reg(2, 0xdead_0000)); // path (pointer only)
        args.extend_from_slice(&reg(3, 7)); // ret (save_index)
        let raw = record(&ctx, &args);
        let mut rec = decode_perf_record(&raw).unwrap();
        let line = render_syscall_event_with_options(&table, &mut rec, &opts).unwrap();
        let v: serde_json::Value = serde_json::from_str(&line).unwrap();
        assert_eq!(v["event"], "sys_exit");
        assert!(v.get("lr").is_none(), "{v}");
        assert!(v.get("sp").is_none(), "{v}");
        assert!(v.get("pc").is_none(), "{v}");
        assert_eq!(v["point_value"]["ret"], "7");
    }

    /// FIX4 item 2: `--json` renders the uprobe shape (Go
    /// `UprobeEvent.MarshalJSON`): `event`, hex-string `lr`/`sp`/`pc`,
    /// `probe_index`, `arg_name`, `arg_str`, `stack_str`.
    #[test]
    fn json_uprobe_shape() {
        init_argtypes();
        let ctx = header(458, 40, 30, "app");
        let mut args = Vec::new();
        args.extend_from_slice(&raw_u32(0, 3)); // point_key
        args.extend_from_slice(&reg(1, 0xa)); // lr
        args.extend_from_slice(&reg(2, 0xb)); // sp
        args.extend_from_slice(&reg(3, 0xc)); // pc
        args.extend_from_slice(&reg(4, 42)); // arg_0
        let raw = record(&ctx, &args);
        let rec = decode_perf_record(&raw).unwrap();
        let PerfRecord::UprobeEnter(mut e) = rec else {
            panic!("expected UprobeEnter");
        };
        let mut point = UprobeArgs::new();
        point.name = "myhook".to_string();
        point.point_args.push(PointArg::new_uprobe(
            "arg_0",
            get_arg_type_by_name("int").type_index,
            0,
        ));
        let opts = RenderOptions {
            fmt_json: true,
            ..Default::default()
        };
        let line = render_uprobe_event_with_options(&mut e, &point, &opts).unwrap();
        let v: serde_json::Value = serde_json::from_str(&line).unwrap();
        assert_eq!(v["event"], "uprobe");
        assert_eq!(v["comm"], "app");
        assert_eq!(v["lr"], "0xa");
        assert_eq!(v["sp"], "0xb");
        assert_eq!(v["pc"], "0xc");
        assert_eq!(v["probe_index"], 3);
        assert_eq!(v["arg_name"], "myhook");
        assert_eq!(v["arg_str"], "(arg_0=42)");
        assert_eq!(v["stack_str"], "");
    }
}
