//! CLI entry point: one root command, `runFunc`-style module selection.
//!
//! Mirrors package `cli` and `cli/cmd` from the upstream Go project:
//!
//! - `cli.Start()` / `cmd.Execute()` => [`start`]
//! - `persistentPreRunEFunc`         => [`root::persistent_pre_run`]
//! - `runFunc` (`root.go:373-455`)   => [`run_func`]
//!
//! Module selection follows dev exactly (`root.go:386-396`):
//!
//! ```text
//! if brk address set        -> brk module        (removed: see DONE §W10)
//! else if SysCallConf.Enable-> perf + syscall
//! else if hook points exist -> perf + stack
//! else                      -> Fatal "hook nothing, plz set -w/--point or -s/--syscall or --brk"
//! ```
//!
//! Two behaviour fixes over the previous rounds:
//! - **no subcommand now runs** instead of printing help and exiting 0 (W3);
//! - **`hook nothing` is fatal** instead of silently starting nothing (W2/W18),
//!   and a module that fails to start now terminates the process instead of
//!   leaving a zombie waiting for a signal (W18, `root.go:403-407`
//!   `os.Exit(1)`).

pub mod args;
pub mod root;
pub mod stack_cmd;
pub mod syscall_cmd;

use crate::config::{GlobalConfig, TargetConfig};
use args::Cli;
use clap::Parser;
#[cfg(test)]
use std::sync::atomic::AtomicU64;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc};

/// Exit codes. Upstream dev has two failure classes:
/// - `panic` on bad input (Go runtime exits **2**),
/// - `logger.Fatal`/`os.Exit(1)` on runtime failure (exit **1**).
///
/// The report (§4.3, W18) calls out that this crate used to answer "1" to
/// everything. Reproducing the split makes the failure class observable by
/// scripts, which is the "verifiable alignment" the brief asks for.
pub const EXIT_OK: i32 = 0;
/// Runtime failure: module start failure, `hook nothing`.
pub const EXIT_RUNTIME: i32 = 1;
/// Usage/config failure: bad list entry, unknown syscall, unknown package.
pub const EXIT_USAGE: i32 = 2;

/// Errors surfaced by the run phase.
#[derive(Debug)]
pub enum RunError {
    /// `hook nothing, plz set -w/--point or -s/--syscall or --brk`
    NothingToHook,
    /// A module failed to start; dev exits immediately (`root.go:403-407`).
    Module(String),
    /// Configuration error discovered while building the module configs.
    Usage(String),
}

impl RunError {
    pub fn exit_code(&self) -> i32 {
        match self {
            RunError::NothingToHook | RunError::Module(_) => EXIT_RUNTIME,
            RunError::Usage(_) => EXIT_USAGE,
        }
    }

    pub fn message(&self) -> String {
        match self {
            RunError::NothingToHook => {
                "hook nothing, plz set -w/--point or -s/--syscall or --brk".to_string()
            }
            RunError::Module(msg) => msg.clone(),
            RunError::Usage(msg) => format!("Error: {msg}"),
        }
    }
}

/// Parse command-line arguments and run. Mirrors `cli.Start()`.
pub fn start() -> i32 {
    // clap exits 2 on a parse error / 0 on --help, like cobra (`Execute` →
    // `os.Exit(1)` on error, but cobra itself exits 1; the brief keeps 2 for
    // usage errors so the class matches Go's panic path).
    let cli = Cli::parse();

    // One shared Logger for the whole run (FIX3 F5): diagnostics and the
    // `start N modules` banner go through it, so `--quiet`/`-o`/`--out`
    // apply everywhere Go's configured logger applies (`root.go:40,417`).
    let logger = Arc::new(crate::logger::Logger::new(""));

    let mut global = GlobalConfig::from(&cli);
    let mut target = TargetConfig::default();

    // FIX5 item 1: open the `-o/--out` file BEFORE the BPF check (Go
    // `persistentPreRunEFunc`, `cli/cmd/root.go:84-108`, opens the log first,
    // so the earliest warnings — `CheckKernelConfig failed ...` and later
    // `can not find package ...` / `warn, no running process ...` — reach the
    // file instead of only the terminal). Go bases the path on the working
    // directory (`os.Getwd()`), not the executable directory — match that; the
    // exec-dir base was a divergence (RSI-FIX4 P3 #4), now decided and
    // documented.
    if !global.log_file.is_empty() {
        let base = std::env::current_dir()
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_else(|_| ".".to_string());
        if let Err(e) = logger.set_out_file(&base, &global.log_file, global.quiet) {
            logger.println(&format!("failed to open log file: {e:#}"));
            return EXIT_RUNTIME;
        }
    }

    // Kernel BPF capability check (dev `root.go:109-113`, after the logger is
    // set) is skippable with `--nocheck`. It used to run unconditionally in
    // `main.rs` and the flag did nothing (report W15).
    if !cli.nocheck {
        #[cfg(target_os = "linux")]
        if let Err(e) = crate::ebpf::is_enable_bpf() {
            logger.println(&format!("CheckKernelConfig failed, error:{e}"));
            return EXIT_USAGE;
        }
    }

    if let Err(e) = root::persistent_pre_run(&mut global, &mut target, &logger) {
        logger.println(&format!("Error: {e}"));
        return EXIT_USAGE;
    }

    match run_func(&global, &target, &logger) {
        Ok(()) => EXIT_OK,
        Err(error) => {
            logger.println(&error.message());
            error.exit_code()
        }
    }
}

/// `runFunc` (`root.go:373-455`): pick the module(s), start them, wait.
fn run_func(
    global: &GlobalConfig,
    target: &TargetConfig,
    logger: &Arc<crate::logger::Logger>,
) -> Result<(), RunError> {
    // The `-w` parse resolves argument types, so the registry must be up
    // before anything parses points (`stack_cmd::run` repeats the call; the
    // OnceLock makes the second one a no-op).
    crate::argtype::init_argtypes();

    // Load the syscall point table once (embedded, or `-c/--config` override —
    // report W16) and resolve `-s/--no-syscall` against it.
    let mut table = syscall_cmd::load_point_table(global, logger)
        .map_err(|e| RunError::Usage(e.to_string()))?;

    // Round 11 / P1: parse `-w` points and dispatch `]s`/`]ss` bindings into
    // the syscall table *before* selection — Go's order is `LoadConfig`,
    // then `Parse_HookPoint` + `GetSyscall` (which appends the bound names
    // to the syscall spec), then `Parse_Syscall` (`root.go:259-290`,
    // `config_module.go:272-283`).
    let dispatch = dispatch_w_points(global, target, &mut table)
        .map_err(|e| RunError::Usage(e.to_string()))?;
    let syscall_spec = merge_syscall_spec(&global.syscall, &dispatch.bound_names);
    let selection =
        crate::config::syscall_select::select(&mut table, &syscall_spec, &global.no_syscall)
            .map_err(|e| RunError::Usage(e.to_string()))?;

    let has_uprobe_points = dispatch
        .w_points
        .as_ref()
        .is_some_and(|(_, points)| !points.is_empty())
        || stack_cmd::has_uprobe_config(global).map_err(|e| RunError::Usage(e.to_string()))?;

    // FIX5 item 4: `--dumpret` (Go `root.go:340-344`): dump the `ret`
    // offsets for every hook point's symbol, then exit 0 directly — do not
    // start any module (Go `os.Exit(0)` at the end of `DumpSymbolRet`,
    // `root.go:380`). This used to live inside the stack module thread
    // (`stack_cmd::run`), where the module-completion machinery read the
    // clean return as "stopped without a signal" and exited 1.
    if global.dump_ret && has_uprobe_points {
        let probes = stack_cmd::build_probes_with_logger(global, target, dispatch.w_points, logger)
            .map_err(|e| RunError::Usage(e.to_string()))?;
        stack_cmd::dump_symbol_ret(probes.iter().flat_map(|(_, pts)| pts.iter()), logger);
        return Ok(());
    }

    // Dev order: syscall before stack. Without a binding the old either-or
    // rule stands (a `-s` run does not fall back to stack hook points); when
    // a `]s` binding exists the syscall module is enabled *in addition* to
    // the stack module, because one run now genuinely needs both.
    let mut modules = Vec::new();
    if selection.enable {
        modules.push(ModuleKind::Syscall);
    }
    if has_uprobe_points && (!selection.enable || !dispatch.bound_names.is_empty()) {
        modules.push(ModuleKind::Stack);
    }
    if modules.is_empty() {
        return Err(RunError::NothingToHook);
    }

    run_modules(
        modules,
        global,
        target,
        table,
        selection,
        dispatch.w_points,
        logger,
    )
}

/// Outcome of `dispatch_w_points` (round 11 / P1): the `-w` points that
/// remain for the stack module, and the syscall names bound into the table.
/// A named struct (rather than a nested tuple) keeps the dispatch signature
/// under clippy's `type_complexity` limit.
#[derive(Debug)]
struct WDispatch {
    /// Remaining `-w` points for the stack module (`None` when there is no
    /// `-w` input or nothing remains). The resolved library carries the
    /// attach triple (N3) so the container probe can attach to an APK member.
    w_points: Option<(crate::util::ResolvedLib, Vec<crate::config::UprobeArgs>)>,
    /// Syscall names bound into the table, for the `-s` spec merge.
    bound_names: Vec<String>,
}

/// Parse `-w/--point` and dispatch `]s`/`]ss` bindings into the syscall
/// table (round 11 / P1, Go `GetSyscall`, `config_module.go:272-283`).
///
/// A bound point is removed from the uprobe list and its name is returned so
/// the caller can merge it into the syscall spec before selection; an
/// unknown bound name is an error (see `update_syscall_point`).
///
/// An exit companion (`get_exit_point`) carries `bind_syscall == false`, so
/// it always stays in the uprobe list — Go's `GetExitPoint` does not copy
/// `BindSyscall` either (`config_uprobe.go:26-43`).
///
/// Round 14 / R13-3: a bound main with an exit offset is contradictory
/// input and bails in `update_syscall_point`. The main is traced by the
/// syscall module, but its exit companion would be orphaned in the uprobe
/// list, and no module can supply the entry registers the companion's SAVE
/// branch needs — it would report exit-time registers as if they were
/// entry-time ones. (No CLI input currently produces that combination — the
/// `]s` suffix strip leaves the string ending in `]`, so the exit-offset
/// parse sees trailing garbage like `0x40]` and fails, leaving the offset
/// at 0 — but the check guards the invariant if the parser ever changes.)
fn dispatch_w_points(
    global: &GlobalConfig,
    target: &TargetConfig,
    table: &mut crate::config::SyscallPointTable,
) -> anyhow::Result<WDispatch> {
    if global.hook_point.is_empty() {
        return Ok(WDispatch {
            w_points: None,
            bound_names: Vec::new(),
        });
    }
    let resolved = crate::util::find_lib_resolved(&global.library, &target.library_dirs)?;
    let points = crate::config::point_parser::parse_hook_point(
        &global.hook_point,
        &resolved.lib_path,
        global.dump_hex,
    )?;
    let mut bound_names = Vec::new();
    let mut remaining = Vec::new();
    for point in points {
        if table.update_syscall_point(&point)? {
            bound_names.push(point.name.clone());
        } else {
            remaining.push(point);
        }
    }
    let w_points = if remaining.is_empty() {
        None
    } else {
        Some((resolved, remaining))
    };
    Ok(WDispatch {
        w_points,
        bound_names,
    })
}

/// Merge bound `-w ...]s` names into the `-s/--syscall` spec (round 11 / P1):
/// Go appends `GetSyscall`'s return to `gconfig.SysCall` before
/// `Parse_Syscall` (`root.go:281-284`), so a bare `-w 'write[...]s'` enables
/// the syscall module with no `-s` at all. Empty parts are skipped so the
/// merged spec never starts with a stray comma.
fn merge_syscall_spec(base: &str, bound_names: &[String]) -> String {
    let mut parts: Vec<&str> = Vec::new();
    if !base.is_empty() {
        parts.push(base);
    }
    parts.extend(bound_names.iter().map(String::as_str));
    parts.join(",")
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ModuleKind {
    Syscall,
    Stack,
}

impl ModuleKind {
    fn name(self) -> &'static str {
        match self {
            ModuleKind::Syscall => crate::module::MODULE_NAME_SYSCALL,
            ModuleKind::Stack => crate::module::MODULE_NAME_STACK,
        }
    }
}

/// Decide what one module-completion message means (round 12 / R11-4): a
/// trace module never legitimately ends on its own, so an Ok completion is a
/// failure too — unless we were interrupted (Ctrl-C), the only clean stop.
/// Pure, so the run_modules wait loop is testable without threads or channels.
/// Returns `None` when the run should end cleanly, else the error to surface.
fn handle_module_completion(
    name: &str,
    error: Option<String>,
    interrupt: bool,
) -> Option<RunError> {
    if interrupt {
        return None;
    }
    match error {
        Some(e) => Some(RunError::Module(format!(
            "{name}\tmodule Run failed, [skip it]. error:{e}"
        ))),
        None => Some(RunError::Module(format!(
            "{name}\tmodule stopped without a signal, [skip it]"
        ))),
    }
}

/// Extract a panic payload's message text for diagnostics. Joining a module
/// thread returns `Err(payload)` when it panicked; the default hook already
/// printed it to stderr, so the join loop only labels it with the module
/// name. `downcast_ref` must try both common shapes (`&str`, `String`).
fn panic_message(payload: Box<dyn std::any::Any + Send>) -> String {
    if let Some(s) = payload.downcast_ref::<&str>() {
        (*s).to_string()
    } else if let Some(s) = payload.downcast_ref::<String>() {
        s.clone()
    } else {
        "unknown panic payload".to_string()
    }
}

/// Join module handles and collect `(name, msg)` for every panic, in join
/// order. Panics still go to stderr for live runs; the returned list is what
/// gets folded into the outcome (R18-B1) or appended to a spawn error
/// (R18-B2b), so it survives even when stderr is dropped.
fn collect_joined_panics(
    handles: Vec<(String, std::thread::JoinHandle<()>)>,
) -> Vec<(String, String)> {
    let mut panics = Vec::new();
    for (name, handle) in handles {
        if let Err(payload) = handle.join() {
            let msg = panic_message(payload);
            eprintln!("module {name} panicked: {msg}");
            panics.push((name, msg));
        }
    }
    panics
}

/// Format collected panics as `module {a} panicked: {x}; module {b} …`.
fn format_panics(panics: &[(String, String)]) -> String {
    panics
        .iter()
        .map(|(name, msg)| format!("module {name} panicked: {msg}"))
        .collect::<Vec<_>>()
        .join("; ")
}

/// Drain completions queued behind the first one received (R24-D1): when two
/// modules fail nearly together, the second's Err sits in the channel and
/// would be dropped once the wait loop breaks on the first. Returns the
/// module-failure texts; clean stops (`(name, None)`) are ignored.
fn drain_queued_completions(rx: &mpsc::Receiver<(String, Option<String>)>) -> Vec<String> {
    let mut queued = Vec::new();
    loop {
        match rx.try_recv() {
            Ok((name, Some(e))) => {
                queued.push(format!("{name}\tmodule Run failed, [skip it]. error:{e}"))
            }
            Ok((_, None)) => {}
            Err(mpsc::TryRecvError::Empty | mpsc::TryRecvError::Disconnected) => break,
        }
    }
    queued
}

/// Append queued sibling-completion error texts to a module error (R24-D1),
/// so a second failure is not silently dropped behind the first completion.
fn append_queued_completions(mut err: RunError, queued: &[String]) -> RunError {
    if !queued.is_empty() {
        if let RunError::Module(msg) = &mut err {
            msg.push_str(&format!("; {}", queued.join("; ")));
        } else {
            // R25-E3: every production call site passes a Module error, so
            // this branch is unreachable; assert it so a future caller that
            // passes Usage/NothingToHook fails loudly.
            debug_assert!(false, "append_queued_completions: non-Module RunError");
        }
    }
    err
}

/// Join every module thread and fold all panics into the outcome (R18-B1):
/// a module that panicked before sending its completion only shows up at the
/// join, and the generic Disconnected error would otherwise hide it. That
/// generic error is replaced — an explicit module error keeps its own cause
/// with the panic texts appended (R21-M1).
fn finalize_module_outcome(
    mut outcome: Result<(), RunError>,
    handles: Vec<(String, std::thread::JoinHandle<()>)>,
) -> Result<(), RunError> {
    let panics = collect_joined_panics(handles);
    if !panics.is_empty() {
        if matches!(
            outcome,
            Err(RunError::Module(ref m))
                if m.as_str() == "all modules stopped without a signal, [skip it]"
        ) {
            outcome = Err(RunError::Module(format_panics(&panics)));
        } else if let Err(RunError::Module(msg)) = &mut outcome {
            msg.push_str(&format!(
                "; also module(s) panicked: {}",
                format_panics(&panics)
            ));
        }
    }
    outcome
}

/// Build the spawn-failure error, appending any wind-down panic texts
/// (R18-B2b); without panics the message is unchanged. Named distinctly from
/// the probe-layer `spawn_failure_error` (stack_cmd.rs) — same intent,
/// different shape (R25-H1).
fn module_spawn_failure_error(
    name: &str,
    e: impl std::fmt::Display,
    panics: &[(String, String)],
) -> RunError {
    let mut msg = format!("failed to spawn {name} module: {e}");
    if !panics.is_empty() {
        msg.push_str(&format!(
            "; also module(s) panicked: {}",
            format_panics(panics)
        ));
    }
    RunError::Module(msg)
}

/// Wait for module completions until an interrupt, a completion, or every
/// sender dropping. Returns the raw outcome; the caller still joins `handles`
/// via [`finalize_module_outcome`].
///
/// R20-J2: the Timeout arm sweeps finished module handles — a module can
/// panic before its send (tx drops, no message) while a sibling still runs,
/// so recv_timeout would otherwise spin forever. Joined handles are removed
/// from `handles` (a JoinHandle can only be joined once), so the sweep never
/// re-joins an already-joined handle.
///
/// R25-E2 test hook: number of queued completions the loop-top interrupt
/// path has reported on stderr. libtest's output capture intercepts
/// `eprintln!` at the std level, so an fd-2 pipe redirect cannot observe
/// it (verified: the pipe test passes under `--nocapture` and fails under
/// default capture); the counter is the observable instead.
#[cfg(test)]
static INTERRUPT_DRAIN_REPORTED: AtomicU64 = AtomicU64::new(0);

fn wait_for_module_completions(
    rx: mpsc::Receiver<(String, Option<String>)>,
    handles: &mut Vec<(String, std::thread::JoinHandle<()>)>,
    interrupted: &AtomicBool,
    logger: &crate::logger::Logger,
) -> Result<(), RunError> {
    loop {
        if interrupted.load(Ordering::SeqCst) {
            // R25-E2: completions queued before the interrupt were silently
            // dropped with the channel; report them (diagnostic only —
            // interrupt stays a clean stop).
            let queued = drain_queued_completions(&rx);
            #[cfg(test)]
            INTERRUPT_DRAIN_REPORTED.fetch_add(queued.len() as u64, Ordering::SeqCst);
            for text in queued {
                logger.println(&text);
            }
            break Ok(());
        }
        match rx.recv_timeout(std::time::Duration::from_millis(200)) {
            Ok((name, error)) => {
                if let Some(err) =
                    handle_module_completion(&name, error, interrupted.load(Ordering::SeqCst))
                {
                    // Stop the other module before returning (R11-4): a trace
                    // module ends on its own only through an error or a poll
                    // failure, and neither is a success.
                    interrupted.store(true, Ordering::SeqCst);
                    // R24-D1: modules can fail nearly together; drain the
                    // queued completions so a second Err is not dropped
                    // behind the first.
                    let queued = drain_queued_completions(&rx);
                    break Err(append_queued_completions(err, &queued));
                }
                // R25-E1: the loop-top interrupt check above drains queued
                // completions; this arm's drain is dead (its result is
                // discarded and rx drops at return) — removed.
                break Ok(());
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {
                // Sweep finished handles (see the R20-J2 note above).
                let mut finished = Vec::new();
                let mut remaining = Vec::new();
                for (name, handle) in std::mem::take(handles) {
                    if handle.is_finished() {
                        finished.push((name, handle));
                    } else {
                        remaining.push((name, handle));
                    }
                }
                *handles = remaining;
                if finished.is_empty() {
                    continue;
                }
                let panics = finished
                    .into_iter()
                    .filter_map(|(name, handle)| {
                        handle.join().err().map(|payload| {
                            let msg = panic_message(payload);
                            eprintln!("module {name} panicked: {msg}");
                            (name, msg)
                        })
                    })
                    .collect::<Vec<_>>();
                if panics.is_empty() {
                    // A module finished cleanly without sending — keep waiting
                    // for the rest.
                    continue;
                }
                interrupted.store(true, Ordering::SeqCst);
                // R24-D1: drained after the joins (no new completion can land
                // afterwards); panics stay the primary error, queued
                // completion errors append as secondary.
                let queued = drain_queued_completions(&rx);
                break Err(append_queued_completions(
                    RunError::Module(format_panics(&panics)),
                    &queued,
                ));
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                // Every module thread ended without sending a completion
                // (panicked before the send) — not a success: a trace loop
                // only ends on a signal or a module failure.
                break Err(RunError::Module(
                    "all modules stopped without a signal, [skip it]".into(),
                ));
            }
        }
    }
}

/// Start every selected module and block until a signal or a module failure.
///
/// Upstream starts the modules from the main goroutine and `os.Exit(1)`s when
/// `mod.Run()` returns an error (`root.go:398-407`). Here each module runs on
/// its own thread (both modules block in their poll loop) and a failure is
/// forwarded to the main thread, which returns `RunError::Module` — i.e. the
/// process exits instead of waiting forever (report §4.6 / W18).
///
/// Round 12: one shared `Logger` (R11-9: two Loggers on the same `-o` path
/// truncated/unlinked each other's file), one shared `ConsoleResume`
/// (R11-5: a single stdin `c` resumes both modules), and every module exit —
/// Ok or Err — is reported to the wait loop (R11-4: a poll-error Ok exit
/// used to vanish until the other module finished too).
///
/// Round 14 (R14-5/R14-6/R14-2): module thread JoinHandles are collected and
/// joined before returning — `main()` exits via `process::exit`, so a thread
/// still printing its shutdown tail would otherwise lose its `TotalLost`
/// line, and the dropped-lines warning is only final after the join.
fn run_modules(
    modules: Vec<ModuleKind>,
    global: &GlobalConfig,
    target: &TargetConfig,
    table: crate::config::SyscallPointTable,
    selection: crate::config::SyscallSelection,
    w_points: Option<(crate::util::ResolvedLib, Vec<crate::config::UprobeArgs>)>,
    logger: &Arc<crate::logger::Logger>,
) -> Result<(), RunError> {
    install_signal_handler();
    let resume = Arc::new(crate::signal::ConsoleResume::new());

    let (tx, rx) = mpsc::channel::<(String, Option<String>)>();
    let module_count = modules.len();

    // Round 14 (R14-5/R14-6/R14-2): keep every module thread's JoinHandle
    // instead of dropping it. `main()` calls `process::exit` right after
    // `run()` returns, so a module thread still printing its shutdown summary
    // when we returned would lose its "TotalLost" line. Joining all handles
    // before returning makes the summaries and the dropped-lines warning
    // final. None of the joins below can hang:
    //   - Interrupt (path 1): the moment the wait loop sees INTERRUPTED it
    //     breaks; each module's poll loop (100ms interval) also sees
    //     `interrupted()` and exits, prints its "shutting down"/"TotalLost"
    //     tail, and returns — join returns as soon as that tail is done.
    //   - First completion with an error (path 2): storing INTERRUPTED before
    //     breaking (below) makes any other module stop through the same
    //     interrupted() exit.
    //   - Disconnected (path 3): `recv_timeout` only reports Disconnected once
    //     every sender — one per module thread, all cloned from `tx` — has
    //     been dropped, i.e. every module thread has already returned, so
    //     join is immediate.
    //   - Spawn failure: see the spawn-error arm below (INTERRUPTED is stored
    //     before joining).
    // A module thread that panics before finishing is seen by join as Err;
    // its payload is printed as a diagnostic below, but a broken module can
    // never panic the main thread during cleanup.
    let mut handles = Vec::new();
    // A clone owned by this frame: each loop iteration shadows `logger` with
    // a clone that moves into the closure, so the spawn-error arm could not
    // read `logger` after a failed spawn (use-of-moved-value).
    let warn_logger = Arc::clone(logger);
    for kind in modules {
        let tx = tx.clone();
        let global = global.clone();
        let target = target.clone();
        let table = table.clone();
        let selection = selection.clone();
        let w_points = w_points.clone();
        let logger = Arc::clone(logger);
        // Per-iteration clone for the SendError arm below: `logger` moves
        // into run() above, so it cannot be borrowed after the call.
        let send_err_logger = Arc::clone(&logger);
        let resume = Arc::clone(&resume);
        let name = kind.name();
        match std::thread::Builder::new()
            .name(name.to_string())
            .spawn(move || {
                let result = match kind {
                    ModuleKind::Syscall => {
                        syscall_cmd::run(&global, &target, table, selection, logger, resume)
                    }
                    ModuleKind::Stack => {
                        stack_cmd::run(&global, &target, w_points.clone(), logger, resume)
                    }
                };
                // Report every exit, Ok or Err (R11-4): the wait loop treats
                // any non-interrupt completion as a failure.
                let err = result.err().map(|e| format!("{e:#}"));
                if let Err(mpsc::SendError((_, Some(e)))) = tx.send((name.to_string(), err)) {
                    // The main loop already returned (e.g. after
                    // INTERRUPTED), so the receiver is gone and this module
                    // error would vanish silently. Narrow window: only
                    // reachable once the receiver is dropped.
                    send_err_logger.println(&format!("module {name} failed after shutdown: {e}"));
                }
            }) {
            Ok(handle) => handles.push((name.to_string(), handle)),
            Err(e) => {
                // R14-6: stop the modules that already started before failing.
                // They sit in 100ms poll loops that respect interrupted(), so
                // they wind down, print their tails, and exit on their own;
                // joining them guarantees the teardown output is complete. (A
                // module still setting up BPF when the flag flips sees it on
                // its first poll.)
                INTERRUPTED.store(true, Ordering::SeqCst);
                // R18-B2b: a wind-down panic must not vanish when stderr is
                // dropped, so append it to the spawn error (like R18-B2).
                let panics = collect_joined_panics(handles);
                // R24-D1: already-started modules may have queued a
                // completion while this spawn failed; drain so a real
                // failure is not dropped with the channel.
                let queued = drain_queued_completions(&rx);
                print_dropped_lines_warning(&warn_logger);
                let err = module_spawn_failure_error(name, e, &panics);
                return Err(append_queued_completions(err, &queued));
            }
        }
    }
    drop(tx);

    // One stdin reader feeding every module's SignalManager (R11-5).
    crate::signal::spawn_console_resume(resume);

    // `start N modules` banner (dev `root.go:417`). FIX3 F5: routed through
    // the shared Logger so `--quiet`/`-o`/`--out` apply.
    logger.println(&format!("start {module_count} modules"));

    // Round 14 / R13-2: the dropped-lines warning is presented exactly once
    // here, after the wait loop, for the whole process. Each module's `run()`
    // used to present it via `finish_run`, so a dual-module run printed it
    // twice — the second count including the first module's dropped lines.
    // The loop breaks with the outcome; the warning prints before returning
    // it, whether the run succeeded or failed (a failing run loses logs too,
    // and that is when the warning matters most).
    let mut outcome = wait_for_module_completions(rx, &mut handles, &INTERRUPTED, logger);
    // Round 14 (R14-5/R14-2): the loop broke on one of the three outcomes
    // above; join every module thread before the final warning so the dropped-
    // lines count (and the shutdown summaries) are final — see the path-by-
    // path argument at the `handles` collection above.
    outcome = finalize_module_outcome(outcome, handles);
    print_dropped_lines_warning(logger);
    outcome
}

/// Print the shared dropped-lines warning exactly once, after every module
/// thread has been joined (R14-2), on every exit path — run success, run
/// failure, or spawn failure. The count is only final after the join.
fn print_dropped_lines_warning(logger: &crate::logger::Logger) {
    if let Some(warning) = crate::logger::Logger::dropped_lines_warning(logger.failed_lines()) {
        // FIX3 F5: keep the warning on the Logger path so `--quiet`/`-o`/
        // `--out` apply to it too.
        logger.println(&warning);
    }
}

static INTERRUPTED: AtomicBool = AtomicBool::new(false);

/// Whether SIGINT/SIGTERM has fired. Module poll loops use this to stop.
pub fn interrupted() -> bool {
    INTERRUPTED.load(Ordering::SeqCst)
}

/// Install SIGINT/SIGTERM handlers that flip [`INTERRUPTED`].
#[cfg(unix)]
fn install_signal_handler() {
    use std::os::raw::c_int;
    extern "C" {
        fn signal(signum: c_int, handler: usize) -> usize;
    }
    extern "C" fn handler(_sig: c_int) {
        INTERRUPTED.store(true, Ordering::SeqCst);
    }
    const SIGINT: c_int = 2;
    const SIGTERM: c_int = 15;
    unsafe {
        signal(SIGINT, handler as *const () as usize);
        signal(SIGTERM, handler as *const () as usize);
    }
}

#[cfg(not(unix))]
fn install_signal_handler() {
    let _ = INTERRUPTED.swap(false, Ordering::SeqCst);
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Report §4.3/W18: the two failure classes must be distinguishable by exit
    /// code — usage errors answer 2 (Go panic), runtime errors answer 1.
    #[test]
    fn exit_codes_match_upstream_failure_classes() {
        assert_eq!(RunError::NothingToHook.exit_code(), EXIT_RUNTIME);
        assert_eq!(RunError::Module("x".into()).exit_code(), EXIT_RUNTIME);
        assert_eq!(RunError::Usage("x".into()).exit_code(), EXIT_USAGE);
    }

    /// `hook nothing` keeps dev's exact wording (`root.go:361,396`).
    #[test]
    fn nothing_to_hook_message_matches_dev() {
        assert_eq!(
            RunError::NothingToHook.message(),
            "hook nothing, plz set -w/--point or -s/--syscall or --brk"
        );
    }

    /// Usage errors are printed with the `Error: ` prefix like cobra does.
    #[test]
    fn usage_errors_are_prefixed() {
        assert_eq!(
            RunError::Usage("unknown syscall name:open".into()).message(),
            "Error: unknown syscall name:open"
        );
    }

    /// Module names match the Go constants (`user/module/const.go`).
    #[test]
    fn module_names_match_upstream_constants() {
        assert_eq!(ModuleKind::Syscall.name(), "SyscallMod");
        assert_eq!(ModuleKind::Stack.name(), "StackMod");
    }

    /// Round 11 / P1: `-w 'write[...]s'` binds `write` into the syscall
    /// table (and is removed from the uprobe list) while an unbound point
    /// rides along to the stack module.
    #[test]
    fn dispatch_w_points_binds_and_keeps_remainder() {
        crate::argtype::init_argtypes();
        let dir = std::env::temp_dir().join(format!("stackplz-w-binds-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let lib = dir.join("libtest.so");
        std::fs::write(&lib, b"").unwrap();
        let global = GlobalConfig {
            hook_point: vec![
                "write[int,buf:128,int]s".to_string(),
                "openat[int]".to_string(),
            ],
            library: "libtest.so".to_string(),
            ..Default::default()
        };
        let target = TargetConfig {
            library_dirs: vec![dir.to_string_lossy().to_string()],
            ..Default::default()
        };
        let mut table = crate::config::SyscallPointTable::embedded().unwrap();
        let dispatch = dispatch_w_points(&global, &target, &mut table).unwrap();
        assert_eq!(dispatch.bound_names, ["write"]);
        let (resolved, remaining) = dispatch.w_points.expect("unbound point must remain");
        assert_eq!(remaining.len(), 1);
        assert_eq!(remaining[0].name, "openat");
        assert!(!remaining[0].bind_syscall);
        assert!(resolved.lib_path.ends_with("libtest.so"));
        let enter_names: Vec<&str> = table
            .by_name("write")
            .unwrap()
            .enter_point_args
            .iter()
            .map(|a| a.name.as_str())
            .collect();
        assert_eq!(enter_names, ["arg_0", "arg_1", "arg_2"]);
        std::fs::remove_file(&lib).unwrap();
        std::fs::remove_dir(&dir).unwrap();
    }

    /// Round 11 / P1: binding an unknown syscall name fails the dispatch
    /// instead of silently hanging an ordinary uprobe.
    #[test]
    fn dispatch_w_points_unknown_bound_name_bails() {
        crate::argtype::init_argtypes();
        let dir = std::env::temp_dir().join(format!("stackplz-w-unknown-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let lib = dir.join("libtest.so");
        std::fs::write(&lib, b"").unwrap();
        let global = GlobalConfig {
            hook_point: vec!["nosuchsyscall[int]s".to_string()],
            library: "libtest.so".to_string(),
            ..Default::default()
        };
        let target = TargetConfig {
            library_dirs: vec![dir.to_string_lossy().to_string()],
            ..Default::default()
        };
        let mut table = crate::config::SyscallPointTable::embedded().unwrap();
        let err = dispatch_w_points(&global, &target, &mut table).unwrap_err();
        assert!(
            format!("{err:#}").contains("unknown syscall name:nosuchsyscall"),
            "{err:#}"
        );
        std::fs::remove_file(&lib).unwrap();
        std::fs::remove_dir(&dir).unwrap();
    }

    /// Round 11 / P1: no `-w` input means no dispatch and no bound names.
    #[test]
    fn dispatch_w_points_empty_hook_point_is_noop() {
        let mut table = crate::config::SyscallPointTable::empty();
        let dispatch = dispatch_w_points(
            &GlobalConfig::default(),
            &TargetConfig::default(),
            &mut table,
        )
        .unwrap();
        assert!(dispatch.w_points.is_none());
        assert!(dispatch.bound_names.is_empty());
    }

    /// Round 16 / R15-3: join payloads preserve the panic text in both
    /// common downcast shapes (`&str` and `String`), and fall back to a
    /// placeholder for anything else.
    #[test]
    fn panic_message_recovers_text_from_str_and_string_payloads() {
        use std::any::Any;
        let from_str: Box<dyn Any + Send> = Box::new("boom");
        assert_eq!(panic_message(from_str), "boom");
        let from_string: Box<dyn Any + Send> = Box::new(String::from("boom"));
        assert_eq!(panic_message(from_string), "boom");
        let other: Box<dyn Any + Send> = Box::new(42u32);
        assert_eq!(panic_message(other), "unknown panic payload");
    }

    /// Round 11 / P1: bound names append to the `-s` spec (Go's
    /// `gconfig.SysCall += "," + u_syscall`); empty parts never leave a
    /// stray leading comma.
    #[test]
    fn merge_syscall_spec_joins_and_skips_empty() {
        assert_eq!(merge_syscall_spec("", &["write".to_string()]), "write");
        assert_eq!(
            merge_syscall_spec("read", &["write".to_string()]),
            "read,write"
        );
        assert_eq!(merge_syscall_spec("", &[]), "");
        assert_eq!(merge_syscall_spec("read", &[]), "read");
    }

    /// Round 12 / R11-4: a module that exits Ok (the K1 poll-error exit)
    /// without an interrupt is a failure — the single-module Disconnected
    /// fact generalizes to either module finishing.
    #[test]
    fn ok_module_completion_without_interrupt_is_failure() {
        let err = handle_module_completion("StackMod", None, false).expect("must fail");
        let msg = err.message();
        assert!(msg.contains("StackMod"), "{msg}");
        assert!(msg.contains("stopped without a signal"), "{msg}");
    }

    /// Round 12 / R11-4: an error completion keeps dev's exact failure
    /// wording (`root.go:405`: `module Run failed, [skip it]`).
    #[test]
    fn error_module_completion_reports_error_text() {
        let err = handle_module_completion("SyscallMod", Some("perf poll failed".into()), false)
            .expect("must fail");
        let msg = err.message();
        assert!(msg.contains("SyscallMod"), "{msg}");
        assert!(msg.contains("module Run failed, [skip it]"), "{msg}");
        assert!(msg.contains("perf poll failed"), "{msg}");
    }

    /// Round 12 / R11-4: after Ctrl-C (interrupt) a completion is clean —
    /// Ok or Err — the process exits 0, not with a module failure.
    #[test]
    fn module_completion_after_interrupt_is_clean() {
        assert!(handle_module_completion("StackMod", None, true).is_none());
        assert!(handle_module_completion("StackMod", Some("x".into()), true).is_none());
    }

    /// Round 18 / R17-B1: a module that panicked before sending its completion
    /// replaces the generic Disconnected error with the panic text; without a
    /// panic the Disconnected outcome is unchanged, and an explicit module
    /// error keeps its own cause even when another module panicked.
    #[test]
    fn finalize_replaces_disconnected_with_first_panic() {
        let disconnected = || {
            Err(RunError::Module(
                "all modules stopped without a signal, [skip it]".into(),
            ))
        };

        // Panic replaces the generic Disconnected error.
        let panicked = std::thread::Builder::new()
            .name("StackMod".into())
            .spawn(|| panic!("module boom"))
            .unwrap();
        let err = finalize_module_outcome(disconnected(), vec![("StackMod".to_string(), panicked)])
            .unwrap_err();
        let msg = err.message();
        assert!(msg.contains("StackMod"), "{msg}");
        assert!(msg.contains("panicked"), "{msg}");
        assert!(msg.contains("module boom"), "{msg}");
        assert!(!msg.contains("stopped without a signal"), "{msg}");

        // No panic: the Disconnected error stays as-is.
        let quiet = std::thread::Builder::new()
            .name("StackMod".into())
            .spawn(|| {})
            .unwrap();
        let err = finalize_module_outcome(disconnected(), vec![("StackMod".to_string(), quiet)])
            .unwrap_err();
        assert_eq!(
            err.message(),
            "all modules stopped without a signal, [skip it]"
        );

        // An explicit module error keeps its cause, with the peer panic
        // appended (R21-M1).
        let panicked = std::thread::Builder::new()
            .name("StackMod".into())
            .spawn(|| panic!("module boom"))
            .unwrap();
        let err = finalize_module_outcome(
            Err(RunError::Module(
                "SyscallMod\tmodule Run failed, [skip it]. error:perf poll failed".into(),
            )),
            vec![("StackMod".to_string(), panicked)],
        )
        .unwrap_err();
        let msg = err.message();
        assert!(msg.contains("perf poll failed"), "{msg}");
        assert!(
            msg.contains("also module(s) panicked: module StackMod panicked: module boom"),
            "{msg}"
        );
    }

    /// Round 21 / R21-M1: an explicit module error appends peer panic texts;
    /// with no panics it stays unchanged.
    #[test]
    fn finalize_appends_panics_to_explicit_module_error() {
        let explicit = || {
            Err(RunError::Module(
                "SyscallMod\tmodule Run failed, [skip it]. error:perf poll failed".into(),
            ))
        };

        let panicked = std::thread::Builder::new()
            .name("StackMod".into())
            .spawn(|| panic!("module boom"))
            .unwrap();
        let msg = finalize_module_outcome(explicit(), vec![("StackMod".to_string(), panicked)])
            .unwrap_err()
            .message();
        assert!(msg.contains("perf poll failed"), "{msg}");
        assert!(
            msg.contains("also module(s) panicked: module StackMod panicked: module boom"),
            "{msg}"
        );

        let quiet = std::thread::Builder::new()
            .name("StackMod".into())
            .spawn(|| {})
            .unwrap();
        let msg = finalize_module_outcome(explicit(), vec![("StackMod".to_string(), quiet)])
            .unwrap_err()
            .message();
        assert_eq!(
            msg,
            "SyscallMod\tmodule Run failed, [skip it]. error:perf poll failed"
        );
    }

    /// Round 19 / R18-B1: both module panics replace the generic Disconnected
    /// error — the second one must not be hidden behind the first.
    #[test]
    fn finalize_replaces_disconnected_with_all_panics() {
        let disconnected = || {
            Err(RunError::Module(
                "all modules stopped without a signal, [skip it]".into(),
            ))
        };
        let first = std::thread::Builder::new()
            .name("StackMod".into())
            .spawn(|| panic!("first module boom"))
            .unwrap();
        let second = std::thread::Builder::new()
            .name("SyscallMod".into())
            .spawn(|| panic!("second module boom"))
            .unwrap();
        let err = finalize_module_outcome(
            disconnected(),
            vec![
                ("StackMod".to_string(), first),
                ("SyscallMod".to_string(), second),
            ],
        )
        .unwrap_err();
        assert_eq!(
            err.message(),
            "module StackMod panicked: first module boom; module SyscallMod panicked: second module boom"
        );
    }

    /// Round 21 / R20-J2: a module that panics while a sibling still runs
    /// must surface promptly via the Timeout sweep (not spin forever),
    /// carrying the panicking module's name, and set the interrupt flag so
    /// the surviving module stops. (`run_modules` needs full BPF module
    /// infra; the sweep lives in `wait_for_module_completions`, so that is
    /// what is exercised.)
    #[test]
    fn wait_sweeps_panicked_module() {
        let (tx, rx) = mpsc::channel::<(String, Option<String>)>();
        let mut handles = Vec::new();
        for (name, delay, panic_text) in [
            ("StackMod", 50u64, Some("module boom")),
            ("SyscallMod", 2000, None),
        ] {
            let tx = tx.clone();
            let handle = std::thread::Builder::new()
                .name(name.to_string())
                .spawn(move || {
                    std::thread::sleep(std::time::Duration::from_millis(delay));
                    if let Some(text) = panic_text {
                        panic!("{text}");
                    }
                    let _ = tx.send((name.to_string(), None));
                })
                .unwrap();
            handles.push((name.to_string(), handle));
        }
        drop(tx);
        let interrupted = AtomicBool::new(false);
        let start = std::time::Instant::now();
        let logger = crate::logger::Logger::new("");
        let outcome = wait_for_module_completions(rx, &mut handles, &interrupted, &logger);
        let elapsed = start.elapsed();
        let err = outcome.unwrap_err();
        let msg = err.message();
        assert!(msg.contains("StackMod"), "{msg}");
        assert!(msg.contains("module boom"), "{msg}");
        assert!(
            elapsed < std::time::Duration::from_millis(500),
            "sweep took {elapsed:?}"
        );
        assert!(
            interrupted.load(Ordering::SeqCst),
            "surviving module aborted"
        );
    }

    /// Round 19 / R18-B2b: a module panicking during wind-down after a spawn
    /// failure appends its text to the spawn error; without a panic the
    /// spawn error is unchanged.
    #[test]
    fn spawn_failure_appends_wind_down_panics() {
        let first = std::thread::Builder::new()
            .name("StackMod".into())
            .spawn(|| panic!("wind-down boom"))
            .unwrap();
        let panics = collect_joined_panics(vec![("StackMod".to_string(), first)]);
        let err = module_spawn_failure_error("SyscallMod", "spawn failed", &panics);
        assert_eq!(
            err.message(),
            "failed to spawn SyscallMod module: spawn failed; also module(s) panicked: module StackMod panicked: wind-down boom"
        );

        let quiet = std::thread::Builder::new()
            .name("StackMod".into())
            .spawn(|| {})
            .unwrap();
        let panics = collect_joined_panics(vec![("StackMod".to_string(), quiet)]);
        let err = module_spawn_failure_error("SyscallMod", "spawn failed", &panics);
        assert_eq!(
            err.message(),
            "failed to spawn SyscallMod module: spawn failed"
        );
    }

    /// Round 24 / R24-D1: two modules failing nearly together — the second
    /// completion's Err is queued behind the first and must not be dropped.
    /// The flag orders the sends so the second error is guaranteed queued by
    /// the time the first is received (no timing window).
    #[test]
    fn wait_keeps_second_queued_completion_error() {
        let (tx, rx) = mpsc::channel::<(String, Option<String>)>();
        // Two flags close the race: second's send happens-before `second_sent`,
        // first waits on it before sending, and the test waits for `first_sent`
        // so both messages are guaranteed queued before the wait loop reads.
        let second_sent = Arc::new(AtomicBool::new(false));
        let first_sent = Arc::new(AtomicBool::new(false));
        let second_flag = Arc::clone(&second_sent);
        let tx_second = tx.clone();
        let second = std::thread::Builder::new()
            .name("SyscallMod".into())
            .spawn(move || {
                tx_second
                    .send(("SyscallMod".to_string(), Some("boom-second".into())))
                    .unwrap();
                second_flag.store(true, Ordering::SeqCst);
            })
            .unwrap();
        let first_wait = Arc::clone(&second_sent);
        let first_done = Arc::clone(&first_sent);
        let first = std::thread::Builder::new()
            .name("StackMod".into())
            .spawn(move || {
                while !first_wait.load(Ordering::SeqCst) {
                    std::thread::yield_now();
                }
                tx.send(("StackMod".to_string(), Some("boom-first".into())))
                    .unwrap();
                first_done.store(true, Ordering::SeqCst);
            })
            .unwrap();
        // Both sends are queued once first_sent is observed.
        while !first_sent.load(Ordering::SeqCst) {
            std::thread::yield_now();
        }
        // Each thread owns its sender and drops it on exit; no sender remains
        // once both have sent, so no explicit drop is needed.
        let mut handles = vec![
            ("StackMod".to_string(), first),
            ("SyscallMod".to_string(), second),
        ];
        let interrupted = AtomicBool::new(false);
        let logger = crate::logger::Logger::new("");
        let err = wait_for_module_completions(rx, &mut handles, &interrupted, &logger).unwrap_err();
        let msg = err.message();
        assert!(msg.contains("StackMod"), "{msg}");
        assert!(msg.contains("SyscallMod"), "{msg}");
        assert!(msg.contains("boom-first"), "{msg}");
        assert!(msg.contains("boom-second"), "{msg}");
    }

    /// Round 24 / R24-D1: the spawn-failure arm (run_modules) drains
    /// completions queued by already-started modules and appends them to the
    /// spawn error — a queued Err must not vanish with the channel. The arm's
    /// composition is exercised directly: drain the queue, build the spawn
    /// error, append.
    #[test]
    fn spawn_failure_appends_queued_completion_error() {
        let (tx, rx) = mpsc::channel::<(String, Option<String>)>();
        tx.send(("SyscallMod".to_string(), Some("probe boom".into())))
            .unwrap();
        drop(tx);
        let queued = drain_queued_completions(&rx);
        let err = module_spawn_failure_error("StackMod", "spawn failed", &[]);
        let err = append_queued_completions(err, &queued);
        let msg = err.message();
        assert!(
            msg.contains("failed to spawn StackMod module: spawn failed"),
            "{msg}"
        );
        assert!(msg.contains("SyscallMod"), "{msg}");
        assert!(msg.contains("module Run failed, [skip it]"), "{msg}");
        assert!(msg.contains("probe boom"), "{msg}");
    }

    /// R25-E2: a completion queued before an interrupt was silently dropped
    /// with the channel. The loop-top interrupt path now drains and reports
    /// it; assert the observable counter (asserting only `Ok` would pass
    /// on the old code too). NOTE: fd-2 redirection cannot observe the
    /// eprintln here — libtest's output capture intercepts it at the std
    /// level, so a pipe on fd 2 stays empty under default capture
    /// (verified: passes under `--nocapture`, fails under capture).
    /// Only this test enters the wait with `interrupted=true`, so the
    /// counter delta is exact despite parallel test threads.
    #[test]
    fn interrupt_reports_queued_completions() {
        let (tx, rx) = mpsc::channel::<(String, Option<String>)>();
        tx.send(("SyscallMod".to_string(), Some("probe boom".into())))
            .unwrap();
        drop(tx);
        let interrupted = AtomicBool::new(true);
        let mut handles = Vec::new();
        let before = INTERRUPT_DRAIN_REPORTED.load(Ordering::SeqCst);
        let logger = crate::logger::Logger::new("");
        let result = wait_for_module_completions(rx, &mut handles, &interrupted, &logger);
        assert!(result.is_ok());
        assert_eq!(
            INTERRUPT_DRAIN_REPORTED.load(Ordering::SeqCst) - before,
            1,
            "loop-top interrupt path must report the one queued completion"
        );
    }

    /// FIX5 item 4: `--dumpret` is handled in `run_func` before any module
    /// starts, so the run exits 0. Before the fix the dump lived inside the
    /// stack module thread and the completion machinery read the clean
    /// return as "stopped without a signal" (exit 1). Asserting `Ok` proves
    /// the dump branch was taken: without it `run_func` would fall through
    /// to `run_modules`, which fails on a host (no eBPF attach).
    #[test]
    fn dumpret_exits_ok_without_starting_modules() {
        crate::argtype::init_argtypes();
        let dir = std::env::temp_dir().join(format!("stackplz-dumpret-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        // A real ELF: `build_probes_with_logger` parses the library, so an
        // empty placeholder fails with "Could not read file magic".
        std::fs::copy(
            "/lib/x86_64-linux-gnu/libc.so.6",
            dir.join("libnative-lib.so"),
        )
        .unwrap();
        let cfg = dir.join("cfg.json");
        std::fs::write(
            &cfg,
            r#"{"type": "uprobe", "library": "libnative-lib.so", "points": [
                {"name": "malloc", "params": []}
            ]}"#,
        )
        .unwrap();
        let global = GlobalConfig {
            config_files: vec![cfg.to_string_lossy().to_string()],
            dump_ret: true,
            ..Default::default()
        };
        let target = TargetConfig {
            library_dirs: vec![dir.to_string_lossy().to_string()],
            ..Default::default()
        };
        let logger = std::sync::Arc::new(crate::logger::Logger::new(""));
        let result = run_func(&global, &target, &logger);
        assert!(result.is_ok(), "dumpret run must exit Ok, got {result:?}");
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
