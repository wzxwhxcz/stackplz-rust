//! FIX5 item 1: the `-o/--out` log file is opened BEFORE `persistent_pre_run`
//! (Go `persistentPreRunEFunc`, `cli/cmd/root.go:84-108`), so a diagnostic
//! emitted during the pre-run reaches the file, not just the terminal.
//!
//! On a host there is no `/data/system/packages.list`, so `persistent_pre_run`
//! fails there and `start()` logs the error through the Logger. If the file
//! were opened after the pre-run (the old order), that error would only reach
//! the terminal and the file would be empty. This test runs the real binary
//! and asserts the error lands in the file.

use std::process::Command;

#[test]
fn log_file_opened_before_persistent_pre_run() {
    let dir = std::env::temp_dir().join(format!("stackplz-log-order-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let log_path = dir.join("trace.log");

    let bin = env!("CARGO_BIN_EXE_stackplz");
    let output = Command::new(bin)
        .args(["--nocheck", "-o"])
        .arg(&log_path)
        .current_dir(&dir)
        .output()
        .expect("run stackplz binary");
    // The run fails (usage error: no packages.list on a host), but the
    // `-o` file must still carry the pre-run diagnostic.
    assert_ne!(output.status.code(), Some(0), "run unexpectedly succeeded");
    let content = std::fs::read_to_string(&log_path)
        .unwrap_or_else(|e| panic!("log file {log_path:?} unreadable: {e}"));
    assert!(
        content.contains("read /data/system/packages.list failed"),
        "pre-run error not in log file; log content: {content:?}; stderr: {:?}",
        String::from_utf8_lossy(&output.stderr)
    );
    // The log file is CWD-relative (Go `os.Getwd()`), so it must be the
    // file we asked for in the run's working directory.
    assert!(log_path.exists(), "log file not created in CWD");
    let _ = std::fs::remove_dir_all(&dir);
}
