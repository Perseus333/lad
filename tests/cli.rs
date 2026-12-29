//! Process-level tests for the built `lad` binary.
//!
//! These run the real executable, so they cover argument handling and the
//! pre-authentication checks exactly as a user would see them.

use std::os::unix::fs::MetadataExt;
use std::process::Command;

const ALLOWED_UIDS: &[u32] = &[1000];

fn binary() -> &'static str {
    env!("CARGO_BIN_EXE_lad")
}

fn uid() -> u32 {
    // The owner of a file we create is our effective uid.
    static UID: std::sync::OnceLock<u32> = std::sync::OnceLock::new();
    *UID.get_or_init(|| {
        let path = std::env::temp_dir().join(format!("lad-cli-uid-{}", std::process::id()));
        std::fs::write(&path, "").unwrap();
        let uid = std::fs::metadata(&path).unwrap().uid();
        let _ = std::fs::remove_file(&path);
        uid
    })
}

fn run(args: &[&str]) -> std::process::Output {
    Command::new(binary()).args(args).output().expect("spawn lad")
}

#[test]
fn no_arguments_prints_usage_and_exits_nonzero() {
    if !ALLOWED_UIDS.contains(&uid()) {
        return; // the usage error is only reachable after the uid check
    }

    let out = run(&[]);
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("usage: lad [VAR=VALUE...] COMMAND [ARG]..."),
        "stderr was: {stderr}"
    );
}

#[test]
fn no_arguments_writes_nothing_to_stdout() {
    if !ALLOWED_UIDS.contains(&uid()) {
        return;
    }

    let out = run(&[]);
    assert!(out.stdout.is_empty());
}

#[test]
fn failure_exit_code_is_nonzero_and_stable() {
    if !ALLOWED_UIDS.contains(&uid()) {
        return;
    }

    let out = run(&[]);
    assert_eq!(out.status.code(), Some(1));
}

#[test]
fn help_flags_print_usage_and_exit_zero() {
    if !ALLOWED_UIDS.contains(&uid()) {
        return;
    }

    for flag in ["-h", "--help"] {
        let out = run(&[flag]);
        assert!(out.status.success(), "{flag}");
        assert_eq!(
            String::from_utf8_lossy(&out.stdout),
            "usage: lad [VAR=VALUE...] COMMAND [ARG]...\n",
            "{flag}"
        );
        assert!(out.stderr.is_empty(), "{flag}");
    }
}

#[test]
fn help_flag_ignores_extra_arguments() {
    if !ALLOWED_UIDS.contains(&uid()) {
        return;
    }

    let out = run(&["-h", "id", "-u"]);
    assert!(out.status.success());
    assert_eq!(
        String::from_utf8_lossy(&out.stdout),
        "usage: lad [VAR=VALUE...] COMMAND [ARG]...\n"
    );
}

#[test]
fn help_flag_after_the_program_is_not_parsed() {
    // Only argv[1] is inspected: `lad sh -h` must pass -h to sh, never print
    // lad's help.
    if !ALLOWED_UIDS.contains(&uid()) || uid() == 0 {
        return;
    }

    let out = run(&["sh", "-h"]);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(!stdout.contains("usage: lad"), "stdout was: {stdout}");
}

#[test]
fn assignments_before_help_still_print_usage() {
    if !ALLOWED_UIDS.contains(&uid()) {
        return;
    }

    for args in [
        vec!["FOO=bar", "-h"],
        vec!["FOO=bar", "A=b=c", "--help"],
    ] {
        let out = run(&args);
        assert!(out.status.success(), "{args:?}");
        assert_eq!(
            String::from_utf8_lossy(&out.stdout),
            "usage: lad [VAR=VALUE...] COMMAND [ARG]...\n"
        );
    }
}

#[test]
fn assignment_without_command_is_a_usage_error() {
    if !ALLOWED_UIDS.contains(&uid()) {
        return;
    }

    let out = run(&["FOO=bar"]);
    assert_eq!(out.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&out.stderr)
        .contains("usage: lad [VAR=VALUE...] COMMAND [ARG]..."));
}

#[test]
fn empty_assignment_name_is_treated_as_the_program() {
    // "=bar" is not an assignment, so it is the program name; auth fails
    // first on an unprivileged run, and lad's help must not appear.
    if !ALLOWED_UIDS.contains(&uid()) || uid() == 0 {
        return;
    }

    let out = run(&["=bar"]);
    assert!(!out.status.success());
    assert!(!String::from_utf8_lossy(&out.stdout).contains("usage: lad"));
}

#[test]
fn non_allowed_uid_is_rejected_before_usage() {
    if ALLOWED_UIDS.contains(&uid()) {
        return; // only meaningful when the runner is not allowlisted
    }

    let out = run(&[]);
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("not allowed"));
}

#[test]
fn command_name_does_not_change_behaviour() {
    // The error message is fixed and does not echo argv[0], so calling the
    // binary through a differently named symlink must not change output.
    if !ALLOWED_UIDS.contains(&uid()) {
        return;
    }

    let dir = std::env::temp_dir().join(format!("lad-cli-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let link = dir.join("esc");
    std::os::unix::fs::symlink(binary(), &link).unwrap();

    let out = Command::new(&link).output().expect("spawn symlink");
    let _ = std::fs::remove_dir_all(&dir);

    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("usage: lad [VAR=VALUE...] COMMAND"));
}

#[test]
fn unprivileged_invocation_fails_before_prompting() {
    // When lad is not installed setuid (as in `cargo test`), reading
    // /etc/shadow fails with EACCES. It must fail there, before prompting or
    // touching privileges.
    if !ALLOWED_UIDS.contains(&uid()) || uid() == 0 {
        return;
    }

    let out = run(&["id"]);
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("Permission denied"),
        "stderr was: {stderr}"
    );
    assert!(out.stdout.is_empty());
}
