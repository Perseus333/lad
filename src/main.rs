#![forbid(unsafe_code)]

use nix::sys::stat::{Mode, umask};
use nix::unistd::{Gid, Uid, User, getuid, setgroups, setresgid, setresuid};
use std::{
    env, error::Error, fs, os::unix::process::CommandExt, process::Command, thread, time::Duration,
};
use yescrypt::{PasswordVerifier, Yescrypt};

const ALLOWED_UIDS: &[u32] = &[1000];
const PATH: &str = "/run/current-system/sw/bin:/usr/sbin:/usr/bin:/sbin:/bin";
const FAIL_DELAY: Duration = Duration::from_secs(2);
const USAGE: &str = "usage: lad COMMAND [ARG]...";

fn main() -> Result<(), Box<dyn Error>> {
    let uid = getuid();
    if !ALLOWED_UIDS.contains(&uid.as_raw()) {
        return Err("not allowed".into());
    }

    let mut args = env::args_os().skip(1);
    let program = args.next().ok_or(USAGE)?;
    if program == "-h" || program == "--help" {
        println!("{USAGE}");
        return Ok(());
    }

    authenticate(uid)?;

    let gid = Gid::from_raw(0);
    let root = Uid::from_raw(0);
    setgroups(&[gid])?;
    setresgid(gid, gid, gid)?;
    setresuid(root, root, root)?;
    umask(Mode::from_bits_truncate(0o022));

    let error = Command::new(program)
        .args(args)
        .env_clear()
        .env("PATH", PATH)
        .env("HOME", "/root")
        .env("USER", "root")
        .env("TERM", "xterm-256color")
        .exec();

    Err(error.into())
}

fn authenticate(uid: Uid) -> Result<(), Box<dyn Error>> {
    let user = User::from_uid(uid)?.ok_or("unknown user")?;
    let shadow = fs::read_to_string("/etc/shadow")?;
    let hash = shadow
        .lines()
        .filter_map(|line| line.split_once(':'))
        .find(|(name, _)| *name == user.name)
        .and_then(|(_, rest)| rest.split(':').next())
        .ok_or("no shadow entry")?;

    let password = rpassword::prompt_password("Password: ")?;

    if !verify_password(hash, password.as_bytes()) {
        thread::sleep(FAIL_DELAY);
        return Err("authentication failed".into());
    }
    Ok(())
}

fn verify_password(hash: &str, password: &[u8]) -> bool {
    if hash.starts_with("$y$") {
        Yescrypt::default().verify_password(password, hash).is_ok()
    } else {
        pwhash::unix::verify(password, hash)
    }
}

#[cfg(test)]
mod tests;
