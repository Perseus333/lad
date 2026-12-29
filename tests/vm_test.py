import os
import pty
import pwd
import re
import select
import signal
import stat
import sys
import time

LAD = "/run/wrappers/bin/lad"
USER = "alice"
PASSWORD = "password"


def run_lad(args, password=PASSWORD, env=None, cwd="/tmp", uid=None, gid=None, groups=None, user=USER, timeout=15):
    pw = pwd.getpwnam(user) if user is not None else None
    if uid is None:
        uid = pw.pw_uid
    if gid is None:
        gid = pw.pw_gid

    pid, fd = pty.fork()
    if pid == 0:
        try:
            os.chdir(cwd)
            if groups is not None:
                os.setgroups(groups)
            elif pw is not None:
                os.initgroups(user, gid)
            os.setgid(gid)
            os.setuid(uid)
            if env is not None:
                os.environ.clear()
                os.environ.update(env)
            os.execv(LAD, [LAD] + args)
        except BaseException as e:
            os.write(2, ("child setup failed: %s\n" % e).encode())
            os._exit(127)

    start = time.monotonic()
    output = b""
    sent = False
    status = None
    while True:
        if time.monotonic() - start > timeout:
            os.kill(pid, signal.SIGKILL)
            os.waitpid(pid, 0)
            os.close(fd)
            raise AssertionError("timeout running %r: %s" % (args, output.decode(errors="replace")))
        r, _, _ = select.select([fd], [], [], 0.05)
        if r:
            try:
                chunk = os.read(fd, 4096)
            except OSError:
                chunk = b""
            if chunk:
                output += chunk
                if not sent and password is not None and b"Password:" in output:
                    os.write(fd, (password + "\n").encode())
                    sent = True
            else:
                break
        wpid, st = os.waitpid(pid, os.WNOHANG)
        if wpid == pid:
            status = st
            while True:
                try:
                    chunk = os.read(fd, 4096)
                except OSError:
                    break
                if not chunk:
                    break
                output += chunk
            break

    if status is None:
        _, status = os.waitpid(pid, 0)
    os.close(fd)
    text = output.decode(errors="replace").replace("\r\n", "\n")
    return os.waitstatus_to_exitcode(status), text


def check(cond, msg):
    if not cond:
        raise AssertionError(msg)


def main():
    check(os.stat(LAD).st_mode & stat.S_ISUID, "lad is not setuid")

    # Successful auth: identity, groups, umask, default env, explicit env, args, cwd.
    script = (
        "printf 'UID=%s\\n' \"$(id -u)\";"
        "printf 'GID=%s\\n' \"$(id -g)\";"
        "printf 'GROUPS=%s\\n' \"$(id -G)\";"
        "printf 'UMASK=%s\\n' \"$(umask)\";"
        "printf 'PATH=%s\\n' \"$PATH\";"
        "printf 'HOME=%s\\n' \"$HOME\";"
        "printf 'USER=%s\\n' \"$USER\";"
        "printf 'TERM=%s\\n' \"$TERM\";"
        "printf 'FOO=%s\\n' \"${FOO-unset}\";"
        "printf 'LEAK=%s\\n' \"${LAD_LEAK-unset}\";"
        "printf 'ARG=%s\\n' \"$1\";"
        "printf 'PWD=%s\\n' \"$(pwd)\""
    )
    env = {
        "PATH": "/tmp/evil",
        "HOME": "/tmp/evil",
        "USER": "alice",
        "TERM": "vt100",
        "LAD_LEAK": "yes",
    }
    code, out = run_lad(
        ["FOO=bar", "sh", "-c", script, "sh", "A=arg"],
        env=env,
        cwd="/tmp",
    )
    check(code == 0, "successful auth exit code %r: %s" % (code, out))
    for line in [
        "UID=0", "GID=0", "GROUPS=0", "UMASK=0022",
        "PATH=/run/current-system/sw/bin:/usr/sbin:/usr/bin:/sbin:/bin",
        "HOME=/root", "USER=root", "TERM=xterm-256color",
        "FOO=bar", "LEAK=unset", "ARG=A=arg", "PWD=/tmp",
    ]:
        check(line in out, "missing %r in output:\n%s" % (line, out))

    # User assignments override the default PATH/HOME/USER/TERM.
    override_script = (
        "printf 'PATH=%s\\n' \"$PATH\";"
        "printf 'HOME=%s\\n' \"$HOME\";"
        "printf 'USER=%s\\n' \"$USER\";"
        "printf 'TERM=%s\\n' \"$TERM\""
    )
    code, out = run_lad(
        ["PATH=/tmp", "HOME=/tmp", "USER=alice", "TERM=dumb",
         "/run/current-system/sw/bin/sh", "-c", override_script],
        env=env,
    )
    check(code == 0, "env override exit code %r: %s" % (code, out))
    for line in ["PATH=/tmp", "HOME=/tmp", "USER=alice", "TERM=dumb"]:
        check(line in out, "override missing %r in output:\n%s" % (line, out))

    # Program lookup uses the fixed PATH, not the caller's PATH.
    os.makedirs("/tmp/evil", exist_ok=True)
    with open("/tmp/evil/id", "w") as f:
        f.write("#!/bin/sh\necho EVIL\n")
    os.chmod("/tmp/evil/id", 0o755)
    code, out = run_lad(["id", "-u"], env={"PATH": "/tmp/evil"})
    check(code == 0, "fixed PATH lookup failed: %r %s" % (code, out))
    check("EVIL" not in out and "0" in out, "used caller PATH:\n%s" % out)

    # Help/usage are handled before auth.
    code, out = run_lad(["--help"], password=None)
    check(code == 0 and "usage: lad" in out and "Password:" not in out, "--help failed: %r %s" % (code, out))
    code, out = run_lad([], password=None)
    check(code != 0 and "usage: lad" in out and "Password:" not in out, "no-args failed: %r %s" % (code, out))

    # Non-allowed uid is rejected before usage or prompting.
    code, out = run_lad(["--help"], user="bob", password=None)
    check(code != 0 and "not allowed" in out and "usage" not in out and "Password:" not in out,
          "non-allowed uid failed: %r %s" % (code, out))

    # Wrong password fails and does not exec the command.
    marker = "/tmp/lad-should-not-exist"
    if os.path.exists(marker):
        os.unlink(marker)
    code, out = run_lad(["sh", "-c", "touch " + marker], password="wrong")
    check(code != 0, "wrong password succeeded: %r %s" % (code, out))
    check("authentication failed" in out, "missing auth failure:\n%s" % out)
    check(not os.path.exists(marker), "command ran after failed auth")

    # Locked account hash fails auth and does not exec.
    shadow_path = "/etc/shadow"
    with open(shadow_path, "rb") as f:
        orig_shadow = f.read()
    try:
        lines = orig_shadow.decode().splitlines(keepends=True)
        changed = []
        for line in lines:
            if line.startswith(USER + ":"):
                parts = line.split(":")
                parts[1] = "!" + parts[1]
                line = ":".join(parts)
            changed.append(line)
        with open(shadow_path, "w") as f:
            f.write("".join(changed))
        if os.path.exists(marker):
            os.unlink(marker)
        code, out = run_lad(["sh", "-c", "touch " + marker])
        check(code != 0 and "authentication failed" in out and not os.path.exists(marker),
              "locked hash accepted: %r %s" % (code, out))

        # Missing shadow entry fails before prompting.
        with open(shadow_path, "w") as f:
            f.write("".join(l for l in lines if not l.startswith(USER + ":")))
        code, out = run_lad(["sh", "-c", "touch " + marker], password=None)
        check(code != 0 and "no shadow entry" in out and "Password:" not in out,
              "missing shadow entry failed: %r %s" % (code, out))
        check(not os.path.exists(marker), "command ran with missing shadow entry")

        # Non-UTF-8 shadow fails closed before prompting.
        with open(shadow_path, "wb") as f:
            f.write(orig_shadow + b"\xff\n")
        code, out = run_lad(["sh", "-c", "touch " + marker], password=None)
        check(code != 0 and "Password:" not in out, "non-UTF-8 shadow failed: %r %s" % (code, out))
        check(not os.path.exists(marker), "command ran with non-UTF-8 shadow")
    finally:
        with open(shadow_path, "wb") as f:
            f.write(orig_shadow)

    # Exit status and signal status pass through exec.
    code, out = run_lad(["sh", "-c", "exit 7"])
    check(code == 7, "exit status not propagated: %r %s" % (code, out))
    code, out = run_lad(["sh", "-c", "kill -TERM $$"])
    check(code == -signal.SIGTERM, "signal status not propagated: %r %s" % (code, out))

    # exec failure is reported as an error.
    code, out = run_lad(["/nonexistent"])
    check(code != 0 and "No such file or directory" in out,
          "exec failure not reported: %r %s" % (code, out))

    print("all VM checks passed")


if __name__ == "__main__":
    main()
