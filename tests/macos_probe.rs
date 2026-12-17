#![cfg(target_os = "macos")]
use std::ffi::CString;
use std::process::Command;

unsafe extern "C" {
    fn sandbox_check(
        pid: libc::pid_t,
        op: *const libc::c_char,
        filter: libc::c_int,
        ...
    ) -> libc::c_int;
    static SANDBOX_CHECK_NO_REPORT: libc::c_int;
    static SANDBOX_CHECK_CANONICAL: libc::c_int;
}

fn q(pid: i32, op: Option<&str>, flags: i32, path: Option<&str>) -> i32 {
    let opc = op.map(|o| CString::new(o).unwrap());
    let pc = path.map(|p| CString::new(p).unwrap());
    let op_ptr = opc.as_ref().map_or(std::ptr::null(), |c| c.as_ptr());
    unsafe {
        *libc::__error() = 0;
        let r = match &pc {
            Some(p) => sandbox_check(pid, op_ptr, flags, p.as_ptr()),
            None => sandbox_check(pid, op_ptr, flags),
        };
        if r < 0 {
            r * 1000 - *libc::__error()
        } else {
            r
        }
    }
}

#[test]
fn probe() {
    let nr = unsafe { SANDBOX_CHECK_NO_REPORT };
    let can = unsafe { SANDBOX_CHECK_CANONICAL };
    let mut out = format!("NO_REPORT={nr:#x} CANONICAL={can:#x}\n");
    std::fs::write("/tmp/rwprobe-yes-file", "").unwrap();
    std::fs::write("/tmp/rwprobe-no-file", "").unwrap();
    let profiles = [
        ("allowdefault", "(version 1)(allow default)"),
        (
            "denydefault",
            "(version 1)(deny default)(allow process*)(allow file-read*)(allow sysctl-read)(allow mach-lookup)",
        ),
    ];
    for (name, base) in profiles {
        let prof = format!(
            "{base}\n(allow file-read-xattr (literal \"/private/var/empty/rwprobe-yes\"))\n(deny file-read-xattr (literal \"/private/var/empty/rwprobe-no\"))\n(allow file-read-xattr (literal \"/private/tmp/rwprobe-yes-file\"))\n(deny file-read-xattr (literal \"/private/tmp/rwprobe-no-file\"))\n"
        );
        let mut child = Command::new("/usr/bin/sandbox-exec")
            .args(["-p", &prof, "/bin/sleep", "10"])
            .spawn()
            .unwrap();
        std::thread::sleep(std::time::Duration::from_millis(700));
        let pid = child.id() as i32;
        out += &format!("== {name} pid {pid}\n");
        out += &format!("sandboxed? {}\n", q(pid, None, 0, None));
        for flags in [1, 1 | nr, 1 | 0x4000_0000, 1 | can, 1 | nr | can] {
            for path in [
                "/private/var/empty/rwprobe-yes",
                "/private/var/empty/rwprobe-no",
                "/private/tmp/rwprobe-yes-file",
                "/private/tmp/rwprobe-no-file",
                "/private/tmp/rwprobe-other",
            ] {
                for op in ["file-read-xattr", "file-read-data"] {
                    out += &format!(
                        "flags {flags:#x} {op} {path}: {}\n",
                        q(pid, Some(op), flags, Some(path))
                    );
                }
            }
        }
        out += &format!(
            "self sandboxed? {}\n",
            q(unsafe { libc::getpid() }, None, 0, None)
        );
        let _ = child.kill();
        let _ = child.wait();
    }
    // The real thing: roomwrap with sh writing its TMPDIR.
    let bin = env!("CARGO_BIN_EXE_roomwrap");
    let tf = "/tmp/rwprobe-tmpdir";
    let _ = std::fs::remove_file(tf);
    let mut rw = Command::new(bin)
        .args([
            "--ro-bind",
            "/",
            "/",
            "--bind",
            "/private/tmp",
            "/private/tmp",
            "--",
            "/bin/sh",
            "-c",
            "echo $TMPDIR > /private/tmp/rwprobe-tmpdir; exec /bin/sleep 10",
        ])
        .spawn()
        .unwrap();
    std::thread::sleep(std::time::Duration::from_millis(1500));
    let tmpdir = std::fs::read_to_string(tf).unwrap_or_default();
    let unique = std::path::Path::new(tmpdir.trim().trim_end_matches('/'))
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_default();
    out += &format!("== roomwrap TMPDIR {tmpdir:?} unique {unique}\n");
    let ps = Command::new("/bin/ps")
        .args(["-axo", "pid,ppid,pgid,command"])
        .output()
        .unwrap();
    let ps = String::from_utf8_lossy(&ps.stdout).into_owned();
    for line in ps
        .lines()
        .filter(|l| l.contains("sleep 10") || l.contains("roomwrap"))
    {
        out += &format!("ps: {line}\n");
        let pid: i32 = line.split_whitespace().next().unwrap().parse().unwrap_or(0);
        out += &format!("  sandboxed {}\n", q(pid, None, 0, None));
        for suffix in ["yes", "no"] {
            let p = format!("/private/var/empty/roomwrap-run-{unique}-{suffix}");
            out += &format!(
                "  {suffix}: plain {} nr {} nr+can {}\n",
                q(pid, Some("file-read-xattr"), 1, Some(&p)),
                q(pid, Some("file-read-xattr"), 1 | nr, Some(&p)),
                q(pid, Some("file-read-xattr"), 1 | nr | can, Some(&p))
            );
        }
    }
    let _ = rw.kill();
    let _ = rw.wait();
    eprintln!("PROBE RESULTS\n{out}");
}
