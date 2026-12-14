//! `kern uninstall` typed in Windows: what `uninstall.ps1` removes, not only kern inside the distro.
//!
//! BEFORE THIS, `kern uninstall` went to the distro like any other command: it removed kern's files
//! inside it and left the distro registered, `kern.exe` in its folder and the user PATH entry, which
//! is most of what a Windows install is. The removal is `uninstall.ps1`'s, the release's own file,
//! built into this binary, so the two can never say different things: run here with
//! `powershell -File`, a dry run unless `--yes`, as everywhere else.
//!
//! THE RUNNING `kern.exe`. Windows will not delete a running executable, and the folder `-Yes`
//! removes holds it. It renames it, though: with `--yes` this binary first moves itself out of that
//! folder (beside it, on the same volume), and once the script is done a detached `cmd` deletes the
//! moved file a moment after this process has exited. If the folder is still there when the script
//! returns (it did not finish), the file goes back where it was.

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

/// The release's `uninstall.ps1`, byte for byte.
const SCRIPT: &str = include_str!("../../../uninstall.ps1");

/// The folder `install.ps1` and `uninstall.ps1` use, trial variable included.
fn install_dir() -> Option<PathBuf> {
    if let Some(d) = env::var_os("KERN_INSTALL_DIR").filter(|d| !d.is_empty()) {
        return Some(PathBuf::from(d));
    }
    env::var_os("LOCALAPPDATA").map(|d| PathBuf::from(d).join("kern"))
}

/// Is `p` inside `dir`? Compared without case, as Windows paths are.
fn inside(p: &Path, dir: &Path) -> bool {
    let norm = |x: &Path| {
        let s = x.to_string_lossy().replace('/', "\\").to_lowercase();
        s.trim_end_matches('\\').to_string()
    };
    norm(p).starts_with(&(norm(dir) + "\\"))
}

/// `--yes` (or `-y`, `--force`) and nothing else, as `kern uninstall` takes on Linux.
pub(crate) fn parse(args: &[String]) -> Result<bool, String> {
    let mut yes = false;
    for a in args.iter().skip(1) {
        match a.as_str() {
            "--yes" | "-y" | "--force" => yes = true,
            "--keep-images" => {
                return Err(
                    "uninstall: on Windows the images are inside kern's WSL distro, which \
                            uninstall removes; --keep-images cannot keep them"
                        .into(),
                )
            }
            other => {
                return Err(format!(
                    "uninstall: unknown argument {other:?} - it takes --yes"
                ))
            }
        }
    }
    Ok(yes)
}

pub(crate) fn run(args: &[String]) -> i32 {
    let yes = match parse(args) {
        Ok(y) => y,
        Err(e) => {
            eprintln!("kern: {e}");
            return 2;
        }
    };
    let pid = std::process::id();
    let script = env::temp_dir().join(format!("kern-uninstall-{pid}.ps1"));
    if let Err(e) = fs::write(&script, SCRIPT) {
        eprintln!("kern: uninstall: cannot write {}: {e}", script.display());
        return 1;
    }
    let exe = env::current_exe().ok();
    let dir = install_dir();
    // Out of the folder that goes, when this kern.exe is in it.
    let mut moved: Option<(PathBuf, PathBuf)> = None;
    if yes {
        if let (Some(exe), Some(dir)) = (&exe, &dir) {
            if inside(exe, dir) {
                let parent = dir
                    .parent()
                    .map(Path::to_path_buf)
                    .unwrap_or_else(env::temp_dir);
                let aside = parent.join(format!("kern-uninstall-{pid}.exe"));
                if fs::rename(exe, &aside).is_ok() {
                    moved = Some((exe.clone(), aside));
                }
            }
        }
    }
    let mut cmd = Command::new("powershell.exe");
    cmd.args(["-NoProfile", "-ExecutionPolicy", "Bypass", "-File"])
        .arg(&script)
        .env("KERN_UNINSTALL_VIA", "kern uninstall");
    if yes {
        cmd.arg("-Yes");
    }
    let rc = match cmd.status() {
        Ok(s) => s.code().unwrap_or(1),
        Err(e) => {
            eprintln!("kern: uninstall: cannot run powershell.exe: {e}");
            1
        }
    };
    let _ = fs::remove_file(&script);
    if let Some((exe, aside)) = moved {
        if exe.parent().is_some_and(Path::exists) {
            // The folder is still there: the removal did not finish, and kern.exe goes back.
            let _ = fs::rename(&aside, &exe);
        } else {
            delete_after_exit(&aside);
        }
    }
    if let (Some(exe), Some(dir)) = (&exe, &dir) {
        if !inside(exe, dir) && exe.to_string_lossy().to_lowercase().contains("winget") {
            println!("kern: this kern.exe is winget's: winget uninstall getkern.kern");
        }
    }
    rc
}

/// A detached `cmd` that waits about two seconds, by then this process is gone, and deletes `f`.
fn delete_after_exit(f: &Path) {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const DETACHED_PROCESS: u32 = 0x0000_0008;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        let line = format!("ping -n 3 127.0.0.1 >nul & del /f /q \"{}\"", f.display());
        let _ = Command::new("cmd.exe")
            .args(["/d", "/c"])
            .raw_arg(&line)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .creation_flags(DETACHED_PROCESS | CREATE_NO_WINDOW)
            .spawn();
    }
    #[cfg(not(windows))]
    {
        let _ = (f, Stdio::null());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn a(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn a_dry_run_unless_yes_and_nothing_else_is_taken() {
        assert_eq!(parse(&a(&["uninstall"])), Ok(false));
        assert_eq!(parse(&a(&["uninstall", "--yes"])), Ok(true));
        assert_eq!(parse(&a(&["uninstall", "-y"])), Ok(true));
        assert_eq!(parse(&a(&["uninstall", "--force"])), Ok(true));
        assert!(parse(&a(&["uninstall", "--keep-images"])).is_err());
        assert!(parse(&a(&["uninstall", "--dry-run"])).is_err());
    }

    #[test]
    fn inside_is_by_folder_and_without_case() {
        let d = Path::new("C:\\Users\\x\\AppData\\Local\\kern");
        assert!(inside(
            Path::new("C:\\Users\\x\\AppData\\Local\\kern\\kern.exe"),
            d
        ));
        assert!(inside(
            Path::new("c:\\users\\X\\appdata\\local\\KERN\\kern.exe"),
            d
        ));
        assert!(!inside(
            Path::new("C:\\Users\\x\\AppData\\Local\\kern2\\kern.exe"),
            d
        ));
        assert!(!inside(
            Path::new("C:\\Users\\x\\AppData\\Local\\Microsoft\\WinGet\\Links\\kern.exe"),
            d
        ));
    }

    #[test]
    fn the_script_is_the_release_uninstall_ps1() {
        assert!(SCRIPT.contains("function Invoke-Uninstall"));
        assert!(SCRIPT.contains("KERN_UNINSTALL_VIA"));
    }
}
