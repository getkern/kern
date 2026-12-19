//! `kern browser` from Windows: the page opened in Windows' own browser, and Kern Browser in the
//! Start menu. kern itself runs in WSL, whose distro has Windows interop turned off on purpose (a box
//! must not start Windows programs), so it cannot open a Windows browser or make a shortcut: this
//! bridge does both, on the Windows side (its owner, 18/12: "an icon on every system", and on
//! Windows 11 nothing opened by itself).

use std::io::{BufRead, BufReader, Write};
use std::path::PathBuf;
use std::process::{Command, Stdio};

/// `kern browser` with no browser name: the one-window chat (its flags may follow).
pub fn is_chat(args: &[String]) -> bool {
    args.first().map(String::as_str) == Some("browser")
        && args
            .get(1)
            .is_none_or(|a| a.starts_with("--") && a != "--help" && a != "--launcher")
}

/// The icon, the same picture as on Linux and the Mac: PNG images in an .ico.
fn ico_bytes() -> Vec<u8> {
    let imgs: [(u8, &[u8]); 4] = [
        (
            0,
            include_bytes!("../../../assets/brand/browser-icon/kern-browser-256.png"),
        ),
        (
            48,
            include_bytes!("../../../assets/brand/browser-icon/kern-browser-48.png"),
        ),
        (
            32,
            include_bytes!("../../../assets/brand/browser-icon/kern-browser-32.png"),
        ),
        (
            16,
            include_bytes!("../../../assets/brand/browser-icon/kern-browser-16.png"),
        ),
    ];
    let mut out = vec![0, 0, 1, 0, imgs.len() as u8, 0];
    let mut offset = 6 + 16 * imgs.len();
    for (side, png) in imgs {
        out.extend_from_slice(&[side, side, 0, 0, 1, 0, 32, 0]);
        out.extend_from_slice(&(png.len() as u32).to_le_bytes());
        out.extend_from_slice(&(offset as u32).to_le_bytes());
        offset += png.len();
    }
    for (_, png) in imgs {
        out.extend_from_slice(png);
    }
    out
}

fn env_path(k: &str) -> Option<PathBuf> {
    std::env::var_os(k)
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
}

/// The words a shortcut of this kern.exe passes to `conhost.exe`: kern.exe started with no console
/// window. Started straight from the shortcut, Windows 11 gave it a Windows Terminal window
/// (MEASURED 19/12: WindowsTerminal.exe and OpenConsole.exe started with every click) next to the
/// page's own window. `conhost --headless` gives it a console nobody sees (Windows 10 1809 and later).
const HEADLESS: &str = "--headless";

/// Whether the shortcut file at hand already starts kern.exe through `conhost --headless`: its
/// arguments are kept in UTF-16 in the file.
fn shortcut_is_headless(lnk: &[u8]) -> bool {
    let want: Vec<u8> = HEADLESS.encode_utf16().flat_map(u16::to_le_bytes).collect();
    lnk.windows(want.len()).any(|w| w == want.as_slice())
}

/// "Kern Browser" in this person's Start menu, starting this kern.exe with `browser` (through
/// `conhost --headless`, no console window), with its icon. Made once, again when it is gone or
/// from an earlier kern.exe; through Windows' PowerShell. True when it is there.
pub fn ensure_shortcut() -> bool {
    let (Some(appdata), Ok(exe)) = (env_path("APPDATA"), std::env::current_exe()) else {
        return false;
    };
    let lnk = appdata.join(r"Microsoft\Windows\Start Menu\Programs\Kern Browser.lnk");
    let Some(dir) = exe.parent() else {
        return false;
    };
    let ico = dir.join("kern-browser.ico");
    let want = ico_bytes();
    let ico_ok = std::fs::read(&ico).is_ok_and(|b| b == want);
    if ico_ok && std::fs::read(&lnk).is_ok_and(|b| shortcut_is_headless(&b)) {
        return true;
    }
    if !ico_ok && std::fs::write(&ico, &want).is_err() {
        return false;
    }
    let Some(conhost) = env_path("SystemRoot")
        .map(|r| r.join(r"System32\conhost.exe"))
        .filter(|c| c.is_file())
    else {
        return false;
    };
    let q = |p: &std::path::Path| p.display().to_string().replace('\'', "''");
    let script = format!(
        "$s=(New-Object -ComObject WScript.Shell).CreateShortcut('{}');$s.TargetPath='{}';\
         $s.Arguments='{HEADLESS} \"{}\" browser';$s.IconLocation='{}';$s.WindowStyle=7;\
         $s.Description='An isolated browser and an AI that drives it';$s.Save()",
        q(&lnk),
        q(&conhost),
        q(&exe),
        q(&ico)
    );
    let ran = Command::new("powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-Command", &script])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success());
    ran && lnk.is_file()
}

/// The page's link in a line kern prints (`http://127.0.0.1:PORT/?t=TOKEN`).
pub fn page_link(line: &str) -> Option<&str> {
    let start = line.find("http://127.0.0.1:")?;
    let rest = &line[start..];
    let end = rest.find(|c: char| c.is_whitespace()).unwrap_or(rest.len());
    let url = &rest[..end];
    url.contains("/?t=").then_some(url)
}

/// `/mnt/c/Users/x` as Windows names it (`C:\\Users\\x`); `None` for a folder only WSL has.
pub fn windows_path(wsl: &str) -> Option<String> {
    let rest = wsl.strip_prefix("/mnt/")?;
    let mut parts = rest.splitn(2, '/');
    let drive = parts.next()?;
    if drive.len() != 1 || !drive.chars().all(|c| c.is_ascii_alphabetic()) {
        return None;
    }
    Some(format!(
        "{}:\\{}",
        drive.to_ascii_uppercase(),
        parts.next().unwrap_or_default().replace('/', "\\")
    ))
}

/// Windows' Chrome, else Edge (on every Windows 11), as an app window, maximized; else the default
/// browser.
fn open_page(url: &str) {
    let mut places: Vec<PathBuf> = Vec::new();
    for (var, rel) in [
        ("ProgramFiles", r"Google\Chrome\Application\chrome.exe"),
        ("ProgramFiles(x86)", r"Google\Chrome\Application\chrome.exe"),
        ("LOCALAPPDATA", r"Google\Chrome\Application\chrome.exe"),
        (
            "ProgramFiles(x86)",
            r"Microsoft\Edge\Application\msedge.exe",
        ),
        ("ProgramFiles", r"Microsoft\Edge\Application\msedge.exe"),
    ] {
        if let Some(base) = env_path(var) {
            places.push(base.join(rel));
        }
    }
    // A Chrome profile of its own, as on Linux: else the window joins the person's running Chrome
    // and takes its flags (MEASURED 19/12 on Windows 11: a Chrome started by another program with
    // `--unsafely-treat-insecure-origin-as-secure=...` put its warning bar over Kern Browser).
    let own = env_path("LOCALAPPDATA").map(|d| d.join("kern").join("browser-window"));
    for p in places.iter().filter(|p| p.is_file()) {
        let mut cmd = Command::new(p);
        if let Some(dir) = &own {
            let _ = std::fs::create_dir_all(dir);
            cmd.arg(format!("--user-data-dir={}", dir.display()))
                .arg("--no-first-run")
                .arg("--no-default-browser-check");
        }
        let started = cmd
            .arg(format!("--app={url}"))
            .arg("--start-maximized")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .is_ok();
        if started {
            return;
        }
    }
    let _ = Command::new("cmd.exe")
        .args(["/c", "start", "", url])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn();
}

/// The largest NVIDIA card as `nvidia:MIB`, read from the registry where Windows keeps each display
/// adapter (its name and its memory): no program started, so no time added to a click. `None`
/// without one.
#[cfg(windows)]
fn host_gpu() -> Option<String> {
    use std::ffi::c_void;
    #[link(name = "advapi32")]
    extern "system" {
        fn RegGetValueW(
            key: isize,
            sub: *const u16,
            value: *const u16,
            flags: u32,
            kind: *mut u32,
            data: *mut c_void,
            len: *mut u32,
        ) -> i32;
    }
    const HKEY_LOCAL_MACHINE: isize = 0x8000_0002_u32 as i32 as isize;
    const RRF_RT_ANY: u32 = 0xffff;
    let wide = |t: &str| t.encode_utf16().chain([0]).collect::<Vec<u16>>();
    let read = |sub: &[u16], value: &str| -> Option<Vec<u8>> {
        let name = wide(value);
        let mut buf = vec![0u8; 512];
        let mut len = buf.len() as u32;
        let mut kind = 0u32;
        // SAFETY: every pointer is to a live local: the NUL-ended names, `kind`, and `buf` with
        // its length in `len`, which the call does not write past and sets to what it wrote.
        let r = unsafe {
            RegGetValueW(
                HKEY_LOCAL_MACHINE,
                sub.as_ptr(),
                name.as_ptr(),
                RRF_RT_ANY,
                &mut kind,
                buf.as_mut_ptr().cast(),
                &mut len,
            )
        };
        (r == 0).then(|| {
            buf.truncate(len as usize);
            buf
        })
    };
    let mut best = 0u64;
    for i in 0..16 {
        let sub = wide(&format!(
            r"SYSTEM\CurrentControlSet\Control\Class\{{4d36e968-e325-11ce-bfc1-08002be10318}}\{i:04}"
        ));
        let Some(desc) = read(&sub, "DriverDesc") else {
            continue;
        };
        let units: Vec<u16> = desc
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_le_bytes(*c))
            .collect();
        if !String::from_utf16_lossy(&units).contains("NVIDIA") {
            continue;
        }
        let bytes = read(&sub, "HardwareInformation.qwMemorySize")
            .or_else(|| read(&sub, "HardwareInformation.MemorySize"))
            .and_then(|b| memory_bytes(&b));
        best = best.max(bytes.unwrap_or(0) / (1 << 20));
    }
    (best > 0).then(|| format!("nvidia:{best}"))
}

#[cfg(not(windows))]
fn host_gpu() -> Option<String> {
    None
}

/// A registry value of a card's memory: 8 bytes (`qwMemorySize`) or 4 (the older `MemorySize`).
#[cfg_attr(not(windows), allow(dead_code))]
fn memory_bytes(b: &[u8]) -> Option<u64> {
    match b.len() {
        8 => Some(u64::from_le_bytes(b.try_into().ok()?)),
        4 => Some(u64::from(u32::from_le_bytes(b.try_into().ok()?))),
        _ => None,
    }
}

/// "Open the folder" in the page: kern in WSL may not start Windows programs, so it says which folder
/// on a line of its own (`kern: open folder DIR`) and Explorer opens it here. True for such a line.
fn open_folder_line(line: &str) -> bool {
    let Some(path) = line.strip_prefix("kern: open folder ") else {
        return false;
    };
    if let Some(win) = windows_path(path) {
        let _ = Command::new("explorer.exe")
            .arg(win)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn();
    }
    true
}

/// Forward `kern browser` to WSL like any command, reading its output on the way: each line is
/// printed as it comes, and the first link to the page is opened here. The exit code is kern's.
///
/// Kern Browser runs as a service in the distro (`browserservice.rs`): `kern browser` returns once
/// its page answers. WSL shuts the distro down about 15 s after its last `wsl.exe` ends, Kern Browser
/// with it (MEASURED 19/12 on Windows 11), so this bridge then holds `kern browser __follow`
/// (`follow_argv`) open for as long as Kern Browser runs: its session keeps the distro up, and it
/// says the folders to open in Explorer. A second click finds one already following and ends.
pub fn forward_chat(
    wsl_argv: &[String],
    follow_argv: &[String],
) -> std::io::Result<std::process::ExitStatus> {
    std::thread::spawn(ensure_shortcut);
    let mut cmd = Command::new("wsl.exe");
    // DOWNLOADS INTO WINDOWS' OWN FOLDER, not one inside WSL the person cannot see (MEASURED 18/12 on
    // Windows 11: "/home/kern/Downloads/Kern Browser"). WSLENV's `/p` hands it over as a WSL path;
    // a folder chosen in Settings still wins.
    let mut handed: Vec<&str> = Vec::new();
    if let Some(profile) = env_path("USERPROFILE") {
        cmd.env(
            "KERN_BROWSER_WIN_DOWNLOADS",
            profile.join("Downloads").join("Kern Browser"),
        );
        handed.push("KERN_BROWSER_WIN_DOWNLOADS/p");
    }
    // THIS COMPUTER'S GRAPHICS CARD, for the guide to a model on it: Ollama runs here, on Windows,
    // and the distro cannot see the card (MEASURED 19/12, an RTX 3060: "no graphics card found").
    if let Some(gpu) = host_gpu() {
        cmd.env("KERN_HOST_GPU", gpu);
        handed.push("KERN_HOST_GPU");
    }
    if !handed.is_empty() {
        let wslenv = std::env::var("WSLENV").unwrap_or_default();
        let mut all: Vec<&str> = wslenv.split(':').filter(|x| !x.is_empty()).collect();
        all.extend(handed);
        cmd.env("WSLENV", all.join(":"));
    }
    let mut child = cmd
        .args(wsl_argv)
        .stdin(Stdio::inherit())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()?;
    let mut opened = false;
    if let Some(out) = child.stdout.take() {
        let mut stdout = std::io::stdout();
        for line in BufReader::new(out).lines().map_while(Result::ok) {
            // `--foreground`: Kern Browser runs in this very command and says its folders here.
            if open_folder_line(&line) {
                continue;
            }
            let _ = writeln!(stdout, "{line}");
            let _ = stdout.flush();
            if !opened {
                if let Some(url) = page_link(&line) {
                    opened = true;
                    open_page(url);
                }
            }
        }
    }
    let status = child.wait()?;
    if status.success() && opened {
        follow(follow_argv);
    }
    Ok(status)
}

/// The line said first to the follower, then its input held open while this runs: once it closes
/// (this kern.exe ended, even from the Task Manager), the page says to open Kern Browser again
/// instead of "Opened". The same words as `FOLLOW_HELLO` in kern-cli's `browserservice.rs`.
const FOLLOW_HELLO: &str = "kern.exe follows";

/// `kern browser __follow` held open until Kern Browser ends, its folders opened in Explorer.
fn follow(argv: &[String]) {
    let Ok(mut child) = Command::new("wsl.exe")
        .args(argv)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
    else {
        return;
    };
    // Held, not dropped: its end is how the follower learns this kern.exe is gone.
    let mut said = child.stdin.take();
    if let Some(input) = said.as_mut() {
        let _ = writeln!(input, "{FOLLOW_HELLO}");
        let _ = input.flush();
    }
    if let Some(out) = child.stdout.take() {
        for line in BufReader::new(out).lines().map_while(Result::ok) {
            open_folder_line(&line);
        }
    }
    let _ = child.wait();
    drop(said);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn a(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn a_cards_memory_is_read_from_eight_or_four_bytes() {
        assert_eq!(
            memory_bytes(&6_442_450_944u64.to_le_bytes()),
            Some(6_442_450_944)
        );
        assert_eq!(
            memory_bytes(&4_294_967_295u32.to_le_bytes()),
            Some(4_294_967_295)
        );
        assert_eq!(memory_bytes(&[1, 2, 3]), None);
    }

    #[test]
    fn only_the_chat_form_is_the_chat() {
        assert!(is_chat(&a(&["browser"])));
        assert!(is_chat(&a(&["browser", "--downloads", "off"])));
        assert!(!is_chat(&a(&["browser", "mybox"])));
        assert!(!is_chat(&a(&["browser", "--help"])));
        assert!(!is_chat(&a(&["run", "alpine"])));
    }

    #[test]
    fn a_shortcut_is_headless_only_with_the_word_in_utf16() {
        let utf16 = |t: &str| -> Vec<u8> { t.encode_utf16().flat_map(u16::to_le_bytes).collect() };
        let mut lnk = b"L\0\0\0header".to_vec();
        lnk.extend(utf16(r#"--headless "C:\kern\kern.exe" browser"#));
        assert!(shortcut_is_headless(&lnk));
        assert!(!shortcut_is_headless(&utf16("browser")));
        assert!(
            !shortcut_is_headless(b"--headless"),
            "ASCII is not how a .lnk keeps arguments"
        );
    }

    #[test]
    fn the_page_link_is_found_in_kerns_lines() {
        assert_eq!(
            page_link("Kern Browser opens in your browser: http://127.0.0.1:47807/?t=ab12"),
            Some("http://127.0.0.1:47807/?t=ab12")
        );
        assert_eq!(page_link("kern ps lists it"), None);
        assert_eq!(page_link("desktop at http://127.0.0.1:6080/vnc.html"), None);
    }

    #[test]
    fn a_wsl_folder_is_named_as_windows_names_it() {
        assert_eq!(
            windows_path("/mnt/c/Users/apoli/Downloads/Kern Browser").as_deref(),
            Some("C:\\Users\\apoli\\Downloads\\Kern Browser")
        );
        assert_eq!(windows_path("/home/kern/Downloads"), None);
    }

    #[test]
    fn the_icon_is_an_ico_of_pngs() {
        let ico = ico_bytes();
        assert_eq!(&ico[..6], &[0, 0, 1, 0, 4, 0]);
        let first = u32::from_le_bytes([ico[18], ico[19], ico[20], ico[21]]) as usize;
        assert_eq!(&ico[first..first + 4], b"\x89PNG");
    }
}
