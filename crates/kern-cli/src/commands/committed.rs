//! The configuration of an image made from a box (`kern commit`): that of the image the box ran, under the options the box
//! was started with, as `docker commit` gives an image its container's.

use std::ffi::{OsStr, OsString};

use crate::cli::Command;

/// What is known of how a box was started.
#[derive(Default)]
pub(super) struct Started {
    /// The image it runs, by the name it was given and by its content.
    pub(super) image: String,
    pub(super) image_id: String,
    /// Its command line after `kern`; empty when it is not known.
    pub(super) argv: Vec<OsString>,
    /// The values its command line takes from its caller's environment (`-e NAME`).
    pub(super) env: Vec<(String, String)>,
}

impl Started {
    /// Of the box `name`: a kept one by its record, any other that runs by its process. What it was given of its
    /// caller's environment is known of one that runs.
    pub(super) fn of(name: &str) -> Started {
        let running = crate::registry::find_ref(name);
        let env = running
            .as_ref()
            .map(|b| crate::registry::box_env(&b.name, b.pid))
            .unwrap_or_default();
        let kept = crate::keepbox::dir_of(name).and_then(|d| crate::keepbox::read(&d));
        if let Some((argv, meta)) = kept {
            return Started {
                image: meta.image,
                image_id: meta.image_id,
                argv,
                env,
            };
        }
        let Some(b) = running else {
            return Started::default();
        };
        Started {
            argv: command_line_of(b.pid, b.starttime),
            env,
            image: b.image,
            image_id: b.image_id,
        }
    }

    /// The configuration of an image of its files. One of a command line that cannot be read has its image's.
    pub(super) fn config(&self) -> kern_oci::ImageConfig {
        let mut config = its_images(&self.image, &self.image_id);
        // THE BOX'S FILES ARE NOT THOSE LAYERS: none is named, and no registry has it.
        config.digest = None;
        config.repo_digest = None;
        config.diff_ids = Vec::new();
        let words = super::start::as_box_argv(self.argv.clone());
        let words: Option<Vec<String>> = words
            .into_iter()
            .map(|a| a.into_string().ok())
            .collect::<Option<_>>();
        let parsed = words
            .filter(|w| w.first().is_some_and(|verb| verb == "box"))
            .and_then(|w| crate::cli::parse(&w).ok());
        if let Some((_, started)) = parsed {
            put_over(&mut config, started, &self.env);
        }
        if config.entrypoint.is_empty() && config.cmd.is_empty() {
            config.cmd = vec!["/bin/sh".to_string()];
        }
        config
    }
}

/// The words of the process `pid` after its first, when it is still the one that started at `starttime`.
fn command_line_of(pid: i32, starttime: u64) -> Vec<OsString> {
    use std::os::unix::ffi::OsStrExt;
    let said = std::fs::read(format!("/proc/{pid}/cmdline")).unwrap_or_default();
    if !crate::registry::pid_is_still(pid, starttime) {
        return Vec::new();
    }
    let said = said.strip_suffix(&[0]).unwrap_or(&said);
    let words = said.split(|b| *b == 0).skip(1);
    words.map(|w| OsStr::from_bytes(w).to_os_string()).collect()
}

/// The configuration of the image `image` as it was when its content was `id`: a name may be another image's by now, and
/// that content is kept under a name of its own.
fn its_images(image: &str, id: &str) -> kern_oci::ImageConfig {
    use super::imagecache::{cache_entry_for, image_present, kept_image_id, pin_ref};
    if image.is_empty() {
        return kern_oci::ImageConfig::default();
    }
    let cache = super::cache_dir();
    let mut entry = cache_entry_for(&cache, image);
    if !id.is_empty() && kept_image_id(image).as_deref() != Some(id) {
        let pin = super::sanitize_ref(&pin_ref(id));
        if image_present(&cache, &pin) {
            entry = pin;
        }
    }
    super::read_image_config(&cache.join(format!("{entry}.image")))
}

/// Put what the box was started with over what its image says.
fn put_over(config: &mut kern_oci::ImageConfig, started: Command, inherited: &[(String, String)]) {
    let Command::BoxRun {
        command,
        entrypoint,
        env,
        env_file,
        env_file_compose,
        workdir,
        run_as,
        ports,
        labels,
        stop_signal,
        health_cmd,
        health_cmd_argv,
        health_interval_ms,
        health_retries,
        health_start_period,
        health_start_interval_ms,
        health_timeout,
        ..
    } = started
    else {
        return;
    };
    // THE IMAGE'S `CMD` IS FOR ITS OWN ENTRY POINT, as when the box runs (`resolve_image_command`).
    if entrypoint.is_some() || !command.is_empty() {
        config.cmd = command;
    }
    if let Some(entrypoint) = entrypoint {
        config.entrypoint = entrypoint;
    }
    // A FILE OF VARIABLES THAT IS GONE leaves out what it said, and no more.
    let files = super::parse_env_files(&env_file_compose)
        .into_iter()
        .chain(super::parse_cli_env_files(&env_file))
        .flatten()
        .map(|(k, v)| format!("{k}={v}"));
    let given = env.into_iter().filter_map(|e| match e.contains('=') {
        true => Some(e),
        false => match inherited.iter().find(|(k, _)| *k == e) {
            Some((k, v)) => Some(format!("{k}={v}")),
            None => {
                eprintln!("kern: note: the image has no '{e}', whose value the box took from its caller: it is not recorded");
                None
            }
        },
    });
    for e in files.chain(given).collect::<Vec<_>>() {
        set(&mut config.env, e);
    }
    for l in labels {
        set(&mut config.labels, l);
    }
    if workdir.is_some() {
        config.workdir = workdir;
    }
    if run_as.is_some() {
        config.user = run_as;
    }
    for p in ports {
        if !config.exposed_ports.contains(&(p.box_port, p.udp)) {
            config.exposed_ports.push((p.box_port, p.udp));
        }
    }
    if let Some(signal) = stop_signal {
        config.stop_signal = Some(signal.to_string());
    }
    let test = match (health_cmd, health_cmd_argv) {
        (_, argv) if !argv.is_empty() => std::iter::once("CMD".to_string()).chain(argv).collect(),
        (Some(cmd), _) => vec!["CMD-SHELL".to_string(), cmd],
        (None, _) => return,
    };
    let ns = |n: u64, unit: u64| Some(n.saturating_mul(unit)).filter(|n| *n > 0);
    config.healthcheck = Some(kern_oci::ImageHealthcheck {
        test,
        interval_ns: ns(health_interval_ms, 1_000_000),
        timeout_ns: ns(health_timeout, 1_000_000_000),
        start_period_ns: ns(health_start_period, 1_000_000_000),
        start_interval_ns: ns(health_start_interval_ms, 1_000_000),
        retries: Some(health_retries),
    });
}

/// Put `entry` (`KEY=value`, or a bare key) in `list`, in the place of the one of its key.
fn set(list: &mut Vec<String>, entry: String) {
    let key = |e: &str| e.split_once('=').map_or(e, |(k, _)| k).to_string();
    let of = key(&entry);
    match list.iter_mut().find(|e| key(e) == of) {
        Some(at) => *at = entry,
        None => list.push(entry),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn over(image: kern_oci::ImageConfig, words: &[&str]) -> kern_oci::ImageConfig {
        let words: Vec<String> = words.iter().map(ToString::to_string).collect();
        let (_, started) = crate::cli::parse(&words).expect("a command line");
        let mut config = image;
        put_over(
            &mut config,
            started,
            &[("TOLD".to_string(), "by its caller".to_string())],
        );
        config
    }

    fn image() -> kern_oci::ImageConfig {
        kern_oci::ImageConfig {
            entrypoint: vec!["/entry".into()],
            cmd: vec!["serve".into()],
            env: vec!["PATH=/bin".into(), "A=1".into()],
            workdir: Some("/app".into()),
            user: Some("1000".into()),
            exposed_ports: vec![(80, false)],
            labels: vec!["a=b".into()],
            stop_signal: Some("SIGQUIT".into()),
            ..Default::default()
        }
    }

    #[test]
    fn a_box_with_no_options_has_its_images_configuration() {
        let _g = crate::env_guard();
        let now = over(image(), &["box", "x", "--image", "i"]);
        assert_eq!(format!("{now:?}"), format!("{:?}", image()));
    }

    #[test]
    fn what_a_box_was_started_with_is_over_its_images() {
        let _g = crate::env_guard();
        let words = "box x --image i -e A=2 -e B=3 -e TOLD -e NOT_TOLD -w /tmp -u 7:8 -p 127.0.0.1:9000:90 -l a=c -l d=e --health-cmd true";
        let mut words: Vec<&str> = words.split(' ').collect();
        words.extend(["--", "sh", "-c", "echo a\necho b"]);
        let now = over(image(), &words);
        assert_eq!(now.entrypoint, ["/entry"]);
        assert_eq!(now.cmd, ["sh", "-c", "echo a\necho b"]);
        assert_eq!(now.env, ["PATH=/bin", "A=2", "B=3", "TOLD=by its caller"]);
        assert_eq!(now.workdir.as_deref(), Some("/tmp"));
        assert_eq!(now.user.as_deref(), Some("7:8"));
        assert_eq!(now.exposed_ports, [(80, false), (90, false)]);
        assert_eq!(now.labels, ["a=c", "d=e"]);
        assert_eq!(now.stop_signal.as_deref(), Some("SIGQUIT"));
        assert_eq!(
            now.healthcheck.map(|h| h.test),
            Some(vec!["CMD-SHELL".to_string(), "true".to_string()])
        );
    }

    #[test]
    fn another_entry_point_takes_no_command_of_the_images() {
        let _g = crate::env_guard();
        let now = over(image(), &["box", "x", "--image", "i", "--entrypoint", "sh"]);
        assert_eq!((now.entrypoint, now.cmd), (vec!["sh".to_string()], vec![]));
    }
}
