use crate::{
    Paths,
    policy::{atomic_write, private_dir},
    store,
};
use anyhow::{Context, Result, ensure};
use std::{
    env, fs,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::Command,
};

#[derive(Clone, Copy, PartialEq, clap::ValueEnum)]
pub enum Platform {
    Macos,
    Linux,
}

const HOST: Platform = if cfg!(target_os = "macos") {
    Platform::Macos
} else {
    Platform::Linux
};

#[derive(clap::Args, Default)]
pub struct Options {
    #[arg(long)]
    platform: Option<Platform>,
    #[arg(long)]
    bin: Option<PathBuf>,
    #[arg(long)]
    pass_bin: Option<PathBuf>,
}

#[derive(clap::Subcommand)]
pub enum Action {
    Render {
        #[command(flatten)]
        options: Options,
        #[arg(long)]
        output_dir: PathBuf,
    },
    Install(Options),
    Uninstall {
        #[arg(long)]
        platform: Option<Platform>,
    },
}

impl Platform {
    fn dir(self, home: &Path) -> PathBuf {
        home.join(match self {
            Self::Macos => "Library/LaunchAgents",
            Self::Linux => ".config/systemd/user",
        })
    }

    fn templates(self) -> [(&'static str, &'static str); 2] {
        match self {
            Self::Linux => [
                (
                    "file-snitch-agent.service",
                    include_str!("../packaging/systemd/file-snitch-agent.service.in"),
                ),
                (
                    "file-snitch-run.service",
                    include_str!("../packaging/systemd/file-snitch-run.service.in"),
                ),
            ],
            Self::Macos => [
                (
                    "dev.file-snitch.agent.plist",
                    include_str!("../packaging/launchd/dev.file-snitch.agent.plist.in"),
                ),
                (
                    "dev.file-snitch.run.plist",
                    include_str!("../packaging/launchd/dev.file-snitch.run.plist.in"),
                ),
            ],
        }
    }
}

pub fn resolve(path: &Path) -> Result<PathBuf> {
    let executable = |p: &Path| {
        p.metadata()
            .is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
    };
    if path.components().count() > 1 && executable(path) {
        return Ok(std::path::absolute(path)?);
    }
    ensure!(
        path.components().count() == 1,
        "not executable: {}",
        path.display()
    );
    let found = env::split_paths(&env::var_os("PATH").unwrap_or_default())
        .map(|dir| dir.join(path))
        .find(|p| executable(p))
        .with_context(|| format!("not executable: {}", path.display()))?;
    Ok(std::path::absolute(found)?)
}

fn render(home: &Path, opt: &Options) -> Result<Vec<(&'static str, String)>> {
    let platform = opt.platform.unwrap_or(HOST);
    let bin = match &opt.bin {
        Some(path) => resolve(path)?,
        None => env::current_exe()?,
    };
    let pass = resolve(opt.pass_bin.as_deref().unwrap_or(&store::command()))?;
    let mut dirs = vec![];
    for dir in [
        bin.parent().unwrap(),
        pass.parent().unwrap(),
        Path::new("/opt/homebrew/opt/gnu-getopt/bin"),
        Path::new("/usr/local/opt/gnu-getopt/bin"),
        Path::new("/opt/homebrew/bin"),
        Path::new("/usr/local/bin"),
        Path::new("/usr/bin"),
        Path::new("/bin"),
        Path::new("/usr/sbin"),
        Path::new("/sbin"),
    ] {
        if !dirs.contains(&dir) {
            dirs.push(dir)
        }
    }
    let search = PathBuf::from(env::join_paths(dirs)?);
    let log = home.join(".local/state/file-snitch/log");
    let mut output = vec![];
    for (name, template) in platform.templates() {
        let mut contents = template.to_owned();
        for (key, value) in [
            ("{{FILE_SNITCH_BIN}}", &bin),
            ("{{PASS_BIN}}", &pass),
            ("{{LOG_DIR}}", &log),
            ("{{SERVICE_PATH}}", &search),
        ] {
            if !contents.contains(key) {
                continue;
            }
            let raw = value.to_str().context("invalid UTF-8 service path")?;
            ensure!(
                !raw.chars().any(char::is_control) && !raw.contains("{{"),
                "invalid service path"
            );
            let escaped = if platform == Platform::Macos {
                raw.replace('&', "&amp;")
                    .replace('<', "&lt;")
                    .replace('>', "&gt;")
            } else {
                ensure!(
                    !raw.contains(['"', '\'', '\\', '$']),
                    "unsupported systemd path"
                );
                raw.replace('%', "%%").replace(' ', "\\x20")
            };
            contents = contents.replace(key, &escaped);
        }
        output.push((name, contents));
    }
    Ok(output)
}

fn domain() -> String {
    format!("gui/{}", unsafe { libc::getuid() })
}
fn service(name: &str) -> String {
    format!("{}/{}", domain(), name.trim_end_matches(".plist"))
}

fn checked(program: &str, args: &[&str]) -> Result<()> {
    ensure!(
        Command::new(program).args(args).status()?.success(),
        "{program} {args:?} failed"
    );
    Ok(())
}

pub fn execute(action: Action) -> Result<()> {
    let home = Paths::new(None)?.home;
    let (opt, output) = match action {
        Action::Render {
            options,
            output_dir,
        } => (options, Some(output_dir)),
        Action::Install(opt) => (opt, None),
        Action::Uninstall { platform } => {
            let platform = platform.unwrap_or(HOST);
            for (name, _) in platform.templates().into_iter().rev() {
                let path = platform.dir(&home).join(name);
                if !path.try_exists()? {
                    continue;
                }
                match platform {
                    Platform::Macos => {
                        Command::new("launchctl")
                            .args(["bootout", &service(name)])
                            .status()?;
                    }
                    Platform::Linux => checked("systemctl", &["--user", "disable", "--now", name])?,
                }
                fs::remove_file(path)?;
            }
            if platform == Platform::Linux {
                checked("systemctl", &["--user", "daemon-reload"])?
            }
            return Ok(());
        }
    };
    let platform = opt.platform.unwrap_or(HOST);
    let install = output.is_none();
    let dir = output.unwrap_or_else(|| platform.dir(&home));
    let files = render(&home, &opt)?;
    if install {
        match platform {
            Platform::Macos => {
                resolve(Path::new("launchctl"))?;
                private_dir(&home.join(".local/state/file-snitch/log"))?
            }
            Platform::Linux => {
                resolve(Path::new("systemctl"))?;
                resolve(Path::new("zenity"))?;
            }
        }
    }
    for (name, body) in &files {
        atomic_write(&dir.join(name), body.as_bytes())?
    }
    if !install {
        return Ok(());
    }
    if platform == Platform::Linux {
        checked("systemctl", &["--user", "daemon-reload"])?
    }
    for (name, _) in files {
        match platform {
            Platform::Macos => {
                let label = service(name);
                Command::new("launchctl")
                    .args(["bootout", &label])
                    .status()?;
                checked(
                    "launchctl",
                    &["bootstrap", &domain(), dir.join(name).to_str().unwrap()],
                )?;
                checked("launchctl", &["enable", &label])?;
                checked("launchctl", &["kickstart", "-k", &label])?;
            }
            Platform::Linux => checked("systemctl", &["--user", "enable", "--now", name])?,
        }
    }
    Ok(())
}

#[cfg(target_os = "macos")]
pub fn check_launchd_pass(home: &Path) -> Result<()> {
    let name = "dev.file-snitch.run.plist";
    let path = HOST.dir(home).join(name);
    if !path.try_exists()? {
        return Ok(());
    }
    let loaded = Command::new("launchctl")
        .args(["print", &service(name)])
        .output()?;
    let output = String::from_utf8_lossy(&loaded.stdout);
    let value = |key: &str| -> Option<String> {
        if loaded.status.success() {
            output.lines().find_map(|line| {
                line.trim()
                    .strip_prefix(&format!("{key} => "))
                    .map(String::from)
            })
        } else {
            let result = Command::new("plutil")
                .args(["-extract", &format!("EnvironmentVariables.{key}"), "raw"])
                .arg(&path)
                .output()
                .ok()?;
            result
                .status
                .success()
                .then(|| String::from_utf8_lossy(&result.stdout).trim().to_string())
        }
    };
    let pass = value("FILE_SNITCH_PASS_BIN").unwrap_or_else(|| "pass".into());
    let search = value("PATH").unwrap_or_else(|| "/usr/bin:/bin:/usr/sbin:/sbin".into());
    ensure!(
        env::split_paths(&search).any(|dir| resolve(&dir.join(&pass)).is_ok()),
        "launchd cannot find pass, reinstall the run service"
    );
    Ok(())
}

pub fn diagnostics(home: &Path) -> Result<Vec<String>> {
    let dir = HOST.dir(home);
    let mut lines = vec![];
    for (name, _) in HOST.templates() {
        let path = dir.join(name);
        if !path.try_exists()? {
            lines.push(format!("info: service is not installed: {name}"));
            continue;
        }
        let expected = render(home, &Options::default())?
            .into_iter()
            .find(|f| f.0 == name)
            .unwrap()
            .1;
        if fs::read_to_string(path)? != expected {
            lines.push(format!("error: stale service definition: {name}"));
        }
        let loaded = match HOST {
            Platform::Macos => Command::new("launchctl")
                .args(["print", &service(name)])
                .output()?,
            Platform::Linux => Command::new("systemctl")
                .args(["--user", "cat", name])
                .output()?,
        };
        let text = String::from_utf8_lossy(&loaded.stdout);
        let matches = match HOST {
            Platform::Linux => text.contains(expected.trim()),
            Platform::Macos => {
                text.contains(env::current_exe()?.to_str().unwrap_or(""))
                    && if name.contains(".run.") {
                        text.contains("prompt")
                            && text.contains(&*resolve(&store::command())?.to_string_lossy())
                    } else {
                        text.contains("macos-ui")
                    }
            }
        };
        if !loaded.status.success() || !matches {
            lines.push(format!(
                "error: loaded service differs from expected configuration: {name}"
            ));
        } else {
            lines.push(format!("ok: loaded service matches: {name}"))
        }
    }
    Ok(lines)
}
