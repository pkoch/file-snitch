mod agent;
mod doctor;
mod enrollment;
mod filesystem;
mod fuse;
mod policy;
mod services;
mod store;
mod supervisor;

use anyhow::{Context, Result};
use clap::{Parser, Subcommand, ValueEnum};
use policy::Outcome;
use std::{
    env, fs,
    path::{Path, PathBuf},
    sync::{Arc, atomic::AtomicBool},
};

const VERSION: &str = env!("FSN_VERSION");

#[derive(Parser)]
#[command(version=VERSION, override_help=include_str!("help.txt"))]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(ValueEnum, Clone)]
enum Shell {
    Bash,
    Zsh,
    Fish,
}

#[derive(Subcommand)]
enum Command {
    #[command(hide = true)]
    Version,
    Completion {
        shell: Shell,
    },
    Agent(agent::Options),
    Services {
        #[command(subcommand)]
        action: services::Action,
    },
    Run {
        #[arg(default_value = "deny")]
        mode: Outcome,
        #[arg(long)]
        policy: Option<PathBuf>,
    },
    Enroll {
        path: PathBuf,
        #[arg(long)]
        policy: Option<PathBuf>,
    },
    Unenroll {
        path: PathBuf,
        #[arg(long)]
        policy: Option<PathBuf>,
    },
    Status {
        #[arg(long)]
        policy: Option<PathBuf>,
    },
    Doctor {
        #[arg(long)]
        policy: Option<PathBuf>,
        #[arg(long)]
        export_debug_dossier: Option<PathBuf>,
    },
}

#[derive(Clone)]
struct Paths {
    home: PathBuf,
    policy: PathBuf,
    projection: PathBuf,
    runtime: PathBuf,
    socket: PathBuf,
}

fn env_path(name: &str) -> Option<PathBuf> {
    env::var_os(name)
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
}

impl Paths {
    fn new(policy: Option<PathBuf>) -> Result<Self> {
        let home = fs::canonicalize(env_path("HOME").context("HOME is unset")?)?;
        let base = |key, fallback| {
            env_path(key)
                .unwrap_or_else(|| home.join(fallback))
                .join("file-snitch")
        };
        let runtime = base("XDG_RUNTIME_DIR", ".local/state");
        let projection = base("XDG_STATE_HOME", ".local/state").join("projection");
        let socket =
            env_path("FILE_SNITCH_AGENT_SOCKET").unwrap_or_else(|| runtime.join("agent.sock"));
        let policy = policy
            .or_else(|| env_path("FILE_SNITCH_POLICY_PATH"))
            .unwrap_or_else(|| base("XDG_CONFIG_HOME", ".config").join("policy.yml"));
        Ok(Self {
            home,
            policy: std::path::absolute(policy)?,
            projection,
            runtime,
            socket,
        })
    }

    fn relative(&self, path: &Path) -> String {
        match path.strip_prefix(&self.home) {
            Ok(tail) => format!("~/{}", tail.display()),
            Err(_) => path.display().to_string(),
        }
    }
}

fn stopping() -> Result<Arc<AtomicBool>> {
    let stop = Arc::new(AtomicBool::new(false));
    for signal in [libc::SIGINT, libc::SIGTERM, libc::SIGHUP] {
        signal_hook::flag::register(signal, stop.clone())?;
    }
    Ok(stop)
}

fn run() -> Result<()> {
    match Cli::parse().command {
        Command::Version => println!("file-snitch {VERSION}"),
        Command::Completion { shell } => print!(
            "{}",
            match shell {
                Shell::Bash => include_str!("../packaging/completions/bash"),
                Shell::Zsh => include_str!("../packaging/completions/zsh"),
                Shell::Fish => include_str!("../packaging/completions/fish"),
            }
        ),
        Command::Services { action } => services::execute(action)?,
        Command::Agent(options) => agent::serve(options)?,
        Command::Run { mode, policy } => {
            agent::protocol_timeout()?;
            supervisor::run(Paths::new(policy)?, mode)?;
        }
        Command::Enroll { path, policy } => enrollment::enroll(&Paths::new(policy)?, &path)?,
        Command::Unenroll { path, policy } => enrollment::unenroll(&Paths::new(policy)?, &path)?,
        Command::Status { policy } => Paths::new(policy)?.status()?,
        Command::Doctor {
            policy,
            export_debug_dossier,
        } => doctor::check(&Paths::new(policy)?, export_debug_dossier.as_deref())?,
    }
    Ok(())
}

fn main() {
    if let Err(error) = run() {
        eprintln!("error: {error:#}");
        std::process::exit(1)
    }
}

#[cfg(test)]
fn test_paths(home: &Path) -> Paths {
    Paths {
        home: home.into(),
        policy: home.join("policy.yml"),
        runtime: home.join("runtime"),
        projection: home.join("projection"),
        socket: home.join("agent.sock"),
    }
}
