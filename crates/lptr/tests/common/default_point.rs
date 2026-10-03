//! A Controller and named Targets, for the cases of the default Point.
//!
//! Every service runs inside the test process, as in [`super::services`].
//! The Controller controls each Target under the name that the case
//! gives. Each Target listens on the loopback address and starts its
//! session holder from the `lptr` binary of this build. A guard ends
//! each holder at the end of the case.
//!
//! Every command of a case reads its own CLI config directory. No case
//! reads the config or the `LPTR_POINT` value of the user.

use std::path::{Path, PathBuf};

use super::holders::HolderGuard;
use super::services::{Fixture, Guard, Output, Service, wait_for_output};

/// The variable that moves the CLI config directory.
#[allow(dead_code)]
pub const CONFIG_DIR_VAR: &str = "LPTR_CONFIG_DIR";

/// The variable that names the Point of one shell.
#[allow(dead_code)]
pub const POINT_VAR: &str = "LPTR_POINT";

/// One Controller and the Targets that it controls.
///
/// The holder guards come first, so they end the holders before the
/// data directories of the Targets go.
#[allow(dead_code)]
pub struct Points {
    /// The guards of the session holders of the Targets.
    _holders: Vec<HolderGuard>,
    /// The Targets, in the order of their names.
    pub targets: Vec<Service>,
    /// The Point that runs the commands.
    pub controller: Service,
    /// The parent of the CLI config directories of the case.
    configs: tempfile::TempDir,
}

#[allow(dead_code)]
impl Points {
    /// Start one Controller and one Target per name.
    ///
    /// The Controller controls each Target, and each Target holds the
    /// grant of the Controller. The Controller finds each Target on the
    /// loopback address.
    pub async fn start(names: &[&str]) -> Self {
        let mut controller = Service::start();
        let mut targets = Vec::with_capacity(names.len());
        let mut holders = Vec::with_capacity(names.len());
        for name in names {
            let mut target = Service::start();
            target
                .daemon()
                .terminal()
                .set_holder_exe(assert_cmd::cargo::cargo_bin("lptr"));
            target.listen().await;
            controller.seed_record(&target, false, true, name);
            target.seed_record(&controller, true, false, "controller");
            controller.seed_discovery(&target);
            holders.push(HolderGuard {
                data_dir: target.dir().to_path_buf(),
            });
            targets.push(target);
        }
        controller.serve_ipc();
        Self {
            _holders: holders,
            targets,
            controller,
            configs: tempfile::TempDir::new().expect("the config parent must exist"),
        }
    }

    /// The CLI config directory of one name in this case.
    ///
    /// The directory does not exist until a command writes it.
    pub fn config_dir(&self, name: &str) -> PathBuf {
        self.configs.path().join(name)
    }

    /// The main CLI config directory of the case.
    pub fn config(&self) -> PathBuf {
        self.config_dir("main")
    }

    /// The full Device ID of one Target.
    pub fn full_id(&self, index: usize) -> String {
        self.targets[index].device_id().full()
    }

    /// The short Device ID of one Target.
    pub fn short_id(&self, index: usize) -> String {
        self.targets[index].short_id()
    }

    /// A prefix of one Target with a number of characters.
    pub fn prefix(&self, index: usize, length: usize) -> String {
        self.full_id(index)[..length].to_string()
    }

    /// Run one command of the Controller with the main config.
    pub async fn run(&self, arguments: &[&str]) -> Output {
        self.run_with(&self.config(), &[], arguments).await
    }

    /// Run one command of the Controller with a config and variables.
    ///
    /// `LPTR_POINT` is unset unless `vars` names it. The standard input
    /// is empty, so a control client ends at once.
    pub async fn run_with(
        &self,
        config: &Path,
        vars: &[(&str, &str)],
        arguments: &[&str],
    ) -> Output {
        run_in(self.controller.dir(), config, vars, arguments).await
    }
}

/// Run one `lptr` command against a data directory and a config.
///
/// `LPTR_POINT` is unset unless `vars` names it. The standard input is
/// empty.
#[allow(dead_code)]
pub async fn run_in(
    data_dir: &Path,
    config: &Path,
    vars: &[(&str, &str)],
    arguments: &[&str],
) -> Output {
    let mut command = Fixture::command(data_dir, "C");
    command
        .env(CONFIG_DIR_VAR, config)
        .env_remove(POINT_VAR)
        .stdin(std::process::Stdio::null())
        .args(arguments);
    for (key, value) in vars {
        command.env(key, value);
    }
    wait_for_output(Guard::new(
        command.spawn().expect("the lptr binary must start"),
    ))
    .await
}

/// The first line of the error output, or an empty text.
#[allow(dead_code)]
pub fn first_err_line(output: &Output) -> String {
    output.stderr.lines().next().unwrap_or_default().to_string()
}

/// The text of the config file of a config directory.
#[allow(dead_code)]
pub fn config_text(config: &Path) -> Option<String> {
    std::fs::read_to_string(config.join("config.toml")).ok()
}
