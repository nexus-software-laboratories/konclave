use std::collections::BTreeSet;
use std::io::{BufRead, Write};
use std::path::{Component, Path, PathBuf};

use anyhow::{bail, Context};
use KonclaveLocalDiscovery::{
    parse_harness, AutoAcceptPolicy, AutoAcceptScope, DiscoverySettings, WorkspaceKey,
    MAX_SCOPE_VALUES, MAX_SETTINGS_BYTES, SETTINGS_FILE_NAME,
};
use KonclaveLocalServiceTransport::{
    AuthorizationEvidenceKind, AuthorizationEvidenceSet, AuthorizationPolicy, HarnessKind,
};

/// What the operator chose on the command line; `None` asks, or keeps the default.
#[derive(Clone, Debug, Default)]
pub(crate) struct DiscoveryChoices {
    pub(crate) local_discovery: Option<bool>,
    pub(crate) local_auto_accept: Option<bool>,
    pub(crate) harnesses: Vec<HarnessKind>,
    pub(crate) workspaces: Vec<PathBuf>,
}

impl DiscoveryChoices {
    fn narrows(&self) -> bool {
        !self.harnesses.is_empty() || !self.workspaces.is_empty()
    }
}

/// Where this run of setup started from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum InstallationAge {
    /// This run created the relay installation.
    New,
    /// The relay installation existed before this run.
    Existing,
}

/// Refuses choices this installation cannot record, before anything is installed.
pub(crate) fn validate(
    policy: &AuthorizationPolicy,
    choices: &DiscoveryChoices,
) -> anyhow::Result<()> {
    let auto_accept_flagged = choices.local_auto_accept.is_some() || choices.narrows();
    if !account_trusted(policy) && (choices.local_discovery == Some(true) || auto_accept_flagged) {
        bail!("local discovery requires the AccountTrusted authorization policy");
    }
    if choices.local_discovery == Some(false) && auto_accept_flagged {
        bail!("local-auto-accept options need local discovery on");
    }
    if choices.narrows() {
        narrowed_scope(&choices.harnesses, &choices.workspaces)?;
    }
    Ok(())
}

/// Runs the discovery and `local-auto-accept` setup steps and records the result.
///
/// Discovery is offered only to `AccountTrusted` installations. A recorded choice is
/// kept unless a flag changes it. Otherwise a terminal prompts, defaulting to on for a
/// new installation and off for one created before this step; without a terminal, a
/// new installation gets the ADR 0036 defaults and an older one stays off.
pub(crate) fn configure(
    service_root: &Path,
    policy: &AuthorizationPolicy,
    choices: &DiscoveryChoices,
    age: InstallationAge,
    mut terminal: Option<(&mut dyn BufRead, &mut dyn Write)>,
) -> anyhow::Result<Option<DiscoverySettings>> {
    validate(policy, choices)?;
    if !account_trusted(policy) {
        return Ok(None);
    }
    let path = service_root.join(SETTINGS_FILE_NAME);
    let recorded = read_recorded(&path)?;
    let flagged = choices.local_discovery.is_some()
        || choices.local_auto_accept.is_some()
        || choices.narrows();
    if !flagged && recorded.is_some() {
        return Ok(recorded);
    }
    let enabled = match (choices.local_discovery, terminal.as_mut()) {
        (Some(enabled), _) => enabled,
        (None, _) if flagged => recorded
            .as_ref()
            .map_or(age == InstallationAge::New, |settings| settings.enabled),
        (None, Some((input, output))) => ask_discovery(*input, *output, age)?,
        (None, None) if age == InstallationAge::Existing => return Ok(None),
        (None, None) => true,
    };
    let base = recorded
        .as_ref()
        .map_or_else(AutoAcceptPolicy::default, |settings| {
            settings.auto_accept.clone()
        });
    let auto_accept = if choices.local_auto_accept.is_some() || choices.narrows() {
        auto_accept_from_flags(choices, &base)?
    } else {
        match terminal {
            Some((input, output)) if enabled && recorded.is_none() => {
                ask_auto_accept(input, output)?
            }
            _ => base,
        }
    };
    let settings = DiscoverySettings {
        enabled,
        auto_accept,
    };
    if recorded.as_ref() != Some(&settings) {
        write(&path, &settings)?;
    }
    Ok(Some(settings))
}

fn account_trusted(policy: &AuthorizationPolicy) -> bool {
    AuthorizationEvidenceSet::new([AuthorizationEvidenceKind::AccountTrusted])
        .is_ok_and(|evidence| policy.accepts(evidence))
}

/// `--local-auto-accept on` without a narrowing flag applies to every session.
fn auto_accept_from_flags(
    choices: &DiscoveryChoices,
    base: &AutoAcceptPolicy,
) -> anyhow::Result<AutoAcceptPolicy> {
    let scope = if choices.narrows() {
        narrowed_scope(&choices.harnesses, &choices.workspaces)?
    } else if choices.local_auto_accept.is_some() {
        AutoAcceptScope::All
    } else {
        base.scope.clone()
    };
    Ok(AutoAcceptPolicy {
        enabled: choices
            .local_auto_accept
            .unwrap_or(choices.narrows() || base.enabled),
        scope,
    })
}

fn ask_discovery(
    input: &mut dyn BufRead,
    output: &mut dyn Write,
    age: InstallationAge,
) -> anyhow::Result<bool> {
    writeln!(output, "Local session discovery")?;
    writeln!(
        output,
        "  Sessions of this installation can find each other by name and connect with"
    )?;
    writeln!(
        output,
        "  /konclave connect <session>. Every session of this account can see each"
    )?;
    writeln!(
        output,
        "  discoverable session's name, harness and busy state; nothing leaves this"
    )?;
    writeln!(output, "  computer. Each session can opt out.")?;
    let default = age == InstallationAge::New;
    let prompt = if default {
        "Enable local session discovery? [Y/n] "
    } else {
        "Enable local session discovery? [y/N] "
    };
    choose(input, output, prompt, |answer| match answer {
        "" => Ok(default),
        "y" | "yes" => Ok(true),
        "n" | "no" => Ok(false),
        _ => Err("answer y or n".to_owned()),
    })
}

fn ask_auto_accept(
    input: &mut dyn BufRead,
    output: &mut dyn Write,
) -> anyhow::Result<AutoAcceptPolicy> {
    writeln!(output, "local-auto-accept")?;
    writeln!(
        output,
        "  A connection offer from another session of this installation is accepted"
    )?;
    writeln!(
        output,
        "  without asking. It grants only conversation membership, never permission to"
    )?;
    writeln!(output, "  work, and applies only under AccountTrusted.")?;
    let narrow = choose(
        input,
        output,
        "Accept offers automatically? [Y/n/narrow] (Enter keeps it on for every session) ",
        |answer| match answer {
            "" | "y" | "yes" => Ok(Some(true)),
            "n" | "no" => Ok(Some(false)),
            "narrow" => Ok(None),
            _ => Err("answer y, n, or narrow".to_owned()),
        },
    )?;
    if let Some(enabled) = narrow {
        return Ok(AutoAcceptPolicy {
            enabled,
            scope: AutoAcceptScope::All,
        });
    }
    writeln!(output, "Limit local-auto-accept to:")?;
    writeln!(output, "1. harness kinds (copilot, claude-code, codex)")?;
    writeln!(output, "2. working directories (matched exactly)")?;
    let by_harness = choose(input, output, "Choose 1 or 2: ", |answer| match answer {
        "1" => Ok(true),
        "2" => Ok(false),
        _ => Err("answer 1 or 2".to_owned()),
    })?;
    let scope = if by_harness {
        choose_raw(
            input,
            output,
            "Harnesses, separated by commas: ",
            |answer| {
                let harnesses = split_list(answer)
                    .map(|name| {
                        parse_harness(name).ok_or_else(|| format!("unknown harness {name}"))
                    })
                    .collect::<Result<Vec<_>, _>>()?;
                narrowed_scope(&harnesses, &[]).map_err(|error| error.to_string())
            },
        )?
    } else {
        choose_raw(
            input,
            output,
            "Working directories, separated by commas: ",
            |answer| {
                let workspaces = split_list(answer).map(PathBuf::from).collect::<Vec<_>>();
                narrowed_scope(&[], &workspaces).map_err(|error| error.to_string())
            },
        )?
    };
    Ok(AutoAcceptPolicy {
        enabled: true,
        scope,
    })
}

fn narrowed_scope(
    harnesses: &[HarnessKind],
    workspaces: &[PathBuf],
) -> anyhow::Result<AutoAcceptScope> {
    if !harnesses.is_empty() && !workspaces.is_empty() {
        bail!("local-auto-accept narrows by harness kind or by working directory, not both");
    }
    if harnesses.len() > MAX_SCOPE_VALUES || workspaces.len() > MAX_SCOPE_VALUES {
        bail!("local-auto-accept lists at most {MAX_SCOPE_VALUES} values");
    }
    if !harnesses.is_empty() {
        return Ok(AutoAcceptScope::Harnesses(
            harnesses.iter().copied().collect(),
        ));
    }
    if workspaces.is_empty() {
        bail!("local-auto-accept narrowing needs at least one value");
    }
    workspaces
        .iter()
        .map(|path| workspace_key(path))
        .collect::<anyhow::Result<BTreeSet<_>>>()
        .map(AutoAcceptScope::Workspaces)
}

/// Spells a working directory the way an adapter reports its own: absolute, with `.`
/// and `..` removed lexically and links left unresolved, as Node's `path.resolve` does.
fn workspace_key(path: &Path) -> anyhow::Result<WorkspaceKey> {
    let absolute = std::path::absolute(path)
        .with_context(|| format!("resolving working directory {}", path.display()))?;
    let mut normalized = PathBuf::new();
    for component in absolute.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                normalized.pop();
            }
            other => normalized.push(other),
        }
    }
    let mut text = normalized
        .to_str()
        .ok_or_else(|| anyhow::anyhow!("working directory is not valid Unicode"))?
        .to_owned();
    if cfg!(windows) && text.as_bytes().get(1) == Some(&b':') {
        text[..1].make_ascii_uppercase();
    }
    WorkspaceKey::new(&text).map_err(|_| anyhow::anyhow!("working directory is invalid"))
}

fn read_recorded(path: &Path) -> anyhow::Result<Option<DiscoverySettings>> {
    let bytes = match std::fs::read(path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => {
            return Err(error).with_context(|| format!("reading {}", path.display()));
        }
    };
    if bytes.len() as u64 > MAX_SETTINGS_BYTES {
        return Ok(None);
    }
    Ok(DiscoverySettings::parse(&bytes))
}

fn write(path: &Path, settings: &DiscoverySettings) -> anyhow::Result<()> {
    let bytes = settings
        .encode()
        .ok_or_else(|| anyhow::anyhow!("local discovery settings cannot be recorded"))?;
    let parent = path
        .parent()
        .ok_or_else(|| anyhow::anyhow!("local discovery settings path has no parent"))?;
    let mut temporary = tempfile::NamedTempFile::new_in(parent)
        .with_context(|| format!("creating temporary settings in {}", parent.display()))?;
    temporary
        .write_all(&bytes)
        .context("writing local discovery settings")?;
    temporary
        .as_file()
        .sync_all()
        .context("syncing local discovery settings")?;
    temporary
        .persist(path)
        .map_err(|error| error.error)
        .with_context(|| format!("persisting {}", path.display()))?;
    Ok(())
}

fn choose<T>(
    input: &mut dyn BufRead,
    output: &mut dyn Write,
    prompt: &str,
    parse: impl Fn(&str) -> Result<T, String>,
) -> anyhow::Result<T> {
    choose_raw(input, output, prompt, |answer| {
        parse(&answer.trim().to_ascii_lowercase())
    })
}

/// Asks until an answer parses; an ended input stops setup rather than choosing.
fn choose_raw<T>(
    input: &mut dyn BufRead,
    output: &mut dyn Write,
    prompt: &str,
    parse: impl Fn(&str) -> Result<T, String>,
) -> anyhow::Result<T> {
    loop {
        write!(output, "{prompt}")?;
        output.flush()?;
        let mut line = String::new();
        if input.read_line(&mut line).context("reading setup answer")? == 0 {
            bail!("setup input ended before an answer");
        }
        match parse(line.trim()) {
            Ok(value) => return Ok(value),
            Err(message) => writeln!(output, "{message}")?,
        }
    }
}

fn split_list(value: &str) -> impl Iterator<Item = &str> {
    value
        .split(',')
        .map(str::trim)
        .filter(|part| !part.is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(
        choices: &DiscoveryChoices,
        age: InstallationAge,
        answers: Option<&str>,
        root: &Path,
    ) -> anyhow::Result<Option<DiscoverySettings>> {
        let policy = AuthorizationPolicy::account_trusted();
        match answers {
            Some(answers) => {
                let mut input = answers.as_bytes();
                let mut output = Vec::new();
                configure(root, &policy, choices, age, Some((&mut input, &mut output)))
            }
            None => configure(root, &policy, choices, age, None),
        }
    }

    fn recorded(root: &Path) -> Option<DiscoverySettings> {
        read_recorded(&root.join(SETTINGS_FILE_NAME)).unwrap()
    }

    fn on_for_all() -> DiscoverySettings {
        DiscoverySettings {
            enabled: true,
            auto_accept: AutoAcceptPolicy::default(),
        }
    }

    #[test]
    fn a_new_installation_without_a_terminal_gets_the_defaults() {
        let root = tempfile::tempdir().unwrap();
        let settings = run(
            &DiscoveryChoices::default(),
            InstallationAge::New,
            None,
            root.path(),
        );
        assert_eq!(settings.unwrap(), Some(on_for_all()));
        assert_eq!(recorded(root.path()), Some(on_for_all()));
    }

    #[test]
    fn an_existing_installation_stays_off_until_setup_runs() {
        let root = tempfile::tempdir().unwrap();
        let settings = run(
            &DiscoveryChoices::default(),
            InstallationAge::Existing,
            None,
            root.path(),
        );
        assert_eq!(settings.unwrap(), None);
        assert_eq!(recorded(root.path()), None);

        let enabled = DiscoveryChoices {
            local_discovery: Some(true),
            ..DiscoveryChoices::default()
        };
        run(&enabled, InstallationAge::Existing, None, root.path()).unwrap();
        assert_eq!(recorded(root.path()), Some(on_for_all()));
    }

    #[test]
    fn rerunning_without_flags_keeps_the_recorded_choice() {
        let root = tempfile::tempdir().unwrap();
        let off = DiscoveryChoices {
            local_discovery: Some(false),
            ..DiscoveryChoices::default()
        };
        run(&off, InstallationAge::New, None, root.path()).unwrap();
        run(
            &DiscoveryChoices::default(),
            InstallationAge::Existing,
            None,
            root.path(),
        )
        .unwrap();
        assert!(!recorded(root.path()).unwrap().enabled);
    }

    #[test]
    fn skipping_the_prompts_keeps_both_defaults() {
        let root = tempfile::tempdir().unwrap();
        let settings = run(
            &DiscoveryChoices::default(),
            InstallationAge::New,
            Some("\n\n"),
            root.path(),
        );
        assert_eq!(settings.unwrap(), Some(on_for_all()));
    }

    #[test]
    fn an_existing_installation_defaults_the_prompt_to_off() {
        let root = tempfile::tempdir().unwrap();
        let settings = run(
            &DiscoveryChoices::default(),
            InstallationAge::Existing,
            Some("\n"),
            root.path(),
        )
        .unwrap()
        .unwrap();
        assert!(!settings.enabled);
    }

    #[test]
    fn a_terminal_rerun_keeps_a_recorded_narrow_scope() {
        let root = tempfile::tempdir().unwrap();
        let narrowed = DiscoveryChoices {
            harnesses: vec![HarnessKind::Codex],
            ..DiscoveryChoices::default()
        };
        let recorded = run(&narrowed, InstallationAge::New, None, root.path())
            .unwrap()
            .unwrap();
        let rerun = run(
            &DiscoveryChoices::default(),
            InstallationAge::Existing,
            Some("\n\n"),
            root.path(),
        )
        .unwrap()
        .unwrap();
        assert_eq!(rerun, recorded);
        assert_eq!(
            rerun.auto_accept.scope,
            AutoAcceptScope::Harnesses([HarnessKind::Codex].into())
        );
    }

    #[test]
    fn an_invalid_answer_asks_again_and_ended_input_stops() {
        let root = tempfile::tempdir().unwrap();
        let settings = run(
            &DiscoveryChoices::default(),
            InstallationAge::New,
            Some("maybe\ny\nsometimes\n\n"),
            root.path(),
        );
        assert_eq!(settings.unwrap(), Some(on_for_all()));
        for answers in ["", "y\n", "\nnarrow\n3\n", "\nnarrow\n1\ngeneric\n"] {
            let fresh = tempfile::tempdir().unwrap();
            assert!(
                run(
                    &DiscoveryChoices::default(),
                    InstallationAge::New,
                    Some(answers),
                    fresh.path()
                )
                .is_err(),
                "{answers:?}"
            );
            assert_eq!(recorded(fresh.path()), None);
        }
    }

    #[test]
    fn guided_setup_narrows_auto_accept() {
        let root = tempfile::tempdir().unwrap();
        let by_harness = run(
            &DiscoveryChoices::default(),
            InstallationAge::New,
            Some("y\nnarrow\n1\nclaude-code, copilot\n"),
            root.path(),
        )
        .unwrap()
        .unwrap();
        assert_eq!(
            by_harness.auto_accept.scope,
            AutoAcceptScope::Harnesses([HarnessKind::ClaudeCode, HarnessKind::Copilot].into())
        );
        let other = tempfile::tempdir().unwrap();
        let workspace = other.path().join("api");
        let by_workspace = run(
            &DiscoveryChoices::default(),
            InstallationAge::New,
            Some(&format!("\nnarrow\n2\n{}\n", workspace.display())),
            other.path(),
        )
        .unwrap()
        .unwrap();
        assert_eq!(
            by_workspace.auto_accept.scope,
            AutoAcceptScope::Workspaces([workspace_key(&workspace).unwrap()].into())
        );
    }

    #[cfg(unix)]
    #[test]
    fn workspace_keys_match_node_path_resolve() {
        for (input, expected) in [
            ("/w/../api/", "/api"),
            ("/w/./api", "/w/api"),
            ("//w/api", "/w/api"),
            ("/..", "/"),
        ] {
            assert_eq!(
                workspace_key(Path::new(input)).unwrap(),
                WorkspaceKey::new(expected).unwrap(),
                "{input}"
            );
        }
    }

    #[cfg(windows)]
    #[test]
    fn workspace_keys_match_node_path_resolve() {
        for (input, expected) in [
            (r"c:\work\api\", r"C:\work\api"),
            (r"C:\work\..\api", r"C:\api"),
        ] {
            assert_eq!(
                workspace_key(Path::new(input)).unwrap(),
                WorkspaceKey::new(expected).unwrap(),
                "{input}"
            );
        }
    }

    #[test]
    fn contradictory_flags_fail_before_installation() {
        let policy = AuthorizationPolicy::account_trusted();
        let off_with_scope = DiscoveryChoices {
            local_discovery: Some(false),
            local_auto_accept: Some(true),
            ..DiscoveryChoices::default()
        };
        assert!(validate(&policy, &off_with_scope).is_err());
        assert!(validate(&policy, &DiscoveryChoices::default()).is_ok());
    }

    #[test]
    fn declining_discovery_records_it_off_and_skips_auto_accept() {
        let root = tempfile::tempdir().unwrap();
        let settings = run(
            &DiscoveryChoices::default(),
            InstallationAge::New,
            Some("n\n"),
            root.path(),
        )
        .unwrap()
        .unwrap();
        assert!(!settings.enabled);
        assert_eq!(recorded(root.path()), Some(settings));
    }

    #[test]
    fn flags_choose_and_narrow_without_prompts() {
        let root = tempfile::tempdir().unwrap();
        let narrowed = DiscoveryChoices {
            harnesses: vec![HarnessKind::Codex],
            ..DiscoveryChoices::default()
        };
        let settings = run(&narrowed, InstallationAge::New, None, root.path())
            .unwrap()
            .unwrap();
        assert_eq!(
            settings.auto_accept,
            AutoAcceptPolicy {
                enabled: true,
                scope: AutoAcceptScope::Harnesses([HarnessKind::Codex].into()),
            }
        );
        let off = DiscoveryChoices {
            local_auto_accept: Some(false),
            ..DiscoveryChoices::default()
        };
        let settings = run(&off, InstallationAge::Existing, Some(""), root.path())
            .unwrap()
            .unwrap();
        assert!(settings.enabled && !settings.auto_accept.enabled);
        let both = DiscoveryChoices {
            harnesses: vec![HarnessKind::Codex],
            workspaces: vec![root.path().to_path_buf()],
            ..DiscoveryChoices::default()
        };
        assert!(run(&both, InstallationAge::New, None, root.path()).is_err());
    }

    #[test]
    fn stronger_policies_never_record_discovery() {
        let root = tempfile::tempdir().unwrap();
        let policy = AuthorizationPolicy::new(
            KonclaveLocalServiceTransport::AuthorizationPolicyVersion::new(1).unwrap(),
            vec![AuthorizationEvidenceSet::new([AuthorizationEvidenceKind::UserPresence]).unwrap()],
        )
        .unwrap();
        assert_eq!(
            configure(
                root.path(),
                &policy,
                &DiscoveryChoices::default(),
                InstallationAge::New,
                None
            )
            .unwrap(),
            None
        );
        assert_eq!(recorded(root.path()), None);
        let enabled = DiscoveryChoices {
            local_discovery: Some(true),
            ..DiscoveryChoices::default()
        };
        assert!(configure(root.path(), &policy, &enabled, InstallationAge::New, None).is_err());
    }
}
