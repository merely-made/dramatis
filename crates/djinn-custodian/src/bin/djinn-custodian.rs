// Copyright 2026 Mark Alan Boykin
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
// SPDX-License-Identifier: MPL-2.0

//! The custodian process. The service manager starts it with a fixed
//! configuration path and hands it its listening socket (systemd on Linux,
//! launchd on macOS) or it creates its named pipe (Windows SCM). It reads
//! the configuration, holds the vault locked, applies this OS's confinement
//! and only then accepts a connection. `--socket` binds a path itself and
//! is refused outside development mode.
//!
//!   djinn-custodian --config PATH [--socket PATH]
//!   djinn-custodian init  --config PATH      (passphrase twice on stdin)
//!   djinn-custodian adopt --config PATH [--from VAULT-DIR] [--data-from DATA-ROOT] [--passphrase stdin]
//!       --from: a passphrase vault (its passphrase on stdin) or an OS-rooted
//!       Windows vault (the new passphrase twice, run as the owner);
//!       --data-from: the wallet and credential catalog; raw legacy secrets
//!       need an OS store or `--passphrase stdin` (a new padlock passphrase,
//!       twice, after any vault passphrase)
//!   djinn-custodian envelope-check --config PATH   (macOS: the Keychain envelope's round trip)
//!   djinn-custodian wallet-files --data-root DIR   (the wallet's files, NUL-separated)
//!   djinn-custodian wallet-root --config PATH --action ACTION [--kid KID]
//!       [--with os|passphrase] [--passphrase stdin]   (the wallet's padlock:
//!       slots, create, migrate, seal-legacy, add-passphrase, add-os,
//!       change-passphrase, remove;
//!       passphrases on stdin; the padlock's passphrase is not the vault's)
//!   djinn-custodian consent --client PATH   (the logon helper that puts
//!       petitions to the owner: Windows Hello, or on macOS LocalAuthentication;
//!       on macOS PATH may be the installed clients directory, whose file for
//!       this user's uid is read)

use std::io::BufRead;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use djinn_custodian::adoption::{self, VaultKind};
use djinn_custodian::consent::Mechanism;
use djinn_custodian::core::Core;
use djinn_custodian::driver::Service;
use djinn_custodian::platform::{self, Confinement};
use djinn_custodian::policy::{Config, ConsentMode};
use zeroize::Zeroizing;

fn main() {
    if let Err(error) = run() {
        eprintln!("djinn-custodian: {error}");
        std::process::exit(2);
    }
}

struct Args {
    command: String,
    config: Option<PathBuf>,
    client: Option<PathBuf>,
    socket: Option<PathBuf>,
    from: Option<PathBuf>,
    data_from: Option<PathBuf>,
    action: Option<String>,
    kid: Option<String>,
    with: Option<String>,
    passphrase: Option<String>,
}

impl Args {
    fn config(&self) -> Result<&Path, String> {
        self.config.as_deref().ok_or_else(|| "--config is required".to_string())
    }
}

fn parse() -> Result<Args, String> {
    let mut raw = std::env::args().skip(1).peekable();
    let command = match raw.peek().map(String::as_str) {
        Some("init") | Some("adopt") | Some("consent") | Some("remote-init") | Some("remote-check") | Some("validate-config") | Some("envelope-check") | Some("wallet-root") => raw.next().expect("peeked"),
        _ => "serve".to_string(),
    };
    let (mut config, mut client, mut socket, mut from, mut data_from) = (None, None, None, None, None);
    let (mut action, mut kid, mut with, mut passphrase) = (None, None, None, None);
    while let Some(flag) = raw.next() {
        let value = raw.next().ok_or_else(|| format!("{flag} needs a value"))?;
        match flag.as_str() {
            "--config" => config = Some(PathBuf::from(value)),
            "--client" => client = Some(PathBuf::from(value)),
            "--socket" => socket = Some(PathBuf::from(value)),
            "--from" => from = Some(PathBuf::from(value)),
            "--data-from" => data_from = Some(PathBuf::from(value)),
            "--action" => action = Some(value),
            "--kid" => kid = Some(value),
            "--with" => with = Some(value),
            "--passphrase" => passphrase = Some(value),
            other => return Err(format!("unknown argument {other}")),
        }
    }
    for (flag, path) in [("--config", &config), ("--client", &client)] {
        if path.as_ref().is_some_and(|path| !path.is_absolute()) {
            return Err(format!("{flag} must be absolute"));
        }
    }
    Ok(Args {
        command,
        config,
        client,
        socket,
        from,
        data_from,
        action,
        kid,
        with,
        passphrase,
    })
}

fn run() -> Result<(), String> {
    if std::env::args().nth(1).as_deref() == Some("wallet-files") {
        return wallet_files();
    }
    let args = parse()?;
    if args.command == "consent" {
        return consent(args.client.as_deref().ok_or("consent needs --client")?);
    }
    let path = args.config()?;
    let bytes = std::fs::read(path).map_err(|e| format!("read {}: {e}", path.display()))?;
    let config = Config::parse(&bytes).map_err(|e| e.to_string())?;
    // A macOS custodian keeps the wallet's sealing root in its Keychain
    // envelope; every command that can open the wallet installs it first.
    #[cfg(target_os = "macos")]
    if matches!(args.command.as_str(), "serve" | "init" | "adopt" | "remote-init" | "remote-check" | "wallet-root") {
        platform::macos::envelope::install(&config, path)?;
    }
    #[cfg(not(target_os = "macos"))]
    if config.envelope.is_some() {
        return Err("the Keychain envelope exists only on macOS".into());
    }
    match args.command.as_str() {
        "validate-config" => Ok(()),
        "envelope-check" => envelope_check(&config, path),
        "remote-check" => djinn_custodian::remote_approval::storage::EnrollmentStore::open(
            &config.vault.directory,
            config.remote_approval.as_ref().ok_or("remote approval is not configured")?,
        ).map(drop).map_err(|e| e.to_string()),
        "remote-init" => djinn_custodian::remote_approval::storage::EnrollmentStore::initialize(
            &config.vault.directory,
            config.remote_approval.as_ref().ok_or("remote approval is not configured")?,
        ).map_err(|e| e.to_string()),
        "init" => init(&config),
        "adopt" => adopt(&config, args.from.as_deref(), args.data_from.as_deref(), args.passphrase.as_deref()),
        "wallet-root" => wallet_root(&config, &args),
        _ => serve(config, &args),
    }
}

/// The macOS Keychain envelope's round trip on this host (receiving step).
#[cfg(target_os = "macos")]
fn envelope_check(config: &Config, path: &Path) -> Result<(), String> {
    println!("envelope: {}", platform::macos::envelope::self_test(config, path)?);
    Ok(())
}

#[cfg(not(target_os = "macos"))]
fn envelope_check(_: &Config, _: &Path) -> Result<(), String> {
    Err("the Keychain envelope exists only on macOS".into())
}

fn serve(config: Config, args: &Args) -> Result<(), String> {
    #[cfg(windows)]
    platform::windows::stderr_to_event_log()?;
    let development = config.development;
    if args.socket.is_some() && !development {
        return Err("--socket is for development; a protected custodian takes its listener from the service manager".into());
    }
    let plan = Confinement {
        state: config.vault.directory.clone(),
        data_root: config.vault.data_root.clone(),
        config: args.config()?.to_path_buf(),
        required: !development,
        envelope: config.envelope.is_some(),
    };
    let consent = config.consent;
    let core = Core::start(config.clone()).map_err(|r| format!("start: {r}"))?;
    let (listener, agent) = listeners(&config, args)?;
    let mechanism = mechanism(consent)?;
    // Every thread starts after confinement: Landlock and seccomp bind the
    // calling thread and its descendants only.
    let applied = platform::confine(&plan)?;
    for note in &applied.notes {
        eprintln!("djinn-custodian: {note}");
    }
    eprintln!("djinn-custodian: serving instance {} (locked)", core.instance());
    let service = Service::new(core, mechanism);
    #[cfg(unix)]
    if let Some(agent) = agent {
        djinn_custodian::agent::spawn(service.clone(), agent, config.owner.unix_uid).map_err(|e| format!("agent: {e}"))?;
        eprintln!("djinn-custodian: serving the SSH agent");
    }
    #[cfg(windows)]
    {
        let owner = config.owner.windows_sid.clone().ok_or("owner.windows_sid is required on Windows")?;
        djinn_custodian::agent_pipe::spawn(service.clone(), agent, owner).map_err(|e| format!("agent: {e}"))?;
        eprintln!("djinn-custodian: serving the SSH agent");
    }
    #[cfg(windows)]
    {
        let stopping = service.clone();
        let serving = service.clone();
        return platform::windows::run_service(
            Box::new(move |_| {
                if let Err(error) = serving.serve(&*listener) {
                    eprintln!("djinn-custodian: the custody listener failed: {error}");
                }
            }),
            Box::new(move || stopping.lock_now()),
        );
    }
    #[cfg(not(windows))]
    service.serve(&*listener).map_err(|e| format!("serve: {e}"))
}

#[cfg(unix)]
type AgentListener = std::os::unix::net::UnixListener;
/// The agent's pipe name.
#[cfg(windows)]
type AgentListener = String;

#[cfg(unix)]
type AgentEndpoint = Option<AgentListener>;
#[cfg(windows)]
type AgentEndpoint = AgentListener;

/// The custody listener and the SSH agent's: where configured on Unix, always
/// on Windows.
fn listeners(config: &Config, args: &Args) -> Result<(Box<dyn custody_wire::transport::Listener>, AgentEndpoint), String> {
    #[cfg(unix)]
    {
        use custody_wire::transport::UnixSocketListener;
        // Signed principals are identified by code signature where the OS
        // can say so (macOS); elsewhere they never match.
        let signed = config.signed_identities();
        if let Some(path) = &args.socket {
            let custody = UnixSocketListener::bind(path).map_err(|e| format!("bind {}: {e}", path.display()))?;
            let agent = match &config.vault.agent_endpoint {
                Some(endpoint) => Some(bind_agent(std::path::Path::new(endpoint))?),
                None => None,
            };
            return Ok((Box::new(custody.with_signed(signed)), agent));
        }
        #[cfg(target_os = "linux")]
        {
            let mut named = UnixSocketListener::systemd_named().map_err(|e| e.to_string())?;
            if let Some(index) = named.iter().position(|(name, _)| name == "custody" || name.is_empty()) {
                let (_, custody) = named.remove(index);
                let agent = named.into_iter().find(|(name, _)| name == "agent").map(|(_, l)| l);
                return Ok((Box::new(UnixSocketListener::from_listener(custody)), agent));
            }
        }
        #[cfg(target_os = "macos")]
        if let Some(custody) = platform::macos::launchd_listener("custody").map_err(|e| e.to_string())? {
            let agent = platform::macos::launchd_listener("agent").map_err(|e| e.to_string())?;
            return Ok((Box::new(UnixSocketListener::from_listener(custody).with_signed(signed)), agent));
        }
        Err("no listening socket from the service manager".into())
    }
    #[cfg(windows)]
    {
        let _ = args;
        let owner = config.owner.windows_sid.as_deref().ok_or("owner.windows_sid is required on Windows")?;
        let name = format!(r"\\.\pipe\djinn-custodian-{owner}");
        let agent = config.vault.agent_endpoint.clone().unwrap_or_else(|| djinn_custodian::agent_pipe::default_endpoint(owner));
        // The owner's clients identify this service by opening its process.
        custody_wire::transport::admit_identification(&[owner.to_string()]).map_err(|e| format!("admit the owner: {e}"))?;
        Ok((Box::new(custody_wire::transport::NamedPipeListener::new(&name, owner)), agent))
    }
}

/// Bind the agent socket at 0600 (development; a protected custodian takes
/// it from the service manager).
#[cfg(unix)]
fn bind_agent(path: &std::path::Path) -> Result<std::os::unix::net::UnixListener, String> {
    use std::os::unix::fs::PermissionsExt;
    if std::fs::symlink_metadata(path).is_ok() && std::os::unix::net::UnixStream::connect(path).is_err() {
        let _ = std::fs::remove_file(path);
    }
    let listener = std::os::unix::net::UnixListener::bind(path).map_err(|e| format!("bind {}: {e}", path.display()))?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).map_err(|e| e.to_string())?;
    Ok(listener)
}

fn mechanism(consent: ConsentMode) -> Result<Option<Arc<dyn Mechanism>>, String> {
    match consent {
        ConsentMode::Polkit => {
            #[cfg(target_os = "linux")]
            return Ok(Some(Arc::new(platform::linux::PolkitHelper::fork(djinn_custodian::consent::Polkit::installed())?)));
            #[cfg(not(target_os = "linux"))]
            Err("polkit consent exists only on Linux".into())
        },
        ConsentMode::Channel | ConsentMode::Deny => Ok(None),
    }
}

fn passphrase(stdin: &mut impl BufRead) -> Result<Zeroizing<String>, String> {
    let mut line = Zeroizing::new(String::new());
    stdin.read_line(&mut line).map_err(|e| e.to_string())?;
    let keep = line.trim_end_matches(['\r', '\n']).len();
    line.truncate(keep);
    if line.is_empty() {
        return Err("an empty passphrase is not accepted".into());
    }
    Ok(line)
}

/// Create a new vault in the custodian's state directory. Refused if any
/// vault is already there: an existing identity is never replaced.
fn init(config: &Config) -> Result<(), String> {
    use castellan::custody::bootstrap::{self, PASSPHRASE_VAULT_FILE, Unlock};
    let directory = &config.vault.directory;
    if directory.join(PASSPHRASE_VAULT_FILE).exists() {
        return Err("a vault already exists here".into());
    }
    let mut stdin = std::io::stdin().lock();
    let first = passphrase(&mut stdin)?;
    let second = passphrase(&mut stdin)?;
    if first.as_bytes() != second.as_bytes() {
        return Err("the two passphrases did not match".into());
    }
    let opened = bootstrap::open_storage(directory, Unlock::passphrase(first.as_bytes().to_vec())).map_err(|e| e.to_string())?;
    let id = personae::ProfileId(config.vault.profile.clone().unwrap_or_else(|| "default".into()));
    let (profile, created) = bootstrap::load_or_create_profile(&*opened.storage, &id).map_err(|e| e.to_string())?;
    if !created {
        return Err("the new vault already held that profile".into());
    }
    println!("created profile {} with master {}", id.0, hex(&profile.master.public_key().to_bytes()));
    // Its wallet persona record, in the wallet beside the vault (D22, D24).
    let wallet = personae::wallet_dir(directory);
    if let Err(error) = castellan::custody::wallet::ensure_profile_record(&wallet, &profile.master.public_key()) {
        eprintln!("djinn-custodian: the wallet persona record was not made ({error}); it is made at the next unlock");
    }
    Ok(())
}

/// Adopt Djinn's existing vault, its wallet and credential catalog, or both.
/// The vault goes first: with `--from` it must open before any wallet moves.
fn adopt(config: &Config, from: Option<&Path>, data_from: Option<&Path>, passphrase: Option<&str>) -> Result<(), String> {
    if from.is_none() && data_from.is_none() {
        return Err("adopt needs --from, --data-from or both".into());
    }
    if let Some(from) = from {
        adopt_vault(config, from)?;
    }
    match data_from {
        Some(data_from) => adopt_data(config, data_from, passphrase),
        None => Ok(()),
    }
}

/// Carry Djinn's wallet into the wallet beside the vault and its credential
/// catalog into the data root (D24, D26), and remove the copies in
/// `data_from`. Raw legacy secrets are sealed
/// on the way, under the OS store or envelope, or with `--passphrase stdin`
/// under a new passphrase padlock; with neither the adoption is refused and
/// nothing changes ("The wallet is never left adopted but unusable").
fn adopt_data(config: &Config, data_from: &Path, passphrase: Option<&str>) -> Result<(), String> {
    use djinn_custodian::wallet::root_admin::new_passphrase;
    let data_root = config.vault.data_root.as_deref().ok_or("the configuration names no vault.data_root")?;
    let wallet = personae::wallet_dir(&config.vault.directory);
    let phrase = match passphrase {
        None => None,
        Some("stdin") => Some(new_passphrase(&mut std::io::stdin().lock())?),
        Some(other) => return Err(format!("--passphrase takes only stdin, not {other}")),
    };
    let adopted = djinn_custodian::wallet::adopt_split(data_from, &wallet, data_root, phrase.as_deref().map(String::as_str))?;
    println!("adopted {} wallet and credential files from {} into {} and {}", adopted.files.len(), data_from.display(), wallet.display(), data_root.display());
    if adopted.left.is_empty() {
        return Ok(());
    }
    for (file, why) in &adopted.left {
        eprintln!("djinn-custodian: could not remove {}: {why}", data_from.join(file).display());
    }
    Err(format!("the wallet is adopted, but {} copies remain in {}; remove them as their owner", adopted.left.len(), data_from.display()))
}

/// The owner's acts on the wallet's padlock, over the wallet beside the vault.
fn wallet_root(config: &Config, args: &Args) -> Result<(), String> {
    use djinn_custodian::wallet::root_admin::{Request, run};
    let wallet = personae::wallet_dir(&config.vault.directory);
    let data_root = wallet.as_path();
    let request = Request {
        action: args.action.as_deref().ok_or("wallet-root needs --action")?,
        kid: args.kid.as_deref(),
        with: args.with.as_deref(),
        passphrase: args.passphrase.as_deref(),
    };
    run(data_root, &request, &mut std::io::stdin().lock(), &mut std::io::stdout().lock())
}

/// The wallet's and catalog's files under a data root, relative and
/// NUL-separated, for an installer to stage and later remove as the owner.
fn wallet_files() -> Result<(), String> {
    use std::io::Write;
    let mut args = std::env::args().skip(2);
    let root = match (args.next().as_deref(), args.next(), args.next()) {
        (Some("--data-root"), Some(root), None) => PathBuf::from(root),
        _ => return Err("usage: djinn-custodian wallet-files --data-root DIR".into()),
    };
    let mut out = std::io::stdout().lock();
    for file in djinn_custodian::wallet::wallet_files(&root).map_err(|e| e.to_string())? {
        out.write_all(file.to_string_lossy().as_bytes()).and_then(|()| out.write_all(&[0])).map_err(|e| e.to_string())?;
    }
    Ok(())
}

/// Bring Djinn's existing vault into the state directory, then prove the
/// copy opens to the same identity. The source is left in place for the
/// owner to retire; nothing is migrated in place. A passphrase vault is
/// copied as the file it is. Djinn's OS-rooted Windows vault opens only for
/// its owner's own logon, so it is read here, as the owner, and written as a
/// new passphrase vault.
fn adopt_vault(config: &Config, from: &Path) -> Result<(), String> {
    use castellan::custody::bootstrap::PASSPHRASE_VAULT_FILE;
    let directory = &config.vault.directory;
    if directory.join(PASSPHRASE_VAULT_FILE).exists() {
        return Err("a vault already exists in the custodian's state directory".into());
    }
    let (phrase, source_master) = match adoption::kind(from)? {
        VaultKind::Passphrase => adopt_passphrase_file(directory, from)?,
        VaultKind::OsRooted => adopt_os_rooted(config, directory, from)?,
    };
    let mut adopted = djinn_custodian::host::HostCustody::locked(directory, config.vault.profile.as_deref(), None).map_err(|r| r.to_string())?;
    adopted.unlock(phrase.as_bytes()).map_err(|r| format!("open the copy: {r}"))?;
    if Some(source_master.1) != adopted.master_public_key() || Some(source_master.0.as_str()) != adopted.profile() {
        adopted.lock();
        let _ = std::fs::remove_file(directory.join(PASSPHRASE_VAULT_FILE));
        return Err("the copy did not open to the same identity; it was removed".into());
    }
    adopted.lock();
    println!(
        "adopted profile {} with master {}; retire {} once Djinn uses the custodian",
        adopted.profile().unwrap_or_default(),
        hex(&adopted.master_public_key().unwrap_or_default()),
        from.display()
    );
    Ok(())
}

/// The passphrase and the source's profile and master, after copying
/// `vault.json` and the roster choice beside it.
fn adopt_passphrase_file(directory: &Path, from: &Path) -> Result<(Zeroizing<String>, (String, [u8; 32])), String> {
    use castellan::custody::bootstrap::PASSPHRASE_VAULT_FILE;
    use castellan::custody::roster::choice_path;
    let source = from.join(PASSPHRASE_VAULT_FILE);
    std::fs::create_dir_all(directory).map_err(|e| e.to_string())?;
    let staged = directory.join(format!("{PASSPHRASE_VAULT_FILE}.adopting"));
    std::fs::copy(&source, &staged).map_err(|e| e.to_string())?;
    std::fs::File::open(&staged).and_then(|f| f.sync_all()).map_err(|e| e.to_string())?;
    if choice_path(from).is_file() {
        std::fs::copy(choice_path(from), choice_path(directory)).map_err(|e| e.to_string())?;
    }
    std::fs::rename(&staged, directory.join(PASSPHRASE_VAULT_FILE)).map_err(|e| e.to_string())?;
    let phrase = passphrase(&mut std::io::stdin().lock())?;
    // The source is only read: no lock marker is written or cleared there.
    use castellan::custody::bootstrap::{self, Unlock};
    use personae::IdentityProvider;
    let opened = bootstrap::open_storage(from, Unlock::passphrase(phrase.as_bytes().to_vec())).map_err(|e| format!("open the source: {e}"))?;
    let id = castellan::custody::roster::resolve_profile(&*opened.storage, from).map_err(|e| e.to_string())?;
    let vault = castellan::custody::IdentityVault::open(opened.storage, &id).map_err(|e| e.to_string())?;
    Ok((phrase, (id.0.clone(), vault.master_public_key().to_bytes())))
}

/// Only the owner's own logon opens an OS-rooted vault, so this refuses any
/// other account, then writes a new passphrase vault from it.
fn adopt_os_rooted(config: &Config, directory: &Path, from: &Path) -> Result<(Zeroizing<String>, (String, [u8; 32])), String> {
    require_owner(config)?;
    let first = passphrase(&mut std::io::stdin().lock())?;
    let second = passphrase(&mut std::io::stdin().lock())?;
    if first.as_bytes() != second.as_bytes() {
        return Err("the two passphrases did not match".into());
    }
    let source = adoption::open_os_rooted(from)?;
    let id = castellan::custody::roster::resolve_profile(&source, from).map_err(|e| e.to_string())?;
    let master = {
        use castellan::custody::IdentityStorage;
        source.load_profile(&id).map_err(|e| format!("read profile {}: {e}", id.0))?.master.public_key().to_bytes()
    };
    adoption::into_passphrase_vault(&source, from, directory, first.as_bytes())?;
    Ok((first, (id.0.clone(), master)))
}

#[cfg(windows)]
fn require_owner(config: &Config) -> Result<(), String> {
    let owner = config.owner.windows_sid.as_deref().ok_or("owner.windows_sid is required on Windows")?;
    let current = custody_wire::peer::current_user_sid().map_err(|e| e.to_string())?;
    if current != owner {
        return Err(format!("run adopt as the owner ({owner}); this user is {current}"));
    }
    Ok(())
}

#[cfg(not(windows))]
fn require_owner(_: &Config) -> Result<(), String> {
    Err("an OS-rooted Djinn vault can be adopted only on Windows, as its owner".into())
}

/// The Windows logon helper: put each petition to the owner through
/// Windows Hello until the process is ended.
#[cfg(windows)]
fn consent(client_file: &Path) -> Result<(), String> {
    use custody_wire::Client;
    use custody_wire::transport::NamedPipeConnector;
    use djinn_custodian::helper::{self, ClientFile, Retry};
    use djinn_custodian::platform::hello::Hello;
    detach_own_console();
    let file = ClientFile::read(client_file)?;
    let hello = Hello::new()?;
    let connector = NamedPipeConnector::new(&file.endpoint);
    let stop = std::sync::atomic::AtomicBool::new(false);
    helper::run(&|| Client::open(&connector, &file.server), &hello, &stop, Retry::default(), &|text| eprintln!("djinn-custodian consent: {text}"));
    Ok(())
}

/// The logon task starts this console program with a console of its own,
/// which would sit open for the whole session; one started from a shell
/// keeps the shell's console and its messages.
#[cfg(windows)]
fn detach_own_console() {
    use windows_sys::Win32::System::Console::{FreeConsole, GetConsoleProcessList};
    let mut attached = [0u32; 2];
    // SAFETY: a buffer of the length passed; FreeConsole takes nothing.
    unsafe {
        if GetConsoleProcessList(attached.as_mut_ptr(), 2) == 1 {
            FreeConsole();
        }
    }
}

/// The macOS consent helper: the owner's LaunchAgent, signed as
/// `com.merely.djinn.custodian.consent`. A directory names the installed
/// clients directory, whose file for this uid is read; a session of another
/// user, which has none, ends quietly and successfully.
#[cfg(target_os = "macos")]
fn consent(client: &Path) -> Result<(), String> {
    use custody_wire::Client;
    use custody_wire::transport::UnixSocketConnector;
    use djinn_custodian::helper::{self, ClientFile, Retry};
    use djinn_custodian::platform::macos::Presence;
    let file = if client.is_dir() {
        // SAFETY: getuid takes nothing and cannot fail.
        let own = client.join(format!("{}.json", unsafe { libc::getuid() }));
        if !own.is_file() {
            eprintln!("djinn-custodian consent: no custodian is installed for this user");
            return Ok(());
        }
        own
    } else {
        client.to_path_buf()
    };
    let file = ClientFile::read(&file)?;
    if !djinn_custodian::platform::macos::consent::available() {
        // Every petition would be refused; say so once, and keep serving so a later login works.
        eprintln!("djinn-custodian consent: the OS cannot authenticate this session's owner now; petitions will be refused");
    }
    let connector = UnixSocketConnector::new(&file.endpoint).with_signed(file.server.signed.clone());
    let stop = std::sync::atomic::AtomicBool::new(false);
    helper::run(&|| Client::open(&connector, &file.server), &Presence::default(), &stop, Retry::default(), &|text| eprintln!("djinn-custodian consent: {text}"));
    Ok(())
}

#[cfg(not(any(windows, target_os = "macos")))]
fn consent(_: &Path) -> Result<(), String> {
    Err("the consent helper is the Windows and macOS logon helper; this platform's consent is polkit".into())
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
