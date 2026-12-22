//! Startup filesystem sandbox.

//! Confines the process so it can only touch its own data directories, system
//! libraries, and the network. Everything else in the user's home — documents,
//! `~/.ssh`, other apps' data under `~/Library/Application Support` — becomes
//! unreadable.

//! Platforms:
//! - **macOS**: a hand-written Seatbelt profile applied via `sandbox-exec`,
//!   which re-execs the process inside a confined child (same pattern as Linux).
//!   We roll our own profile (rather than use `birdcage`) because a TUI needs
//!   `file-ioctl` on the terminal for raw mode and `user-preference-read` for
//!   CoreFoundation/Security — neither of which birdcage's profile can express.
//!   The base profile keeps `mach`/`ipc` open, so DNS (`mDNSResponder`) and TLS
//!   trust evaluation (`securityd`/`trustd`) keep working.
//! - **Linux**: Landlock (filesystem confinement) + seccomp-bpf (syscall
//!   denylist) applied in-place before starting the async runtime. Does not
//!   require unprivileged user namespaces, so it works out of the box on Ubuntu
//!   24.04+ (`apparmor_restrict_unprivileged_userns=1`) and inside containers.

//! Set `CHATTERBOX_NO_SANDBOX=1` to disable (e.g. to diagnose a denial via
//! `log show --last 2m --predicate 'sender == "Sandbox"' | grep deny`).

use std::path::PathBuf;

/// Env var to opt out of sandboxing entirely.
const DISABLE_VAR: &str = "CHATTERBOX_NO_SANDBOX";

/// Confine the current process to `allow_dirs` (read+write), system locations,
/// and the network. `allow_dirs` must already exist on disk.
///
/// On macOS this re-execs a sandboxed child and, on success, exits with the
/// child's status (so it does not return). On Linux this applies Landlock and
/// seccomp in-place and returns an optional `TempDir` guard (when a per-run
/// private temp dir had to be created outside `XDG_RUNTIME_DIR`) that the
/// caller must keep alive for the lifetime of the process. Linux requires
/// successful sandbox setup unless explicitly opted out. macOS setup errors and
/// unsupported platforms warn and continue unconfined.
pub fn install_and_reexec(allow_dirs: &[PathBuf], disabled: bool) -> Option<tempfile::TempDir> {
    if disabled || std::env::var_os(DISABLE_VAR).is_some() {
        eprintln!("chatterbox: sandbox explicitly disabled");
        return None;
    }

    #[cfg(target_os = "macos")]
    {
        macos::install(allow_dirs);
        None
    }

    #[cfg(target_os = "linux")]
    {
        linux::install(allow_dirs)
    }

    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        let _ = allow_dirs;
        eprintln!("chatterbox: sandboxing not supported on this platform; continuing unconfined");
        None
    }
}

#[cfg(target_os = "macos")]
mod macos {
    use std::fmt::Write as _;
    use std::path::PathBuf;

    /// Marks the already-sandboxed child so it doesn't re-exec again.
    const SANDBOX_MARKER: &str = "CHATTERBOX_SANDBOXED";

    pub fn install(allow_dirs: &[PathBuf]) {
        if std::env::var_os(SANDBOX_MARKER).is_some() {
            log::info!("macOS Seatbelt sandbox active");
            return; // we are the sandboxed child — run the app
        }
        match try_reexec(allow_dirs) {
            Ok(code) => std::process::exit(code),
            Err(e) => eprintln!(
                "chatterbox: WARNING — could not enable sandbox ({e}); running WITHOUT \
                 filesystem isolation. Set CHATTERBOX_NO_SANDBOX=1 to silence."
            ),
        }
    }

    fn try_reexec(allow_dirs: &[PathBuf]) -> anyhow::Result<i32> {
        use std::os::unix::fs::PermissionsExt;

        let exe = std::env::current_exe()?;

        // Isolate scratch space to a private 0700 subdir under macOS's per-user
        // temp dir rather than exposing all of $TMPDIR.
        let private_tmp = std::env::temp_dir().join("chatterbox");
        if std::fs::create_dir_all(&private_tmp).is_ok() {
            let _ = std::fs::set_permissions(&private_tmp, std::fs::Permissions::from_mode(0o700));
            std::env::set_var("TMPDIR", &private_tmp);
            std::env::set_var("SQLITE_TMPDIR", &private_tmp);
        }

        let profile = build_profile(allow_dirs, &private_tmp);

        // Mark the child so it doesn't re-exec again.
        std::env::set_var(SANDBOX_MARKER, "1");

        // Re-run ourselves under sandbox-exec with the same args; stdio is inherited
        // (keeps the TTY). sandbox-exec applies the Seatbelt profile to the child.
        let mut child = std::process::Command::new("sandbox-exec")
            .arg("-p")
            .arg(&profile)
            .arg(&exe)
            .args(std::env::args_os().skip(1))
            .spawn()?;

        // A sandboxed child is now running; never fall back to running the app in
        // this (now-unsandboxed) parent. Always exit with the child's status.
        let code = child.wait().ok().and_then(|s| s.code()).unwrap_or(1);
        Ok(code)
    }

    /// Build the Seatbelt (SBPL) profile string.
    fn build_profile(allow_dirs: &[PathBuf], private_tmp: &std::path::Path) -> String {
        // Base: import the system profile (system libraries, dyld cache), deny by
        // default, then re-open the operation classes a networked TUI needs.
        let mut p = String::from(
            "(version 1)\n\
             (import \"system.sb\")\n\
             (deny default)\n\
             (allow mach*)\n\
             (allow ipc*)\n\
             (allow signal (target others))\n\
             (allow process-exec*)\n\
             (allow process-fork)\n\
             (allow sysctl*)\n\
             (allow system*)\n\
             (allow file-read-metadata)\n\
             (allow file-ioctl (subpath \"/dev\"))\n\
             (allow user-preference-read)\n\
             (system-network)\n\
             (allow network*)\n",
        );

        // Read-only system locations (frameworks, DNS/resolver config in
        // /private/etc). Note: /private/var is deliberately NOT granted in
        // full — that would re-expose every app's $TMPDIR (/private/var/
        // folders/…), defeating the private scratch dir above. Only the
        // timezone database is granted: /etc/localtime symlinks into it and
        // chrono/tz read it for local-time detection.
        p.push_str("(allow file-read*\n");
        for sp in [
            "/usr",
            "/System",
            "/Library",
            "/Applications",
            "/bin",
            "/sbin",
            "/opt",
            "/private/etc",
            "/private/var/db/timezone",
            "/dev",
        ] {
            let _ = writeln!(p, "  (subpath {})", quote(sp));
        }
        // The binary's own directory (the loader / backtrace may read it).
        if let Some(dir) = exe_dir() {
            let _ = writeln!(p, "  (subpath {})", quote(&dir));
        }
        p.push_str(")\n");

        // Read+write: our data directories, scratch space, and the terminal
        // devices (crossterm opens /dev/tty O_RDWR for raw mode).
        p.push_str("(allow file-read* file-write*\n");
        for dir in allow_dirs {
            if let Ok(canon) = std::fs::canonicalize(dir) {
                let _ = writeln!(p, "  (subpath {})", quote(&canon.to_string_lossy()));
            }
        }
        if let Ok(tmp) = std::fs::canonicalize(private_tmp) {
            let _ = writeln!(p, "  (subpath {})", quote(&tmp.to_string_lossy()));
        }
        p.push_str("  (literal \"/dev/tty\")\n  (literal \"/dev/null\")\n)\n");

        p
    }

    fn exe_dir() -> Option<String> {
        let exe = std::env::current_exe().ok()?;
        let dir = exe.parent()?;
        let canon = std::fs::canonicalize(dir).ok()?;
        Some(canon.to_string_lossy().into_owned())
    }

    /// Quote and escape a path for an SBPL string literal.
    fn quote(path: &str) -> String {
        let escaped = path.replace('\\', "\\\\").replace('"', "\\\"");
        format!("\"{escaped}\"")
    }
}

#[cfg(target_os = "linux")]
mod linux {
    use anyhow::{bail, Context};
    use landlock::{
        Access, AccessFs, AccessNet, BitFlags, PathBeneath, PathFd, Ruleset, RulesetAttr,
        RulesetCreated, RulesetCreatedAttr, RulesetStatus, Scope, ABI,
    };
    use std::path::{Path, PathBuf};

    pub fn install(allow_dirs: &[PathBuf]) -> Option<tempfile::TempDir> {
        match try_install(allow_dirs) {
            Ok(guard) => guard,
            Err(e) => {
                eprintln!("chatterbox: ERROR — could not enable sandbox ({e:#}).");
                eprintln!(
                    "  If you intend to run without filesystem isolation, use --no-sandbox \
                     or set CHATTERBOX_NO_SANDBOX=1."
                );
                std::process::exit(1);
            }
        }
    }

    fn try_install(allow_dirs: &[PathBuf]) -> anyhow::Result<Option<tempfile::TempDir>> {
        disable_dumpable().context("PR_SET_DUMPABLE failed")?;
        let (private_tmp, guard) =
            prepare_private_temp_dir().context("private temp dir setup failed")?;
        install_landlock(allow_dirs, &private_tmp).context("Landlock setup failed")?;
        install_seccomp().context("seccomp setup failed")?;
        Ok(guard)
    }

    /// Prevent core dumps (protecting OMEMO keys in memory) and block other
    /// same-UID processes from attaching via ptrace or reading `/proc/<pid>/mem`.
    fn disable_dumpable() -> anyhow::Result<()> {
        let rc = unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) };
        if rc != 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        Ok(())
    }

    /// Create an ephemeral, private (0700) temp dir so we never need to expose
    /// shared `/tmp` (and other apps' files/UNIX sockets) inside the sandbox.
    ///
    /// Prefers `$XDG_RUNTIME_DIR/chatterbox/tmp` (per-user tmpfs, wiped on
    /// logout); falls back to a per-run `tempfile::TempDir` cleaned on exit.
    fn prepare_private_temp_dir() -> anyhow::Result<(PathBuf, Option<tempfile::TempDir>)> {
        use std::os::unix::fs::PermissionsExt;

        if let Some(runtime_dir) = dirs::runtime_dir() {
            let parent = runtime_dir.join("chatterbox");
            let dir = parent.join("tmp");
            if std::fs::create_dir_all(&dir).is_ok() {
                let _ = std::fs::set_permissions(&parent, std::fs::Permissions::from_mode(0o700));
                let _ = std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700));
                std::env::set_var("TMPDIR", &dir);
                std::env::set_var("SQLITE_TMPDIR", &dir);
                return Ok((dir, None));
            }
        }

        let td = tempfile::Builder::new()
            .prefix("chatterbox-")
            .tempdir()
            .context("failed to create fallback private temp dir")?;
        let path = td.path().to_path_buf();
        std::env::set_var("TMPDIR", &path);
        std::env::set_var("SQLITE_TMPDIR", &path);
        Ok((path, Some(td)))
    }

    fn install_landlock(allow_dirs: &[PathBuf], private_tmp: &Path) -> anyhow::Result<()> {
        // Target ABI V6 (Linux 6.12+, adds AbstractUnixSocket and Signal scopes
        // on top of V5's IoctlDev and V4's BindTcp). Ruleset::default() uses
        // best-effort compatibility, so kernels with ABI V1–V5 automatically
        // downgrade to the subset of features they support instead of failing.
        let abi = ABI::V6;
        let mut ruleset = Ruleset::default()
            .handle_access(AccessFs::from_all(abi))?
            // Block inbound TCP listening (no NetPort rules added); outbound
            // TCP/UDP remains unrestricted.
            .handle_access(AccessNet::BindTcp)?
            .scope(Scope::from_all(abi))?
            .create()?;

        let ro_exec = AccessFs::from_read(abi);
        let ro = AccessFs::from_read(abi) & !AccessFs::Execute;
        // Data/temp dirs: regular file & directory operations only — no exec,
        // device/socket/FIFO creation, or device ioctls.
        let rw_data = AccessFs::from_all(abi)
            & !(AccessFs::Execute
                | AccessFs::MakeChar
                | AccessFs::MakeBlock
                | AccessFs::MakeFifo
                | AccessFs::MakeSock
                | AccessFs::IoctlDev);
        // Terminal devices: read+write+truncate+ioctl for crossterm's raw mode.
        let rw_tty = ro | AccessFs::WriteFile | AccessFs::Truncate | AccessFs::IoctlDev;

        // Our own binary (read-only for backtrace/symbolication; exec is blocked).
        if let Ok(exe) = std::env::current_exe() {
            ruleset = add_optional_rule(ruleset, &exe, ro, abi)?;
            if let Some(dir) = exe.parent() {
                ruleset = add_optional_rule(ruleset, dir, ro, abi)?;
            }
        }

        // Shared libraries need Execute so dlopen (e.g. glibc NSS modules) can
        // mmap them with PROT_EXEC. System bin/sbin dirs are intentionally
        // omitted since chatterbox never spawns subprocesses.
        for path in ["/usr/lib", "/usr/lib64", "/lib", "/lib64"] {
            ruleset = add_optional_rule(ruleset, Path::new(path), ro_exec, abi)?;
        }

        for path in [
            "/usr/share",
            "/proc/self",
            "/sys",
            "/run/systemd/resolve",
            "/run/NetworkManager/resolv.conf",
            "/dev/urandom",
            // TLS / OpenSSL config and CA bundles across Linux distros
            "/etc/ssl",
            "/etc/ca-certificates",
            "/etc/ca-certificates.conf",
            "/etc/pki",
            "/etc/crypto-policies",
            "/etc/openssl",
            "/etc/certs",
            // DNS & name resolution (glibc NSS / musl)
            "/etc/resolv.conf",
            "/etc/hosts",
            "/etc/nsswitch.conf",
            "/etc/gai.conf",
            "/etc/host.conf",
            "/etc/services",
            "/etc/protocols",
            "/etc/hostname",
            // Dynamic linker cache (dlopen of NSS / OpenSSL providers)
            "/etc/ld.so.cache",
            "/etc/ld.so.preload",
            // Timezone, terminfo, and user lookup
            "/etc/localtime",
            "/etc/timezone",
            "/etc/terminfo",
            "/etc/passwd",
        ] {
            ruleset = add_optional_rule(ruleset, Path::new(path), ro, abi)?;
        }

        // Honor custom OpenSSL CA bundle overrides if set in the environment.
        for var in ["SSL_CERT_FILE", "SSL_CERT_DIR"] {
            if let Some(val) = std::env::var_os(var) {
                ruleset = add_optional_rule(ruleset, Path::new(&val), ro, abi)?;
            }
        }

        for path in ["/dev/tty", "/dev/null", "/dev/pts"] {
            ruleset = add_optional_rule(ruleset, Path::new(path), rw_tty, abi)?;
        }

        ruleset = add_required_rule(ruleset, private_tmp, rw_data, abi)?;

        for dir in allow_dirs {
            ruleset = add_required_rule(ruleset, dir, rw_data, abi)?;
        }

        let status = ruleset.restrict_self()?;
        if matches!(status.ruleset, RulesetStatus::NotEnforced) {
            bail!("Landlock is not supported or not enabled by the running kernel");
        }

        Ok(())
    }

    /// Add a Landlock rule for `path`, masking directory-only access rights when
    /// `path` is a non-directory (regular file or device node).
    fn add_required_rule(
        ruleset: RulesetCreated,
        path: &Path,
        access: BitFlags<AccessFs>,
        abi: ABI,
    ) -> anyhow::Result<RulesetCreated> {
        let meta = std::fs::metadata(path)
            .with_context(|| format!("failed to stat {}", path.display()))?;
        let effective = if meta.is_dir() {
            access
        } else {
            access & AccessFs::from_file(abi)
        };
        if effective.is_empty() {
            return Ok(ruleset);
        }
        let fd = PathFd::new(path)
            .with_context(|| format!("failed to open {} for Landlock", path.display()))?;
        Ok(ruleset.add_rule(PathBeneath::new(fd, effective))?)
    }

    fn add_optional_rule(
        ruleset: RulesetCreated,
        path: &Path,
        access: BitFlags<AccessFs>,
        abi: ABI,
    ) -> anyhow::Result<RulesetCreated> {
        if !path.exists() {
            return Ok(ruleset);
        }
        let Ok(meta) = std::fs::metadata(path) else {
            return Ok(ruleset);
        };
        let effective = if meta.is_dir() {
            access
        } else {
            access & AccessFs::from_file(abi)
        };
        if effective.is_empty() {
            return Ok(ruleset);
        }
        let Ok(fd) = PathFd::new(path) else {
            return Ok(ruleset);
        };
        Ok(ruleset.add_rule(PathBeneath::new(fd, effective))?)
    }

    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    fn install_seccomp() -> anyhow::Result<()> {
        use seccompiler::{BpfProgram, SeccompAction, SeccompFilter, TargetArch};
        use std::collections::BTreeMap;

        #[cfg(target_arch = "x86_64")]
        let arch = TargetArch::x86_64;
        #[cfg(target_arch = "aarch64")]
        let arch = TargetArch::aarch64;

        // Denylist of high-risk syscalls that chatterbox never needs.
        // Landlock already set PR_SET_NO_NEW_PRIVS, so seccomp can be applied
        // unprivileged and will be inherited by all threads spawned later.
        const DENIED_SYSCALLS: &[libc::c_long] = &[
            libc::SYS_execve,
            libc::SYS_execveat,
            libc::SYS_ptrace,
            libc::SYS_process_vm_readv,
            libc::SYS_process_vm_writev,
            libc::SYS_mount,
            libc::SYS_umount2,
            libc::SYS_pivot_root,
            libc::SYS_chroot,
            libc::SYS_unshare,
            libc::SYS_setns,
            libc::SYS_swapon,
            libc::SYS_swapoff,
            libc::SYS_reboot,
            libc::SYS_kexec_load,
            libc::SYS_kexec_file_load,
            libc::SYS_init_module,
            libc::SYS_finit_module,
            libc::SYS_delete_module,
            libc::SYS_acct,
            libc::SYS_bpf,
            libc::SYS_perf_event_open,
            libc::SYS_userfaultfd,
            libc::SYS_io_uring_setup,
            libc::SYS_io_uring_enter,
            libc::SYS_io_uring_register,
            libc::SYS_keyctl,
            libc::SYS_add_key,
            libc::SYS_request_key,
            libc::SYS_open_by_handle_at,
            libc::SYS_personality,
            // SysV IPC
            libc::SYS_shmget,
            libc::SYS_shmat,
            libc::SYS_shmdt,
            libc::SYS_shmctl,
            libc::SYS_msgget,
            libc::SYS_msgsnd,
            libc::SYS_msgrcv,
            libc::SYS_msgctl,
            libc::SYS_semget,
            libc::SYS_semop,
            libc::SYS_semtimedop,
            libc::SYS_semctl,
            // POSIX message queues
            libc::SYS_mq_open,
            libc::SYS_mq_unlink,
            libc::SYS_mq_timedsend,
            libc::SYS_mq_timedreceive,
            libc::SYS_mq_notify,
            libc::SYS_mq_getsetattr,
        ];

        let mut rules = BTreeMap::new();
        for &syscall in DENIED_SYSCALLS {
            rules.insert(syscall, Vec::new());
        }

        let filter = SeccompFilter::new(
            rules,
            SeccompAction::Allow,
            SeccompAction::Errno(libc::EPERM as u32),
            arch,
        )?;
        let program: BpfProgram = filter.try_into()?;
        seccompiler::apply_filter(&program)?;
        Ok(())
    }

    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    fn install_seccomp() -> anyhow::Result<()> {
        Ok(())
    }
}
