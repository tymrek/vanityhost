//! Linux Landlock + seccomp-bpf confinement (`--linux-sandbox strict|log|off`).

use landlock::{
    ABI, Access, AccessFs, AccessNet, CompatLevel, Compatible, NetPort, PathBeneath, PathFd,
    Ruleset, RulesetAttr, RulesetCreatedAttr, RulesetStatus, Scope,
};
use seccompiler::{BpfProgram, SeccompAction, SeccompFilter, TargetArch, apply_filter};
use std::collections::BTreeMap;
use std::path::Path;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SandboxMode {
    Strict,
    Log,
    Off,
}

impl SandboxMode {
    pub fn parse(s: &str) -> Result<Self, String> {
        match s {
            "strict" => Ok(Self::Strict),
            "log" => Ok(Self::Log),
            "off" => Ok(Self::Off),
            _ => Err(format!(
                "invalid --linux-sandbox mode '{s}' (expected strict|log|off)"
            )),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Strict => "strict",
            Self::Log => "log",
            Self::Off => "off",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SandboxProfile {
    Bot,
    Fetch,
}

pub fn apply_sandbox(
    mode: SandboxMode,
    profile: SandboxProfile,
    rw_dir: Option<&Path>,
    connect_tcp_ports: &[u16],
) -> Result<String, String> {
    if mode == SandboxMode::Off {
        return Ok("SANDBOX mode=off landlock=Disabled seccomp=off".into());
    }

    let abi = ABI::V6;
    let compat = match mode {
        SandboxMode::Strict => CompatLevel::HardRequirement,
        SandboxMode::Log => CompatLevel::BestEffort,
        SandboxMode::Off => unreachable!(),
    };

    let mut created = Ruleset::default()
        .set_compatibility(compat)
        .handle_access(AccessFs::from_all(abi))
        .map_err(|e| format!("landlock handle fs: {e}"))?
        .handle_access(AccessNet::from_all(abi))
        .map_err(|e| format!("landlock handle net: {e}"))?
        .scope(Scope::from_all(abi))
        .map_err(|e| format!("landlock scope: {e}"))?
        .create()
        .map_err(|e| format!("landlock create: {e}"))?;

    if let Some(dir) = rw_dir {
        let fd = PathFd::new(dir).map_err(|e| format!("landlock open {}: {e}", dir.display()))?;
        created = created
            .add_rule(PathBeneath::new(fd, AccessFs::from_all(abi)))
            .map_err(|e| format!("landlock add rw rule: {e}"))?;
    }

    for &port in connect_tcp_ports {
        created = created
            .add_rule(NetPort::new(port, AccessNet::ConnectTcp))
            .map_err(|e| format!("landlock add tcp connect port {port}: {e}"))?;
    }

    let status = created
        .restrict_self()
        .map_err(|e| format!("landlock restrict_self: {e}"))?;
    let ll_state = match status.ruleset {
        RulesetStatus::FullyEnforced => "FullyEnforced",
        RulesetStatus::PartiallyEnforced => "PartiallyEnforced",
        RulesetStatus::NotEnforced => "NotEnforced",
    };
    if mode == SandboxMode::Strict && status.ruleset != RulesetStatus::FullyEnforced {
        return Err(format!(
            "strict sandbox requires Landlock FullyEnforced (got {ll_state})"
        ));
    }

    let seccomp_action = match mode {
        SandboxMode::Strict => SeccompAction::KillProcess,
        SandboxMode::Log => SeccompAction::Log,
        SandboxMode::Off => unreachable!(),
    };
    let prog = build_seccomp(profile, seccomp_action)?;
    apply_filter(&prog).map_err(|e| format!("seccomp apply_filter: {e}"))?;

    let sc_label = match mode {
        SandboxMode::Strict => "kill",
        SandboxMode::Log => "log",
        SandboxMode::Off => "off",
    };
    Ok(format!(
        "SANDBOX mode={} landlock={ll_state} seccomp={sc_label}",
        mode.as_str()
    ))
}

fn build_seccomp(
    profile: SandboxProfile,
    mismatch_action: SeccompAction,
) -> Result<BpfProgram, String> {
    let mut allowed: Vec<i64> = vec![
        // Core runtime & memory
        libc::SYS_read,
        libc::SYS_write,
        libc::SYS_writev,
        libc::SYS_close,
        libc::SYS_fcntl,
        libc::SYS_epoll_ctl,
        libc::SYS_epoll_pwait,
        libc::SYS_epoll_pwait2,
        libc::SYS_futex,
        libc::SYS_clock_gettime,
        libc::SYS_clock_nanosleep,
        libc::SYS_nanosleep,
        libc::SYS_sched_yield,
        libc::SYS_getrandom,
        libc::SYS_getpid,
        libc::SYS_gettid,
        libc::SYS_rt_sigaction,
        libc::SYS_rt_sigprocmask,
        libc::SYS_rt_sigreturn,
        libc::SYS_sigaltstack,
        libc::SYS_mmap,
        libc::SYS_munmap,
        libc::SYS_mremap,
        libc::SYS_madvise,
        libc::SYS_mprotect,
        libc::SYS_brk,
        libc::SYS_exit,
        libc::SYS_exit_group,
        libc::SYS_restart_syscall,
        libc::SYS_poll,
        libc::SYS_ppoll,
        libc::SYS_eventfd2,
        // Networking (already constrained by Landlock + nftables)
        libc::SYS_socket,
        libc::SYS_connect,
        libc::SYS_getsockname,
        libc::SYS_getpeername,
        libc::SYS_recvfrom,
        libc::SYS_sendto,
        libc::SYS_recvmsg,
        libc::SYS_sendmsg,
        libc::SYS_shutdown,
        libc::SYS_setsockopt,
        libc::SYS_getsockopt,
    ];

    #[cfg(target_arch = "x86_64")]
    {
        allowed.push(libc::SYS_epoll_wait);
    }

    match profile {
        SandboxProfile::Bot => {
            // SQLite WAL/SHM/checkpoint inside Landlock-confined /var/lib/ircbot ONLY
            allowed.extend_from_slice(&[
                libc::SYS_openat,
                libc::SYS_pread64,
                libc::SYS_pwrite64,
                libc::SYS_lseek,
                libc::SYS_fstat,
                libc::SYS_newfstatat,
                libc::SYS_statx,
                libc::SYS_fsync,
                libc::SYS_fdatasync,
                libc::SYS_ftruncate,
                libc::SYS_unlinkat,
                libc::SYS_flock,
                libc::SYS_faccessat,
                libc::SYS_faccessat2,
                libc::SYS_getcwd,
                libc::SYS_getuid,
                libc::SYS_geteuid,
            ]);
        }
        SandboxProfile::Fetch => {
            // IPC server accepts connections on pre-bound socket; zero filesystem open*
            allowed.extend_from_slice(&[libc::SYS_accept4, libc::SYS_accept, libc::SYS_ioctl]);
            // the stub resolver's UDP socket per lookup: bind(0.0.0.0:0), a random ephemeral
            // source port. Without it strict mode killed the fetcher at its first lookup.
            allowed.push(libc::SYS_bind);
        }
    }

    let mut rules: BTreeMap<i64, Vec<seccompiler::SeccompRule>> = BTreeMap::new();
    for nr in allowed {
        rules.insert(nr, vec![]);
    }

    let arch: TargetArch = std::env::consts::ARCH
        .try_into()
        .map_err(|e| format!("unsupported target arch: {e}"))?;
    let filter = SeccompFilter::new(rules, mismatch_action, SeccompAction::Allow, arch)
        .map_err(|e| format!("seccomp filter build: {e}"))?;
    filter
        .try_into()
        .map_err(|e| format!("seccomp compile: {e}"))
}
