//! Privileged backend: a per-session cgroup plus BPF-LSM and cgroup connect
//! programs scoped to that cgroup. Programs act only on processes inside the
//! cgroup, never on the rest of the host.

use std::io;
use std::path::{Path, PathBuf};

use crate::policy::SandboxPolicy;
use crate::DenialEvent;

/// Prebuilt BPF object (GPL-2.0-only), compiled from `bpf/qat_sandbox.bpf.c`.
#[cfg(qat_sandbox_bpf_object)]
pub const BPF_OBJECT: &[u8] = include_bytes!("../../bpf/qat_sandbox.bpf.o");
/// Empty when the crate was built without clang and libbpf headers.
#[cfg(not(qat_sandbox_bpf_object))]
pub const BPF_OBJECT: &[u8] = &[];

/// True when this process can load BPF programs and attach LSM programs.
pub fn privileged() -> bool {
    // SAFETY: geteuid has no preconditions.
    if unsafe { libc::geteuid() } == 0 {
        return true;
    }
    // CAP_BPF (39), CAP_PERFMON (38) and CAP_MAC_ADMIN (33) are needed to
    // load and attach LSM programs.
    let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    let cap_eff = status
        .lines()
        .find_map(|line| line.strip_prefix("CapEff:"))
        .and_then(|hex| u64::from_str_radix(hex.trim(), 16).ok())
        .unwrap_or(0);
    let need = (1u64 << 39) | (1u64 << 38) | (1u64 << 33);
    cap_eff & need == need
}

/// True when `/sys/fs/cgroup` is writable by this process.
pub fn cgroup_root_writable() -> bool {
    let path = std::ffi::CString::new("/sys/fs/cgroup").unwrap();
    // SAFETY: valid C string.
    unsafe { libc::access(path.as_ptr(), libc::W_OK) == 0 }
}

/// Owns the session cgroup and the attached programs.
pub struct BpfGuard {
    cgroup: PathBuf,
    procs: std::ffi::CString,
    policy: SandboxPolicy,
    server_exe: Option<PathBuf>,
    #[cfg(qat_sandbox_bpf_object)]
    loaded: Option<loaded::Loaded>,
}

impl BpfGuard {
    /// Create the session cgroup. Programs are loaded by [`attach`](Self::attach).
    pub fn prepare(policy: &SandboxPolicy, server_exe: Option<PathBuf>) -> Result<Self, String> {
        if BPF_OBJECT.is_empty() {
            return Err(
                "this build carries no BPF object (built without clang/libbpf headers)".into(),
            );
        }
        let unique = format!(
            "qat-sandbox-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        );
        let cgroup = Path::new("/sys/fs/cgroup").join(unique);
        std::fs::create_dir(&cgroup)
            .map_err(|error| format!("creating {}: {error}", cgroup.display()))?;
        let procs =
            std::ffi::CString::new(cgroup.join("cgroup.procs").as_os_str().as_encoded_bytes())
                .map_err(|_| "cgroup path contains NUL".to_string())?;
        Ok(Self {
            cgroup,
            procs,
            policy: policy.clone(),
            server_exe,
            #[cfg(qat_sandbox_bpf_object)]
            loaded: None,
        })
    }

    /// Path of the cgroup's `cgroup.procs`.
    pub fn procs_path(&self) -> std::ffi::CString {
        self.procs.clone()
    }

    /// The cgroup directory.
    pub fn cgroup_path(&self) -> &Path {
        &self.cgroup
    }

    /// Load the object, fill the policy maps and attach every program.
    pub fn attach(&mut self) -> Result<(), String> {
        #[cfg(qat_sandbox_bpf_object)]
        {
            self.loaded = Some(loaded::load_and_attach(
                &self.cgroup,
                &self.policy,
                self.server_exe.as_deref(),
            )?);
            Ok(())
        }
        #[cfg(not(qat_sandbox_bpf_object))]
        {
            Err("no BPF object in this build".into())
        }
    }

    /// Events observed since the last call.
    pub fn drain_events(&mut self) -> Vec<DenialEvent> {
        #[cfg(qat_sandbox_bpf_object)]
        {
            if let Some(loaded) = self.loaded.as_mut() {
                return loaded::drain_events(loaded);
            }
        }
        Vec::new()
    }

    /// Kill every process still in the cgroup.
    pub fn kill_remaining(&mut self) {
        let kill = self.cgroup.join("cgroup.kill");
        if kill.exists() {
            let _ = std::fs::write(kill, "1");
        }
    }
}

impl Drop for BpfGuard {
    fn drop(&mut self) {
        #[cfg(qat_sandbox_bpf_object)]
        {
            self.loaded = None;
        }
        self.kill_remaining();
        for _ in 0..50 {
            match std::fs::remove_dir(&self.cgroup) {
                Ok(()) => return,
                Err(error) if error.kind() == io::ErrorKind::NotFound => return,
                Err(_) => std::thread::sleep(std::time::Duration::from_millis(10)),
            }
        }
    }
}

#[cfg(qat_sandbox_bpf_object)]
mod loaded {
    use std::net::{Ipv4Addr, Ipv6Addr};
    use std::os::fd::AsFd;
    use std::path::Path;

    use aya::maps::lpm_trie::{Key as LpmKey, LpmTrie};
    use aya::maps::{Array, HashMap, MapData, RingBuf};
    use aya::programs::{CgroupAttachMode, CgroupSockAddr, FEntry, Lsm};
    use aya::{Btf, Ebpf};

    use super::BPF_OBJECT;
    use crate::policy::SandboxPolicy;
    use crate::{Backend, DenialEvent, Operation};

    const ALLOW_READ: u8 = 1;
    const ALLOW_WRITE: u8 = 2;
    const ALLOW_EXEC: u8 = 4;
    const MAX_COMPONENTS: usize = 16;
    const MAX_COMPONENT_LEN: usize = 64;

    /// Mirror of `struct qat_config` in the BPF program.
    #[repr(C)]
    #[derive(Clone, Copy)]
    struct Config {
        cgroup_id: u64,
        pidns_dev: u64,
        pidns_ino: u64,
        loopback: u8,
        allow_process: u8,
        audit_connect: u8,
        pad: u8,
    }
    // SAFETY: plain-old-data shared with the kernel map.
    unsafe impl aya::Pod for Config {}

    /// Mirror of `struct qat_event`.
    #[repr(C)]
    #[derive(Clone, Copy)]
    struct Event {
        kind: u32,
        denied: u32,
        pid: u32,
        port: u16,
        family: u16,
        addr: [u8; 16],
        path: [u8; 256],
    }
    // SAFETY: plain-old-data read from the ring buffer.
    unsafe impl aya::Pod for Event {}

    /// Mirror of `struct qat_path_key`.
    #[repr(C)]
    #[derive(Clone, Copy, Hash, PartialEq, Eq)]
    struct PathKey {
        depth: u32,
        components: [[u8; MAX_COMPONENT_LEN]; MAX_COMPONENTS],
    }
    // SAFETY: plain-old-data map key.
    unsafe impl aya::Pod for PathKey {}

    pub struct Loaded {
        ebpf: Ebpf,
        _links: Vec<Box<dyn std::any::Any + Send + Sync>>,
    }

    fn path_key(path: &Path) -> Option<PathKey> {
        let mut key = PathKey {
            depth: 0,
            components: [[0u8; MAX_COMPONENT_LEN]; MAX_COMPONENTS],
        };
        let mut depth = 0usize;
        for component in path.components() {
            let std::path::Component::Normal(part) = component else {
                continue;
            };
            let bytes = part.as_encoded_bytes();
            if depth >= MAX_COMPONENTS || bytes.len() >= MAX_COMPONENT_LEN {
                return None;
            }
            key.components[depth][..bytes.len()].copy_from_slice(bytes);
            depth += 1;
        }
        key.depth = depth as u32;
        Some(key)
    }

    fn cgroup_id(path: &Path) -> Result<u64, String> {
        use std::os::unix::fs::MetadataExt;
        // On cgroup v2 the directory inode number is the cgroup id.
        std::fs::metadata(path)
            .map(|m| m.ino())
            .map_err(|e| format!("cgroup id: {e}"))
    }

    fn pid_namespace_ids() -> Result<(u64, u64), String> {
        use std::os::unix::fs::MetadataExt;
        let meta =
            std::fs::metadata("/proc/self/ns/pid").map_err(|e| format!("pid namespace: {e}"))?;
        Ok((meta.dev(), meta.ino()))
    }

    pub fn load_and_attach(
        cgroup: &Path,
        policy: &SandboxPolicy,
        server_exe: Option<&Path>,
    ) -> Result<Loaded, String> {
        let mut ebpf = Ebpf::load(BPF_OBJECT).map_err(|e| format!("loading BPF object: {e}"))?;
        let btf = Btf::from_sys_fs().map_err(|e| format!("kernel BTF: {e}"))?;
        let id = cgroup_id(cgroup)?;
        let (pidns_dev, pidns_ino) = pid_namespace_ids()?;

        {
            let map = ebpf.map_mut("qat_config").ok_or("missing qat_config map")?;
            let mut config: Array<_, Config> =
                Array::try_from(map).map_err(|e| format!("qat_config: {e}"))?;
            config
                .set(
                    0,
                    &Config {
                        cgroup_id: id,
                        pidns_dev,
                        pidns_ino,
                        loopback: u8::from(policy.loopback_tcp),
                        allow_process: u8::from(policy.allow_process_create),
                        audit_connect: 1,
                        pad: 0,
                    },
                    0,
                )
                .map_err(|e| format!("qat_config set: {e}"))?;
        }

        {
            let map = ebpf.map_mut("qat_paths").ok_or("missing qat_paths map")?;
            let mut paths: HashMap<_, PathKey, u8> =
                HashMap::try_from(map).map_err(|e| format!("qat_paths: {e}"))?;
            for rule in &policy.paths {
                if crate::policy::path_is_hidden(&rule.path, &policy.hidden_paths) {
                    continue;
                }
                let Some(key) = path_key(&rule.path) else {
                    continue;
                };
                let mut bits = 0u8;
                if rule.read {
                    bits |= ALLOW_READ;
                }
                if rule.write {
                    bits |= ALLOW_WRITE;
                }
                if rule.execute {
                    bits |= ALLOW_EXEC;
                }
                paths
                    .insert(&key, &bits, 0)
                    .map_err(|e| format!("qat_paths insert: {e}"))?;
            }
        }

        {
            let map = ebpf.map_mut("qat_hidden").ok_or("missing qat_hidden map")?;
            let mut hidden: HashMap<_, PathKey, u8> =
                HashMap::try_from(map).map_err(|e| format!("qat_hidden: {e}"))?;
            for path in &policy.hidden_paths {
                let Some(key) = path_key(path) else {
                    continue;
                };
                hidden
                    .insert(&key, &1u8, 0)
                    .map_err(|e| format!("qat_hidden insert: {e}"))?;
            }
        }

        fill_egress(&mut ebpf, policy)?;
        fill_server_exe(&mut ebpf, server_exe)?;

        let cgroup_file = std::fs::File::open(cgroup).map_err(|e| format!("open cgroup: {e}"))?;
        let mut links: Vec<Box<dyn std::any::Any + Send + Sync>> = Vec::new();
        for (program, hook) in [
            ("qat_file_open", "file_open"),
            ("qat_socket_connect", "socket_connect"),
            ("qat_bprm_check", "bprm_check_security"),
            ("qat_socket_create", "socket_create"),
        ] {
            let prog: &mut Lsm = ebpf
                .program_mut(program)
                .ok_or_else(|| format!("missing program {program}"))?
                .try_into()
                .map_err(|e| format!("{program}: {e}"))?;
            prog.load(hook, &btf)
                .map_err(|e| format!("load {program}: {e}"))?;
            let link = prog
                .attach()
                .map_err(|e| format!("attach {program}: {e}"))?;
            links.push(Box::new(link));
        }
        // Landlock is earlier in the LSM list, so a Landlock file denial
        // never reaches lsm/file_open. The fentry observer still sees it.
        {
            let prog: &mut FEntry = ebpf
                .program_mut("qat_observe_file_open")
                .ok_or("missing program qat_observe_file_open")?
                .try_into()
                .map_err(|e| format!("qat_observe_file_open: {e}"))?;
            prog.load("security_file_open", &btf)
                .map_err(|e| format!("load qat_observe_file_open: {e}"))?;
            let link = prog
                .attach()
                .map_err(|e| format!("attach qat_observe_file_open: {e}"))?;
            links.push(Box::new(link));
        }
        for program in ["qat_connect4", "qat_connect6"] {
            let prog: &mut CgroupSockAddr = ebpf
                .program_mut(program)
                .ok_or_else(|| format!("missing program {program}"))?
                .try_into()
                .map_err(|e| format!("{program}: {e}"))?;
            prog.load().map_err(|e| format!("load {program}: {e}"))?;
            let link = prog
                .attach(cgroup_file.as_fd(), CgroupAttachMode::Single)
                .map_err(|e| format!("attach {program}: {e}"))?;
            links.push(Box::new(link));
        }
        Ok(Loaded {
            ebpf,
            _links: links,
        })
    }

    pub fn drain_events(loaded: &mut Loaded) -> Vec<DenialEvent> {
        let mut out = Vec::new();
        let Some(map) = loaded.ebpf.map_mut("qat_events") else {
            return out;
        };
        let Ok(mut ring) = RingBuf::try_from(map) else {
            return out;
        };
        while let Some(item) = ring.next() {
            if item.len() < std::mem::size_of::<Event>() {
                continue;
            }
            // SAFETY: the kernel wrote a full `Event`; read_unaligned tolerates
            // the ring buffer's alignment.
            let event: Event = unsafe { std::ptr::read_unaligned(item.as_ptr() as *const Event) };
            out.push(decode(event));
        }
        out
    }

    fn c_string(bytes: &[u8]) -> String {
        let end = bytes.iter().position(|b| *b == 0).unwrap_or(bytes.len());
        String::from_utf8_lossy(&bytes[..end]).into_owned()
    }

    fn decode(event: Event) -> DenialEvent {
        let operation = match event.kind {
            1 => Operation::FileOpen,
            2 => Operation::SocketConnect,
            3 => Operation::Exec,
            4 => Operation::SocketCreate,
            _ => Operation::SocketBind,
        };
        let target = match operation {
            Operation::SocketConnect => {
                let ip = if event.family == 2 {
                    Ipv4Addr::new(event.addr[0], event.addr[1], event.addr[2], event.addr[3])
                        .to_string()
                } else {
                    Ipv6Addr::from(event.addr).to_string()
                };
                format!("{ip}:{}", event.port)
            }
            Operation::SocketCreate => format!("socket family {}", event.family),
            _ => c_string(&event.path),
        };
        DenialEvent {
            operation,
            denied: event.denied != 0,
            target,
            pid: event.pid,
            backend: Backend::LinuxLandlockSeccompBpfLsm.as_str().to_string(),
            mechanism: match event.kind {
                2 => "cgroup/connect".to_string(),
                5 => "lsm/socket_bind".to_string(),
                _ => "bpf-lsm".to_string(),
            },
        }
    }

    fn fill_server_exe(ebpf: &mut Ebpf, server_exe: Option<&Path>) -> Result<(), String> {
        let mut bytes = [0u8; 256];
        if let Some(path) = server_exe {
            let raw = path.as_os_str().as_encoded_bytes();
            if raw.len() >= bytes.len() {
                return Err(format!(
                    "server path {} is too long for the BPF map",
                    path.display()
                ));
            }
            bytes[..raw.len()].copy_from_slice(raw);
        }
        let map = ebpf
            .map_mut("qat_server_exe")
            .ok_or("missing qat_server_exe map")?;
        let mut slot: Array<_, [u8; 256]> =
            Array::try_from(map).map_err(|e| format!("qat_server_exe: {e}"))?;
        slot.set(0, &bytes, 0)
            .map_err(|e| format!("qat_server_exe set: {e}"))?;
        Ok(())
    }

    fn fill_egress(ebpf: &mut Ebpf, policy: &SandboxPolicy) -> Result<(), String> {
        {
            let mut v4: LpmTrie<&mut MapData, u32, u8> =
                LpmTrie::try_from(ebpf.map_mut("qat_egress4").ok_or("missing qat_egress4")?)
                    .map_err(|e| format!("qat_egress4: {e}"))?;
            for rule in &policy.egress {
                let (base, prefix) = match rule.destination.split_once('/') {
                    Some((b, p)) => (b, p.parse::<u32>().ok()),
                    None => (rule.destination.as_str(), None),
                };
                match base.parse::<std::net::IpAddr>() {
                    Ok(std::net::IpAddr::V4(ip)) => {
                        let prefixlen = prefix.unwrap_or(32).min(32);
                        let mask = if prefixlen == 0 {
                            0
                        } else {
                            u32::MAX << (32 - prefixlen)
                        };
                        // The kernel compares LPM data byte by byte, so the
                        // key holds the address in network byte order.
                        v4.insert(
                            &LpmKey::new(prefixlen, (u32::from(ip) & mask).to_be()),
                            &1,
                            0,
                        )
                        .map_err(|e| format!("qat_egress4 insert: {e}"))?;
                    }
                    Ok(std::net::IpAddr::V6(_)) => {}
                    Err(_) => return Err(format!("egress {} is not an IP/CIDR", rule.destination)),
                }
            }
        }
        {
            let mut v6: LpmTrie<&mut MapData, [u8; 16], u8> =
                LpmTrie::try_from(ebpf.map_mut("qat_egress6").ok_or("missing qat_egress6")?)
                    .map_err(|e| format!("qat_egress6: {e}"))?;
            for rule in &policy.egress {
                let (base, prefix) = match rule.destination.split_once('/') {
                    Some((b, p)) => (b, p.parse::<u32>().ok()),
                    None => (rule.destination.as_str(), None),
                };
                if let Ok(std::net::IpAddr::V6(ip)) = base.parse::<std::net::IpAddr>() {
                    v6.insert(
                        &LpmKey::new(prefix.unwrap_or(128).min(128), ip.octets()),
                        &1,
                        0,
                    )
                    .map_err(|e| format!("qat_egress6 insert: {e}"))?;
                }
            }
        }
        let mut ports: HashMap<&mut MapData, u32, u8> =
            HashMap::try_from(ebpf.map_mut("qat_ports").ok_or("missing qat_ports")?)
                .map_err(|e| format!("qat_ports: {e}"))?;
        for port in policy.allowed_connect_ports() {
            ports
                .insert(&u32::from(port), &1, 0)
                .map_err(|e| format!("qat_ports insert: {e}"))?;
        }
        Ok(())
    }
}
