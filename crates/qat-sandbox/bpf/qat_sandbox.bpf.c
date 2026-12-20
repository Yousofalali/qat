// SPDX-License-Identifier: GPL-2.0-only
/*
 * QAT sandbox BPF programs (clean-room implementation).
 *
 * Every program first checks that the current task belongs to the session
 * cgroup recorded in `qat_config`; tasks outside that cgroup are never
 * affected, so attaching these programs does not change the rest of the host.
 *
 * Hooks:
 *   lsm/file_open            deny reads/writes outside the policy paths
 *   fentry/security_file_open
 *                            report a file denial even when Landlock, which
 *                            runs before BPF LSM, already refused the open
 *   lsm/socket_connect       deny AF_PACKET-style families (TCP is decided by
 *                            the cgroup connect programs, which see the address)
 *   lsm/bprm_check_security  deny exec unless the policy allows processes
 *   lsm/socket_create        deny AF_PACKET and UDP sockets
 *   cgroup/connect4,6        allow loopback / granted CIDRs and ports, else deny
 *
 * Denials (and allowed TCP connects) are reported on `qat_events`.
 *
 * Build: clang -O2 -g -target bpf -D__TARGET_ARCH_x86 -I<dir with vmlinux.h>
 */

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_endian.h>

char LICENSE[] SEC("license") = "GPL";

#define QAT_PATH_MAX 256
#define QAT_MAX_COMPONENTS 16
#define QAT_COMPONENT_LEN 64
#define QAT_MAX_RULES 64

#define QAT_ALLOW_READ 1
#define QAT_ALLOW_WRITE 2
#define QAT_ALLOW_EXEC 4

#define QAT_EV_FILE_OPEN 1
#define QAT_EV_CONNECT 2
#define QAT_EV_EXEC 3
#define QAT_EV_SOCKET_CREATE 4

#define QAT_AF_INET 2
#define QAT_AF_INET6 10
#define QAT_AF_UNIX 1
#define QAT_AF_NETLINK 16
#define QAT_AF_PACKET 17

#define EPERM 1
#define EACCES 13

struct qat_config {
	__u64 cgroup_id;
	__u64 pidns_dev;
	__u64 pidns_ino;
	__u8 loopback;
	__u8 allow_process;
	__u8 audit_connect;
	__u8 pad;
};

struct qat_event {
	__u32 kind;
	__u32 denied;
	__u32 pid;
	__u16 port;
	__u16 family;
	__u8 addr[16];
	char path[QAT_PATH_MAX];
};

struct qat_path_key {
	__u32 depth;
	char components[QAT_MAX_COMPONENTS][QAT_COMPONENT_LEN];
};

struct qat_v4_key {
	__u32 prefixlen;
	__u32 addr; /* network byte order */
};

struct qat_v6_key {
	__u32 prefixlen;
	__u8 addr[16];
};

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct qat_config);
} qat_config SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, QAT_MAX_RULES);
	__type(key, struct qat_path_key);
	__type(value, __u8);
} qat_paths SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 8);
	__type(key, struct qat_path_key);
	__type(value, __u8);
} qat_hidden SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LPM_TRIE);
	__uint(max_entries, 256);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, struct qat_v4_key);
	__type(value, __u8);
} qat_egress4 SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LPM_TRIE);
	__uint(max_entries, 256);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, struct qat_v6_key);
	__type(value, __u8);
} qat_egress6 SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 1024);
	__type(key, __u32);
	__type(value, __u8);
} qat_ports SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 1 << 18);
} qat_events SEC(".maps");

/* The one executable the confined server is started from. Later execs are
 * denied unless the policy grants process creation. */
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, char[QAT_PATH_MAX]);
} qat_server_exe SEC(".maps");

/* Per-CPU scratch space: a path key is too large for the 512-byte BPF stack. */
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct qat_path_key);
} qat_scratch SEC(".maps");

/* Path bytes live in a map so bpf_loop can index them. A variable-offset
 * read from the BPF stack is rejected by the verifier. */
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, char[QAT_PATH_MAX]);
} qat_pathbuf SEC(".maps");

/* Path depth and grant bits. Subprogram writes to the caller's stack were
 * not visible on this kernel, so the matcher records its result here. */
struct qat_match {
	__u32 depth;
	__u32 granted;
};

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct qat_match);
} qat_match SEC(".maps");

static __always_inline struct qat_config *qat_current_config(void)
{
	__u32 zero = 0;
	struct qat_config *cfg = bpf_map_lookup_elem(&qat_config, &zero);

	if (!cfg || cfg->cgroup_id == 0)
		return 0;
	if (bpf_get_current_cgroup_id() != cfg->cgroup_id)
		return 0;
	return cfg;
}

static __always_inline void qat_emit(__u32 kind, __u32 denied, __u16 family,
				     __u16 port, const void *path)
{
	struct qat_event *event = bpf_ringbuf_reserve(&qat_events, sizeof(*event), 0);

	if (!event)
		return;
	event->kind = kind;
	event->denied = denied;
	event->pid = bpf_get_current_pid_tgid() >> 32;
	event->family = family;
	event->port = port;
	__builtin_memset(event->addr, 0, sizeof(event->addr));
	if (path)
		bpf_probe_read_kernel_str(event->path, sizeof(event->path), path);
	else
		event->path[0] = 0;
	bpf_ringbuf_submit(event, 0);
}

static __always_inline void qat_emit_connect(__u32 denied, __u16 family, __u16 port,
					     const __u8 *addr, __u32 len)
{
	struct qat_event *event = bpf_ringbuf_reserve(&qat_events, sizeof(*event), 0);

	if (!event)
		return;
	event->kind = QAT_EV_CONNECT;
	event->denied = denied;
	event->pid = bpf_get_current_pid_tgid() >> 32;
	event->family = family;
	event->port = port;
	__builtin_memset(event->addr, 0, sizeof(event->addr));
	if (len == 4)
		__builtin_memcpy(event->addr, addr, 4);
	else
		__builtin_memcpy(event->addr, addr, 16);
	event->path[0] = 0;
	bpf_ringbuf_submit(event, 0);
}

struct qat_walk {
	__u32 depth;
	__u32 col;
	__u32 fail;
};

/* bpf_loop callback: copy one path byte into the component key.
 * Map pointers are looked up here: a pointer stored on the stack and
 * reloaded loses its bounds, and the verifier then rejects the access. */
static long qat_walk_byte(__u32 i, void *raw)
{
	struct qat_walk *walk = raw;
	__u32 zero = 0;
	char *path = bpf_map_lookup_elem(&qat_pathbuf, &zero);
	struct qat_path_key *key = bpf_map_lookup_elem(&qat_scratch, &zero);
	char ch;
	__u32 depth;
	__u32 col;

	if (!path || !key || walk->fail || i >= QAT_PATH_MAX)
		return 1;
	/* bpf_loop's index is an unbounded scalar to the verifier. Force the
	 * bound in a way the compiler cannot drop after the range check. */
	asm volatile("%0 &= 255" : "+r"(i));
	ch = path[i];
	if (ch == 0)
		return 1;
	if (ch == '/') {
		if (walk->col > 0) {
			walk->depth++;
			walk->col = 0;
		}
		return 0;
	}
	depth = walk->depth;
	col = walk->col;
	if (depth >= QAT_MAX_COMPONENTS || col >= QAT_COMPONENT_LEN - 1) {
		walk->fail = 1;
		return 1;
	}
	key->components[depth][col] = ch;
	walk->col = col + 1;
	return 0;
}

struct qat_prefix {
	__u32 depth;
	__u8 granted;
};

/* bpf_loop callback: clear the scratch path key before a walk. */
static long qat_zero_key(__u32 i, void *raw)
{
	__u32 zero = 0;
	struct qat_path_key *key = bpf_map_lookup_elem(&qat_scratch, &zero);
	volatile char *bytes;

	(void)raw;
	if (!key || i >= sizeof(*key))
		return 1;
	asm volatile("%0 &= 2047" : "+r"(i));
	if (i >= sizeof(*key))
		return 1;
	bytes = (volatile char *)key;
	bytes[i] = 0;
	return 0;
}

/*
 * Split an absolute path into components and return the union of the access
 * bits of every rule that is a prefix of it (or the path itself). Returns 0
 * when no rule matches, and 0 for paths that do not fit the key bounds
 * (fail closed). Loops use bpf_loop so the verifier does not unroll them.
 */
static __always_inline __u8 qat_path_access(const char *path)
{
	__u32 zero = 0;
	struct qat_path_key *key = bpf_map_lookup_elem(&qat_scratch, &zero);
	struct qat_walk walk;
	__u8 granted = 0;
	int pos;

	if (!key)
		return 0;
	{
		struct qat_match *state = bpf_map_lookup_elem(&qat_match, &zero);

		if (state) {
			state->granted = 0;
			state->depth = 0;
		}
	}
	/* Unused component bytes must stay zero or the hash lookup misses. */
	bpf_loop(sizeof(*key), qat_zero_key, 0, 0);

	walk.depth = 0;
	walk.col = 0;
	walk.fail = 0;
	bpf_loop(QAT_PATH_MAX, qat_walk_byte, &walk, 0);
	if (walk.fail)
		return 0;
	if (walk.col > 0)
		walk.depth++;
	if (walk.depth > QAT_MAX_COMPONENTS)
		return 0;
	/* walk.depth is updated inside bpf_loop, so the verifier treats it as
	 * unbounded. Bound it here before the prefix loop. */
	{
		__u32 depth = walk.depth;

		asm volatile("%0 &= 31" : "+r"(depth));
		if (depth > QAT_MAX_COMPONENTS)
			return 0;
		walk.depth = depth;
	}

	{
		struct qat_match *state = bpf_map_lookup_elem(&qat_match, &zero);

		if (state)
			state->depth = walk.depth;
	}
	/* Look up from the full path toward the root. After each lookup, clear
	 * the component just dropped so the next prefix key still hashes. */
	for (pos = (int)walk.depth; pos >= 0; pos--) {
		__u8 *bits;
		int slot;
		int col;

		if (pos > QAT_MAX_COMPONENTS)
			continue;
		asm volatile("%0 &= 31" : "+r"(pos));
		key->depth = (__u32)pos;
		bits = bpf_map_lookup_elem(&qat_paths, key);
		if (bits)
			granted |= *bits;
		if (pos == 0)
			break;
		slot = pos - 1;
		if (slot < 0 || slot >= QAT_MAX_COMPONENTS)
			break;
		asm volatile("%0 &= 15" : "+r"(slot));
		for (col = 0; col < QAT_COMPONENT_LEN; col++)
			key->components[slot][col] = 0;
	}
	return granted;
}

/* Same prefix walk as qat_path_access, against the hidden-path map. */
static __always_inline int qat_path_hidden(const char *path)
{
	__u32 zero = 0;
	struct qat_path_key *key = bpf_map_lookup_elem(&qat_scratch, &zero);
	struct qat_walk walk;
	int pos;

	(void)path;
	if (!key)
		return 0;
	bpf_loop(sizeof(*key), qat_zero_key, 0, 0);
	walk.depth = 0;
	walk.col = 0;
	walk.fail = 0;
	bpf_loop(QAT_PATH_MAX, qat_walk_byte, &walk, 0);
	if (walk.fail)
		return 0;
	if (walk.col > 0)
		walk.depth++;
	if (walk.depth > QAT_MAX_COMPONENTS)
		return 0;
	{
		__u32 depth = walk.depth;

		asm volatile("%0 &= 31" : "+r"(depth));
		if (depth > QAT_MAX_COMPONENTS)
			return 0;
		walk.depth = depth;
	}
	for (pos = (int)walk.depth; pos >= 0; pos--) {
		__u8 *hit;
		int slot;
		int col;

		if (pos > QAT_MAX_COMPONENTS)
			continue;
		asm volatile("%0 &= 31" : "+r"(pos));
		key->depth = (__u32)pos;
		hit = bpf_map_lookup_elem(&qat_hidden, key);
		if (hit)
			return 1;
		if (pos == 0)
			break;
		slot = pos - 1;
		if (slot < 0 || slot >= QAT_MAX_COMPONENTS)
			break;
		asm volatile("%0 &= 15" : "+r"(slot));
		for (col = 0; col < QAT_COMPONENT_LEN; col++)
			key->components[slot][col] = 0;
	}
	return 0;
}

/* /proc paths use the pid namespace's pid. bpf_get_current_pid_tgid returns
 * the initial namespace pid, which does not match those paths here. */
static __always_inline __u32 qat_current_ns_tgid(void)
{
	struct qat_config *cfg = qat_current_config();
	struct bpf_pidns_info info = {};

	if (cfg && cfg->pidns_dev &&
	    bpf_get_ns_current_pid_tgid(cfg->pidns_dev, cfg->pidns_ino, &info,
					sizeof(info)) == 0)
		return info.tgid;
	return (__u32)(bpf_get_current_pid_tgid() >> 32);
}

/* Allow /proc/<current-pid>/... and deny every other numeric /proc entry. */
static __always_inline int qat_foreign_proc(const char *path)
{
	__u32 pid;
	__u32 value = 0;
	int i;

	if (!path || path[0] != '/' || path[1] != 'p' || path[2] != 'r' ||
	    path[3] != 'o' || path[4] != 'c' || path[5] != '/')
		return 0;
	if (path[6] < '0' || path[6] > '9')
		return 0;
	pid = qat_current_ns_tgid();
	for (i = 6; i < 16; i++) {
		char c = path[i];

		if (c == '/' || c == 0)
			return value != pid;
		if (c < '0' || c > '9')
			return 0;
		value = value * 10 + (__u32)(c - '0');
	}
	return 1;
}

static __always_inline int qat_own_proc(const char *path)
{
	__u32 pid;
	__u32 value = 0;
	int i;

	if (!path || path[0] != '/' || path[1] != 'p' || path[2] != 'r' ||
	    path[3] != 'o' || path[4] != 'c' || path[5] != '/')
		return 0;
	/* /proc/self and /proc/thread-self name the current task. */
	if (path[6] == 's' && path[7] == 'e' && path[8] == 'l' && path[9] == 'f' &&
	    (path[10] == '/' || path[10] == 0))
		return 1;
	if (path[6] == 't' && path[7] == 'h' && path[8] == 'r' && path[9] == 'e' &&
	    path[10] == 'a' && path[11] == 'd' && path[12] == '-' && path[13] == 's' &&
	    path[14] == 'e' && path[15] == 'l' && path[16] == 'f' &&
	    (path[17] == '/' || path[17] == 0))
		return 1;
	if (path[6] < '0' || path[6] > '9')
		return 0;
	pid = qat_current_ns_tgid();
	for (i = 6; i < 16; i++) {
		char c = path[i];

		if (c == '/' || c == 0)
			return value == pid;
		if (c < '0' || c > '9')
			return 0;
		value = value * 10 + (__u32)(c - '0');
	}
	return 0;
}

SEC("lsm/file_open")
int BPF_PROG(qat_file_open, struct file *file, int ret)
{
	__u32 zero = 0;
	char *path = bpf_map_lookup_elem(&qat_pathbuf, &zero);
	struct qat_config *cfg;
	fmode_t mode;
	__u8 need = 0;
	__u8 granted;
	long len;

	cfg = qat_current_config();
	if (!cfg)
		return ret;
	if (!path)
		return ret;

	len = bpf_d_path(&file->f_path, path, QAT_PATH_MAX);
	if (len < 0) {
		/* Unresolvable paths (e.g. sockets opened by the kernel) pass. */
		return ret;
	}
	/* Pseudo paths such as "pipe:[1234]" or "socket:[..]" are not files. */
	if (path[0] != '/')
		return ret;

	mode = BPF_CORE_READ(file, f_mode);
	if (mode & 0x1) /* FMODE_READ */
		need |= QAT_ALLOW_READ;
	if (mode & 0x2) /* FMODE_WRITE */
		need |= QAT_ALLOW_WRITE;
	if (mode & 0x20) /* FMODE_EXEC */
		need |= QAT_ALLOW_EXEC | QAT_ALLOW_READ;
	if (need == 0)
		need = QAT_ALLOW_READ;

	if (qat_path_hidden(path) || qat_foreign_proc(path))
		return ret != 0 ? ret : -EACCES;
	if (qat_own_proc(path))
		return ret;
	granted = qat_path_access(path);
	if ((granted & need) == need)
		return ret;
	/* Denial reporting lives in the fentry observer: Landlock runs before
	 * BPF LSM and a Landlock refusal never reaches this hook. */
	return ret != 0 ? ret : -EACCES;
}

/* Runs at the start of security_file_open, before Landlock. Observes the
 * attempt and records a denial; enforcement stays with Landlock and
 * qat_file_open. */
SEC("fentry/security_file_open")
int BPF_PROG(qat_observe_file_open, struct file *file)
{
	__u32 zero = 0;
	char *path = bpf_map_lookup_elem(&qat_pathbuf, &zero);
	struct qat_config *cfg;
	fmode_t mode;
	__u8 need = 0;
	__u8 granted;
	long len;

	cfg = qat_current_config();
	if (!cfg || !path || !file)
		return 0;

	len = bpf_d_path(&file->f_path, path, QAT_PATH_MAX);
	if (len < 0 || path[0] != '/')
		return 0;

	mode = BPF_CORE_READ(file, f_mode);
	if (mode & 0x1)
		need |= QAT_ALLOW_READ;
	if (mode & 0x2)
		need |= QAT_ALLOW_WRITE;
	if (mode & 0x20)
		need |= QAT_ALLOW_EXEC | QAT_ALLOW_READ;
	if (need == 0)
		need = QAT_ALLOW_READ;

	if (qat_path_hidden(path) || qat_foreign_proc(path)) {
		qat_emit(QAT_EV_FILE_OPEN, 1, 0, 0, path);
		return 0;
	}
	if (qat_own_proc(path))
		return 0;
	granted = qat_path_access(path);
	if ((granted & need) != need)
		qat_emit(QAT_EV_FILE_OPEN, 1, 0, 0, path);
	return 0;
}

SEC("lsm/socket_create")
int BPF_PROG(qat_socket_create, int family, int type, int protocol, int kern, int ret)
{
	struct qat_config *cfg;

	if (ret != 0 || kern)
		return ret;
	cfg = qat_current_config();
	if (!cfg)
		return 0;
	if (family == QAT_AF_PACKET) {
		qat_emit(QAT_EV_SOCKET_CREATE, 1, (__u16)family, 0, 0);
		return -EPERM;
	}
	if ((family == QAT_AF_INET || family == QAT_AF_INET6) &&
	    (type & 0xf) == 2) {
		qat_emit(QAT_EV_SOCKET_CREATE, 1, (__u16)family, 0, 0);
		return -EPERM;
	}
	return 0;
}

SEC("lsm/socket_connect")
int BPF_PROG(qat_socket_connect, struct socket *sock, struct sockaddr *address,
	     int addrlen, int ret)
{
	struct qat_config *cfg;
	__u16 family;

	if (ret != 0)
		return ret;
	cfg = qat_current_config();
	if (!cfg)
		return 0;
	family = BPF_CORE_READ(address, sa_family);
	/* UNIX, INET, INET6 and NETLINK are decided elsewhere or allowed;
	 * every other family is denied. */
	if (family == QAT_AF_UNIX || family == QAT_AF_INET || family == QAT_AF_INET6 ||
	    family == QAT_AF_NETLINK)
		return 0;
	qat_emit(QAT_EV_CONNECT, 1, family, 0, 0);
	return -EPERM;
}

SEC("lsm/bprm_check_security")
int BPF_PROG(qat_bprm_check, struct linux_binprm *bprm, int ret)
{
	struct qat_config *cfg;
	const char *filename;

	if (ret != 0)
		return ret;
	cfg = qat_current_config();
	if (!cfg)
		return 0;
	if (cfg->allow_process)
		return 0;
	filename = BPF_CORE_READ(bprm, filename);
	{
		__u32 zero = 0;
		char *allowed = bpf_map_lookup_elem(&qat_server_exe, &zero);
		char got[QAT_PATH_MAX];
		int i;
		int same = 1;

		if (allowed && filename &&
		    bpf_probe_read_kernel_str(got, sizeof(got), filename) > 0) {
			for (i = 0; i < QAT_PATH_MAX; i++) {
				__u32 idx = i;

				asm volatile("%0 &= 255" : "+r"(idx));
				if (got[idx] != allowed[idx]) {
					same = 0;
					break;
				}
				if (got[idx] == 0)
					break;
			}
			if (same)
				return 0;
		}
	}
	qat_emit(QAT_EV_EXEC, 1, 0, 0, filename);
	return -EPERM;
}

static __always_inline int qat_connect_allowed_v4(__u32 addr_be, __u16 port, struct qat_config *cfg)
{
	struct qat_v4_key key = {};
	__u32 port_key = port;
	__u8 first = addr_be & 0xff; /* network order: first octet is the low byte */

	if (first == 127)
		return cfg->loopback ? 1 : 0;
	key.prefixlen = 32;
	key.addr = addr_be;
	if (!bpf_map_lookup_elem(&qat_egress4, &key))
		return 0;
	return bpf_map_lookup_elem(&qat_ports, &port_key) ? 1 : 0;
}

SEC("cgroup/connect4")
int qat_connect4(struct bpf_sock_addr *ctx)
{
	struct qat_config *cfg = qat_current_config();
	__u32 addr;
	__u16 port;
	int allowed;

	if (!cfg)
		return 1;
	addr = ctx->user_ip4;
	port = bpf_ntohs((__u16)ctx->user_port);
	allowed = qat_connect_allowed_v4(addr, port, cfg);
	if (!allowed || cfg->audit_connect)
		qat_emit_connect(!allowed, QAT_AF_INET, port, (__u8 *)&addr, 4);
	return allowed ? 1 : 0;
}

SEC("cgroup/connect6")
int qat_connect6(struct bpf_sock_addr *ctx)
{
	struct qat_config *cfg = qat_current_config();
	struct qat_v6_key key = {};
	__u8 addr[16];
	__u16 port;
	__u32 port_key;
	int allowed = 0;
	int i;
	int is_v4_mapped = 1;
	int is_loopback6 = 1;

	if (!cfg)
		return 1;
	/* Read each word from the unmodified context pointer. A loop that
	 * advances a copy of ctx is rejected by the verifier. */
	{
		__u32 w0 = ctx->user_ip6[0];
		__u32 w1 = ctx->user_ip6[1];
		__u32 w2 = ctx->user_ip6[2];
		__u32 w3 = ctx->user_ip6[3];

		__builtin_memcpy(&addr[0], &w0, 4);
		__builtin_memcpy(&addr[4], &w1, 4);
		__builtin_memcpy(&addr[8], &w2, 4);
		__builtin_memcpy(&addr[12], &w3, 4);
	}
	port = bpf_ntohs((__u16)ctx->user_port);
	port_key = port;

	for (i = 0; i < 10; i++)
		if (addr[i] != 0)
			is_v4_mapped = 0;
	if (is_v4_mapped && !(addr[10] == 0xff && addr[11] == 0xff))
		is_v4_mapped = 0;
	for (i = 0; i < 15; i++)
		if (addr[i] != 0)
			is_loopback6 = 0;
	if (addr[15] != 1)
		is_loopback6 = 0;

	if (is_v4_mapped) {
		__u32 v4;

		__builtin_memcpy(&v4, &addr[12], 4);
		allowed = qat_connect_allowed_v4(v4, port, cfg);
	} else if (is_loopback6) {
		allowed = cfg->loopback ? 1 : 0;
	} else {
		key.prefixlen = 128;
		__builtin_memcpy(key.addr, addr, 16);
		if (bpf_map_lookup_elem(&qat_egress6, &key) &&
		    bpf_map_lookup_elem(&qat_ports, &port_key))
			allowed = 1;
	}
	if (!allowed || cfg->audit_connect)
		qat_emit_connect(!allowed, QAT_AF_INET6, port, addr, 16);
	return allowed ? 1 : 0;
}
