// The part of Leakky's Linux sensor that runs in the kernel. It only
// watches: it can't block or change anything.
//
// It reports programs starting and ending, files being opened, created,
// renamed and deleted, programs reading each other's memory, and network
// connections, as small records in a ring buffer that src/kernel.rs reads.
// The record layout must match the parser there. How much each program sent
// and received is added up in a map. What was sent is never looked at.
//
// Needs kernel 5.17+ with BTF (Ubuntu 24.04, Debian 12). The structs below
// name only the fields used; the loader fixes up their positions for the
// running kernel (CO-RE).

typedef unsigned char u8;
typedef unsigned short u16;
typedef unsigned int u32;
typedef int s32;
typedef unsigned long long u64;
typedef long long s64;

#define SEC(name) __attribute__((section(name), used))
#define INLINE static __attribute__((always_inline))
#define __uint(name, val) int(*name)[val]
#define __type(name, val) typeof(val) *name

// Some of the calls below are only allowed in programs that say GPL.
char LICENSE[] SEC("license") = "Dual MIT/GPL";

static void *(*map_lookup)(void *map, const void *key) = (void *)1;
static long (*map_update)(void *map, const void *key, const void *value, u64 flags) = (void *)2;
static long (*map_delete)(void *map, const void *key) = (void *)3;
static u64 (*get_pid_tgid)(void) = (void *)14;
static long (*read_user)(void *dst, u32 size, const void *from) = (void *)112;
static long (*read_kernel)(void *dst, u32 size, const void *from) = (void *)113;
static long (*read_kernel_str)(void *dst, u32 size, const void *from) = (void *)115;
static u64 (*boot_ns)(void) = (void *)125;
static long (*ring_output)(void *ring, void *data, u64 size, u64 flags) = (void *)130;
static struct task_struct *(*current_task)(void) = (void *)158;
static long (*loop)(u32 times, void *step, void *ctx, u64 flags) = (void *)181;
static long (*func_ret)(void *ctx, u64 *value) = (void *)184;

#pragma clang attribute push(__attribute__((preserve_access_index)), apply_to = record)
struct qstr { const u8 *name; };
struct inode { u16 i_mode; };
struct dentry { struct dentry *d_parent; struct qstr d_name; };
struct vfsmount { struct dentry *mnt_root; };
struct mount { struct mount *mnt_parent; struct dentry *mnt_mountpoint; struct vfsmount mnt; };
struct path { struct vfsmount *mnt; struct dentry *dentry; };
struct file { u32 f_mode; u32 f_flags; struct inode *f_inode; struct path f_path; };
struct fs_struct { struct path pwd; };
struct mm_struct {
	unsigned long arg_start, arg_end, env_start, env_end;
	struct file *exe_file;
};
typedef struct { u32 val; } kuid_t;
struct cred { kuid_t euid; };
typedef struct { int counter; } atomic_t;
struct signal_struct { atomic_t live; };
struct hlist_node { struct hlist_node *next; };
struct hlist_head { struct hlist_node *first; };
struct pid { struct hlist_head tasks[4]; };
struct proc_inode { struct pid *pid; struct inode vfs_inode; };
struct in6_addr { u8 in6_u[16]; };
struct sock_common {
	u32 skc_daddr, skc_rcv_saddr;
	u16 skc_dport, skc_num, skc_family;
	struct in6_addr skc_v6_daddr, skc_v6_rcv_saddr;
};
struct sock { struct sock_common __sk_common; u16 sk_protocol; };
struct msghdr { void *msg_name; };
struct task_struct {
	struct hlist_node pid_links[4];
	s32 pid, tgid;
	int exit_code;
	u64 start_boottime;
	struct task_struct *real_parent, *group_leader;
	const struct cred *cred;
	struct mm_struct *mm;
	struct fs_struct *fs;
	struct signal_struct *signal;
};
#pragma clang attribute pop

#define READ(dst, src) read_kernel(&(dst), sizeof(dst), __builtin_preserve_access_index(&(src)))

enum kind {
	EXEC = 1,  // payload: the program's path. ARGS, ENV and CWD came before.
	ARGS,
	ENV,
	CWD,
	FORK,      // aux: the child's pid
	EXIT,      // aux: exit status
	OPEN,      // aux: 1 read, 2 write, 4 newly created
	UNLINK,    // these five wait for RESULT
	RENAME_FROM,
	RENAME_TO,
	LINK,
	SYMLINK,
	RESULT,    // aux: 0 or an error
	MEMORY,    // aux: whose memory the program may now read
	ENVIRON,   // aux: whose environment it opened
	CONNECT,   // aux: 6 TCP, 17 UDP; payload: struct conn
	TRAFFIC,   // payload: struct traffic
};
#define TRUNCATED 1u

struct rec {
	u64 ts;
	u32 kind, tid, pid, ppid;
	u32 start; // tells apart programs that had the same pid
	u32 uid;
	s32 aux;
	u32 flags;
};

// Both ends of a connection. IPv4 addresses are written as ::ffff:1.2.3.4.
struct conn {
	u8 local[16], remote[16];
	u16 lport, rport; // rport in network order
};

// What a program has sent and received since it started.
struct traffic {
	u64 ts, out, in;
	u32 ppid, start, uid, pad;
};

#define PATH_ROOM 4096
#define NAME_ROOM 256
#define DATA_ROOM 8192

struct scratch {
	u32 busy;
	// Where a walk up a path has got to. Kept here, not in local variables:
	// the kernel's checker would follow every value those could have.
	u32 off;  // where the next name goes
	u32 top;  // where the first folder's name starts
	u32 done;
	struct vfsmount *vfs;
	struct dentry *d;
	struct rec h;
	u8 data[DATA_ROOM + NAME_ROOM];
};

#define SLOTS 4
struct {
	__uint(type, 6); // per-CPU array
	__uint(max_entries, SLOTS);
	__type(key, u32);
	__type(value, struct scratch);
} SCRATCH SEC(".maps");

struct {
	__uint(type, 27); // ring buffer
	__uint(max_entries, 8 << 20);
} EVENTS SEC(".maps");

struct {
	__uint(type, 6); // per-CPU array: records that didn't fit, NETWORK or OTHER
	__uint(max_entries, 2);
	__type(key, u32);
	__type(value, u64);
} LOST SEC(".maps");

struct {
	__uint(type, 2); // array: Leakky's own pid, so it doesn't watch itself
	__uint(max_entries, 1);
	__type(key, u32);
	__type(value, u32);
} OWN SEC(".maps");

struct {
	__uint(type, 1); // hash: by pid
	__uint(max_entries, 16384);
	__type(key, u32);
	__type(value, struct traffic);
} TRAFFIC_BY SEC(".maps");

struct {
	__uint(type, 9); // LRU hash: who asked for a connection that isn't open yet
	__uint(max_entries, 16384);
	__type(key, u64);
	__type(value, struct rec);
} ASKED SEC(".maps");

struct {
	__uint(type, 9); // LRU hash: TCP connections already reported
	__uint(max_entries, 65536);
	__type(key, u64);
	__type(value, u32);
} REPORTED SEC(".maps");

struct peer { u8 addr[16]; u32 pid, start, port; };
struct {
	__uint(type, 9); // LRU hash: when a program last sent there over UDP
	__uint(max_entries, 16384);
	__type(key, struct peer);
	__type(value, u64);
} PEERS SEC(".maps");

enum { OTHER, NETWORK }; // keys of LOST

INLINE void lost(u32 what)
{
	u64 *n = map_lookup(&LOST, &what);
	if (n)
		__sync_fetch_and_add(n, 1);
}

INLINE int ours(void)
{
	u32 zero = 0;
	u32 *pid = map_lookup(&OWN, &zero);
	return pid && *pid == (u32)(get_pid_tgid() >> 32);
}

// A working area on this CPU. Another task can take over the CPU while one is
// in use, so there are a few and each is marked while it's taken.
INLINE struct scratch *take(u32 what)
{
	for (u32 i = 0; i < SLOTS; i++) {
		u32 k = i;
		struct scratch *s = map_lookup(&SCRATCH, &k);
		if (!s)
			return 0;
		if (!__sync_lock_test_and_set(&s->busy, 1))
			return s;
	}
	lost(what);
	return 0;
}

INLINE void head(struct rec *h, u32 kind, s32 aux)
{
	struct task_struct *t = current_task();
	u64 id = get_pid_tgid();
	h->ts = boot_ns();
	h->kind = kind;
	h->tid = (u32)id;
	h->pid = id >> 32;
	h->ppid = t->real_parent->tgid;
	h->start = t->group_leader->start_boottime >> 20;
	h->uid = t->cred->euid.val;
	h->aux = aux;
	h->flags = 0;
}

INLINE void start(struct scratch *s, u32 kind, s32 aux)
{
	head(&s->h, kind, aux);
}

INLINE void give_back(struct scratch *s)
{
	__sync_lock_test_and_set(&s->busy, 0);
}

INLINE void send(struct scratch *s, u32 len)
{
	if (len > DATA_ROOM)
		len = DATA_ROOM;
	if (ring_output(&EVENTS, &s->h, sizeof(s->h) + len, 0))
		lost(s->h.kind == CONNECT || s->h.kind == TRAFFIC ? NETWORK : OTHER);
}

// One step up from s->d. Returns 1 to stop.
static __attribute__((noinline)) long up(u32 i, struct scratch **ctx)
{
	struct scratch *w = *ctx;
	struct dentry *root = 0, *parent = 0;
	const u8 *name = 0;
	// Not in READ: that looks fields up in the kernel's own structs.
	struct vfsmount *vfs = w->vfs;
	struct dentry *d = w->d;
	READ(root, vfs->mnt_root);
	if (d == root) {
		// Top of this disk: carry on where it's mounted.
		struct mount *m = (void *)vfs -
			(u64)__builtin_preserve_access_index(&((struct mount *)0)->mnt);
		struct mount *on = 0;
		struct dentry *at = 0;
		READ(on, m->mnt_parent);
		if (!on || on == m) {
			w->done = 1;
			return 1;
		}
		READ(at, m->mnt_mountpoint);
		w->d = at;
		w->vfs = __builtin_preserve_access_index(&on->mnt);
		return 0;
	}
	READ(parent, d->d_parent);
	if (!parent || parent == d) { // not part of any folder
		w->done = 1;
		return 1;
	}
	READ(name, d->d_name.name);
	u32 off = w->off;
	if (off >= PATH_ROOM - NAME_ROOM)
		return 1;
	long n = read_kernel_str(&w->data[off], NAME_ROOM, name);
	if (n <= 0 || n > NAME_ROOM)
		return 1;
	w->top = off;
	w->off = off + n;
	w->d = parent;
	return 0;
}

// Write the names that make up a path into s->data, last one first, each
// ending in a zero byte. Returns the length; *top is where the first
// folder's name starts.
INLINE u32 names(struct scratch *s, struct vfsmount *vfs, struct dentry *d, u32 *top)
{
	s->off = s->top = s->done = 0;
	s->vfs = vfs;
	s->d = d;
	loop(128, up, &s, 0);
	if (!s->done)
		s->h.flags |= TRUNCATED;
	*top = s->top;
	return s->off;
}

INLINE void send_path(struct scratch *s, u32 kind, struct vfsmount *vfs, struct dentry *d)
{
	u32 top;
	start(s, kind, 0);
	send(s, names(s, vfs, d, &top));
}

// Copy a program's arguments or environment. Leakky keeps only LD_PRELOAD and
// LD_AUDIT of the environment: the rest is dropped as soon as it's read.
INLINE void send_strings(struct scratch *s, u32 kind, unsigned long from, unsigned long to)
{
	start(s, kind, 0);
	u64 len = to > from ? to - from : 0;
	if (len > DATA_ROOM) {
		len = DATA_ROOM;
		s->h.flags |= TRUNCATED;
	}
	if (read_user(s->data, len, (void *)from)) {
		len = 0;
		s->h.flags |= TRUNCATED;
	}
	send(s, len);
}

// Report this program's traffic so far, while it's still the same program.
INLINE void send_traffic(struct scratch *s)
{
	u32 pid = get_pid_tgid() >> 32;
	struct traffic *n = map_lookup(&TRAFFIC_BY, &pid);
	if (!n)
		return;
	start(s, TRAFFIC, 0);
	*(struct traffic *)s->data = *n;
	send(s, sizeof(*n));
}

SEC("tp_btf/sched_process_exec")
int on_exec(u64 *ctx)
{
	struct task_struct *t = (void *)ctx[0];
	struct path p = {};
	struct file *exe = 0;
	if (ours())
		return 0;
	struct scratch *s = take(OTHER);
	if (!s)
		return 0;
	send_traffic(s);
	struct mm_struct *mm = t->mm;
	send_strings(s, ARGS, mm->arg_start, mm->arg_end);
	send_strings(s, ENV, mm->env_start, mm->env_end);
	struct fs_struct *fs = t->fs;
	READ(p.mnt, fs->pwd.mnt);
	READ(p.dentry, fs->pwd.dentry);
	send_path(s, CWD, p.mnt, p.dentry);
	READ(exe, mm->exe_file);
	READ(p.mnt, exe->f_path.mnt);
	READ(p.dentry, exe->f_path.dentry);
	send_path(s, EXEC, p.mnt, p.dentry);
	give_back(s);
	return 0;
}

SEC("tp_btf/sched_process_fork")
int on_fork(u64 *ctx)
{
	struct task_struct *child = (void *)ctx[1];
	if (child->pid != child->tgid) // a thread
		return 0;
	struct scratch *s = take(OTHER);
	if (s) {
		start(s, FORK, child->tgid);
		send(s, 0);
		give_back(s);
	}
	return 0;
}

SEC("tp_btf/sched_process_exit")
int on_exit(u64 *ctx)
{
	struct task_struct *t = (void *)ctx[0];
	if (t->signal->live.counter) // other threads are still running
		return 0;
	u32 pid = t->tgid;
	struct scratch *s = take(map_lookup(&TRAFFIC_BY, &pid) ? NETWORK : OTHER);
	if (s)
		send_traffic(s);
	// Before EXIT is sent: seen after it, this would look like a new program's.
	map_delete(&TRAFFIC_BY, &pid);
	if (s) {
		start(s, EXIT, t->exit_code);
		send(s, 0);
		give_back(s);
	}
	return 0;
}

SEC("fentry/security_file_open")
int on_open(u64 *ctx)
{
	struct file *f = (void *)ctx[0];
	u32 mode = f->f_mode, top;
	if ((f->f_inode->i_mode & 0170000) != 0100000) // ordinary files only
		return 0;
	if ((f->f_flags & 0x20) || ours()) // 0x20: to run it, which EXEC reports
		return 0;
	struct scratch *s = take(OTHER);
	if (!s)
		return 0;
	start(s, OPEN, (mode & 3) | (mode & 0x100000 ? 4 : 0));
	u32 len = names(s, f->f_path.mnt, f->f_path.dentry, &top);
	// Reading programs and libraries is most of what a computer does, and
	// nothing private is there.
	u8 *t = &s->data[top & (PATH_ROOM - 1)];
	int dull = (t[0] == 'u' && t[1] == 's' && t[2] == 'r' && !t[3]) ||
		   (t[0] == 's' && t[1] == 'y' && t[2] == 's' && !t[3]) ||
		   (t[0] == 'p' && t[1] == 'r' && t[2] == 'o' && t[3] == 'c' && !t[4]) ||
		   (t[0] == 's' && t[1] == 'n' && t[2] == 'a' && t[3] == 'p' && !t[4]);
	if (!dull || (mode & 2))
		send(s, len);
	give_back(s);
	return 0;
}

SEC("fentry/security_path_unlink")
int on_unlink(u64 *ctx)
{
	const struct path *dir = (void *)ctx[0];
	struct scratch *s = ours() ? 0 : take(OTHER);
	if (s) {
		send_path(s, UNLINK, dir->mnt, (void *)ctx[1]);
		give_back(s);
	}
	return 0;
}

SEC("fentry/security_path_rename")
int on_rename(u64 *ctx)
{
	const struct path *from = (void *)ctx[0], *to = (void *)ctx[2];
	struct scratch *s = ours() ? 0 : take(OTHER);
	if (s) {
		send_path(s, RENAME_FROM, from->mnt, (void *)ctx[1]);
		send_path(s, RENAME_TO, to->mnt, (void *)ctx[3]);
		give_back(s);
	}
	return 0;
}

SEC("fentry/security_path_link")
int on_link(u64 *ctx)
{
	const struct path *dir = (void *)ctx[1];
	struct scratch *s = ours() ? 0 : take(OTHER);
	if (s) {
		send_path(s, LINK, dir->mnt, (void *)ctx[2]);
		give_back(s);
	}
	return 0;
}

SEC("fentry/security_path_symlink")
int on_symlink(u64 *ctx)
{
	const struct path *dir = (void *)ctx[0];
	struct scratch *s = ours() ? 0 : take(OTHER);
	if (s) {
		send_path(s, SYMLINK, dir->mnt, (void *)ctx[1]);
		give_back(s);
	}
	return 0;
}

// Did it work? The kernel asks "may this be deleted?" before it knows.
INLINE int result(void *ctx)
{
	u64 ret = 0;
	if (ours() || func_ret(ctx, &ret))
		return 0;
	struct scratch *s = take(OTHER);
	if (s) {
		start(s, RESULT, (s32)ret);
		send(s, 0);
		give_back(s);
	}
	return 0;
}

SEC("fexit/vfs_unlink")
int unlinked(u64 *ctx) { return result(ctx); }
SEC("fexit/vfs_rename")
int renamed(u64 *ctx) { return result(ctx); }
SEC("fexit/vfs_link")
int linked(u64 *ctx) { return result(ctx); }
SEC("fexit/vfs_symlink")
int symlinked(u64 *ctx) { return result(ctx); }

// Programs looking into other programs. What they hold in memory and in
// their environment includes passwords and keys.
INLINE void accessed(u32 kind, s32 whose)
{
	if (whose <= 0 || whose == (s32)(get_pid_tgid() >> 32) || ours())
		return;
	struct scratch *s = take(OTHER);
	if (s) {
		start(s, kind, whose);
		send(s, 0);
		give_back(s);
	}
}

// Every way to another program's memory asks here: debugging it,
// /proc/<pid>/mem and process_vm_readv.
SEC("fexit/security_ptrace_access_check")
int on_memory(u64 *ctx)
{
	struct task_struct *t = (void *)ctx[0];
	u32 mode = ctx[1];
	u64 ret = 0;
	// 2: full access, not just a look at its state. 4: only asking.
	if (!(mode & 2) || (mode & 4) || func_ret(ctx, &ret) || (s32)ret)
		return 0;
	accessed(MEMORY, t->tgid);
	return 0;
}

SEC("fexit/environ_open") // /proc/<pid>/environ
int on_environ(u64 *ctx)
{
	void *inode = (void *)ctx[0];
	u64 ret = 0;
	if (func_ret(ctx, &ret) || (s32)ret)
		return 0;
	// From the file to the process it's about. Its number in the path may
	// be a container's own.
	struct proc_inode *p = inode -
		(u64)__builtin_preserve_access_index(&((struct proc_inode *)0)->vfs_inode);
	struct pid *pid = 0;
	struct hlist_node *first = 0;
	struct mm_struct *mm = 0;
	s32 tgid = 0;
	READ(pid, p->pid);
	READ(first, pid->tasks[0].first);
	if (!first)
		return 0;
	struct task_struct *t = (void *)first -
		(u64)__builtin_preserve_access_index(&((struct task_struct *)0)->pid_links[0]);
	READ(mm, t->mm);
	READ(tgid, t->tgid);
	if (mm) // the kernel's own have none
		accessed(ENVIRON, tgid);
	return 0;
}

// --- Network ---

INLINE void v4(u8 *to, u32 addr)
{
	u32 *a = (u32 *)to;
	a[0] = a[1] = 0;
	a[2] = __builtin_bswap32(0xffff);
	a[3] = addr;
}

INLINE int is_v4(const u8 *addr)
{
	const u32 *a = (const u32 *)addr;
	return !a[0] && !a[1] && a[2] == __builtin_bswap32(0xffff);
}

// This computer itself, or the cable it's on: not the network.
INLINE int near(const u8 *b)
{
	const u32 *a = (const u32 *)b;
	if (is_v4(b))
		return b[12] == 127 || a[3] == 0 || (b[12] == 169 && b[13] == 254);
	if (!a[0] && !a[1] && !a[2])
		return a[3] == 0 || a[3] == __builtin_bswap32(1);
	return b[0] == 0xfe && (b[1] & 0xc0) == 0x80;
}

INLINE void ends(struct conn *c, struct sock *sk)
{
	u16 family = 0;
	READ(family, sk->__sk_common.skc_family);
	READ(c->lport, sk->__sk_common.skc_num);
	READ(c->rport, sk->__sk_common.skc_dport);
	if (family == 10) {
		READ(c->remote, sk->__sk_common.skc_v6_daddr);
		READ(c->local, sk->__sk_common.skc_v6_rcv_saddr);
	} else {
		u32 a = 0;
		READ(a, sk->__sk_common.skc_daddr);
		v4(c->remote, a);
		READ(a, sk->__sk_common.skc_rcv_saddr);
		v4(c->local, a);
	}
}

INLINE void count(u64 out, u64 in)
{
	u32 pid = get_pid_tgid() >> 32;
	struct traffic *n = map_lookup(&TRAFFIC_BY, &pid);
	if (!n) {
		struct task_struct *t = current_task();
		struct traffic new = {};
		new.ppid = t->real_parent->tgid;
		new.start = t->group_leader->start_boottime >> 20;
		new.uid = t->cred->euid.val;
		map_update(&TRAFFIC_BY, &pid, &new, 1);
		n = map_lookup(&TRAFFIC_BY, &pid);
		if (!n) {
			lost(NETWORK);
			return;
		}
	}
	n->ts = boot_ns();
	__sync_fetch_and_add(&n->out, out);
	__sync_fetch_and_add(&n->in, in);
}

INLINE void connected(const struct rec *who, s32 proto, const struct conn *c)
{
	struct scratch *s = take(NETWORK);
	if (!s)
		return;
	if (who)
		s->h = *who;
	else
		start(s, CONNECT, proto);
	s->h.ts = boot_ns();
	*(struct conn *)s->data = *c;
	send(s, sizeof(*c));
	give_back(s);
}

// Not a program: the kernel's own work, such as network drives.
INLINE int kernels(void)
{
	return !current_task()->mm;
}

SEC("tp_btf/inet_sock_set_state")
int on_state(u64 *ctx)
{
	struct sock *sk = (void *)ctx[0];
	int old = ctx[1], new = ctx[2];
	u64 key = ctx[0];
	u32 yes = 1;
	if (sk->sk_protocol != 6)
		return 0;
	if (new == 2) { // asked for
		struct rec who;
		if (ours() || kernels())
			return 0;
		head(&who, CONNECT, 6);
		map_update(&ASKED, &key, &who, 0);
	} else if (new == 1 && old == 2) { // open; any program may be running now
		struct rec *who = map_lookup(&ASKED, &key);
		if (!who)
			return 0;
		struct conn c = {};
		ends(&c, sk);
		if (!near(c.remote) && !map_lookup(&REPORTED, &key)) {
			connected(who, 6, &c);
			map_update(&REPORTED, &key, &yes, 0);
		}
		map_delete(&ASKED, &key);
	} else if (new == 7) { // closed
		map_delete(&ASKED, &key);
		map_delete(&REPORTED, &key);
	}
	return 0;
}

INLINE int tcp_sent(u64 *ctx)
{
	struct sock *sk = (void *)ctx[0];
	u64 key = ctx[0], ret = 0;
	u32 yes = 1;
	if (func_ret(ctx, &ret) || (s32)ret <= 0 || ours() || kernels())
		return 0;
	struct conn c = {};
	ends(&c, sk);
	if (near(c.remote))
		return 0;
	// Connections opened before Leakky started, or by the other side.
	if (!map_lookup(&REPORTED, &key)) {
		connected(0, 6, &c);
		map_update(&REPORTED, &key, &yes, 0);
	}
	count((u32)ret, 0);
	return 0;
}

SEC("fexit/tcp_sendmsg_locked")
int on_tcp_send(u64 *ctx) { return tcp_sent(ctx); }
SEC("fexit/tcp_sendpage") // sendfile, before kernel 6.5
int on_tcp_sendpage(u64 *ctx) { return tcp_sent(ctx); }

SEC("fexit/mptcp_sendmsg") // over several TCP connections, reported above
int on_mptcp_send(u64 *ctx)
{
	u64 ret = 0;
	struct conn c = {};
	if (func_ret(ctx, &ret) || (s32)ret <= 0 || ours() || kernels())
		return 0;
	ends(&c, (void *)ctx[0]);
	if (!near(c.remote))
		count((u32)ret, 0);
	return 0;
}

SEC("fentry/tcp_cleanup_rbuf")
int on_tcp_receive(u64 *ctx)
{
	s32 n = ctx[1];
	struct conn c = {};
	if (n <= 0 || ours() || kernels())
		return 0;
	ends(&c, (void *)ctx[0]);
	if (!near(c.remote))
		count(0, n);
	return 0;
}

INLINE int udp_sent(u64 *ctx, int v6)
{
	struct sock *sk = (void *)ctx[0];
	struct msghdr *msg = (void *)ctx[1];
	u64 ret = 0;
	void *to = 0;
	if (func_ret(ctx, &ret) || (s32)ret <= 0 || ours() || kernels())
		return 0;
	struct conn c = {};
	ends(&c, sk);
	READ(to, msg->msg_name);
	if (to) { // sockaddr_in(6): family, port, then the address
		read_kernel(&c.rport, 2, to + 2);
		if (v6) {
			read_kernel(c.remote, 16, to + 8);
		} else {
			u32 a = 0;
			read_kernel(&a, 4, to + 4);
			v4(c.remote, a);
		}
	}
	// The kernel passes IPv4 on from one function to the other.
	if ((v6 && is_v4(c.remote)) || near(c.remote))
		return 0;
	struct peer p = {};
	struct task_struct *t = current_task();
	__builtin_memcpy(p.addr, c.remote, 16);
	p.pid = get_pid_tgid() >> 32;
	p.start = t->group_leader->start_boottime >> 20;
	p.port = c.rport;
	u64 now = boot_ns(), *last = map_lookup(&PEERS, &p);
	// UDP has no connections. After a minute of silence it's a new one.
	if (!last || now - *last > 60000000000ull)
		connected(0, 17, &c);
	map_update(&PEERS, &p, &now, 0);
	count((u32)ret, 0);
	return 0;
}

SEC("fexit/udp_sendmsg")
int on_udp_send(u64 *ctx) { return udp_sent(ctx, 0); }
SEC("fexit/udpv6_sendmsg")
int on_udp6_send(u64 *ctx) { return udp_sent(ctx, 1); }

SEC("fentry/skb_consume_udp")
int on_udp_receive(u64 *ctx)
{
	s32 n = ctx[2];
	struct conn c = {};
	if (n <= 0 || ours() || kernels())
		return 0;
	ends(&c, (void *)ctx[0]);
	// Without a fixed other end its address is zero, which isn't near.
	u32 *a = (u32 *)c.remote;
	if (a[3] && near(c.remote))
		return 0;
	count(0, n);
	return 0;
}
