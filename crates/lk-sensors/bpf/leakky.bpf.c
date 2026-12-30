// The part of Leakky's Linux sensor that runs in the kernel. It only
// watches: it can't block or change anything.
//
// It reports programs starting and ending, and files being opened, created,
// renamed and deleted, as small records in a ring buffer that
// src/kernel.rs reads. The record layout must match the parser there.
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
struct task_struct {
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
	__uint(type, 6); // per-CPU array: records that didn't fit
	__uint(max_entries, 1);
	__type(key, u32);
	__type(value, u64);
} LOST SEC(".maps");

struct {
	__uint(type, 2); // array: Leakky's own pid, so it doesn't watch itself
	__uint(max_entries, 1);
	__type(key, u32);
	__type(value, u32);
} OWN SEC(".maps");

INLINE void lost(void)
{
	u32 zero = 0;
	u64 *n = map_lookup(&LOST, &zero);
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
INLINE struct scratch *take(void)
{
	for (u32 i = 0; i < SLOTS; i++) {
		u32 k = i;
		struct scratch *s = map_lookup(&SCRATCH, &k);
		if (!s)
			return 0;
		if (!__sync_lock_test_and_set(&s->busy, 1))
			return s;
	}
	lost();
	return 0;
}

INLINE void start(struct scratch *s, u32 kind, s32 aux)
{
	struct task_struct *t = current_task();
	u64 id = get_pid_tgid();
	s->h.ts = boot_ns();
	s->h.kind = kind;
	s->h.tid = (u32)id;
	s->h.pid = id >> 32;
	s->h.ppid = t->real_parent->tgid;
	s->h.start = t->group_leader->start_boottime >> 20;
	s->h.uid = t->cred->euid.val;
	s->h.aux = aux;
	s->h.flags = 0;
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
		lost();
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

SEC("tp_btf/sched_process_exec")
int on_exec(u64 *ctx)
{
	struct task_struct *t = (void *)ctx[0];
	struct path p = {};
	struct file *exe = 0;
	if (ours())
		return 0;
	struct scratch *s = take();
	if (!s)
		return 0;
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
	struct scratch *s = take();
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
	struct scratch *s = take();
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
	struct scratch *s = take();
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
	struct scratch *s = ours() ? 0 : take();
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
	struct scratch *s = ours() ? 0 : take();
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
	struct scratch *s = ours() ? 0 : take();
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
	struct scratch *s = ours() ? 0 : take();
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
	struct scratch *s = take();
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
