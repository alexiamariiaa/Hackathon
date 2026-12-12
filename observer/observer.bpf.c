#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>
#include "observer.h"

#define NSEC_PER_USEC 1000ULL
#define NSEC_PER_MSEC 1000000ULL
#define NSEC_PER_SEC 1000000000ULL

/* TASK_RUNNING: a task switched out in this state was preempted. */
#define TASK_RUNNING_STATE 0
/* TASK_DEAD: the last switch-out of an exiting thread. */
#define TASK_DEAD_STATE 0x80

char LICENSE[] SEC("license") = "Dual BSD/GPL";

/* Kept for compatibility; the observed set lives in the targets map. */
const volatile __u32 target_tgid;
/* Emit a slow_syscall event for syscalls longer than this (0 = off). */
const volatile __u64 alert_ns;
/* Also observe processes forked by an observed process. */
const volatile bool follow_children;
/* Stop a target right after exec() until user space attached its uprobe. */
const volatile bool stop_on_exec;
const volatile __u32 page_size = 4096;

/* Children that could not be followed (targets map or ring buffer full). */
__u64 follow_failures;

#define SIGSTOP_NR 19

/* Syscall entry time per thread */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 16384);
	__type(key, __u64);   /* pid_tgid */
	__type(value, __u64); /* entry time, ns */
} syscall_start SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct syscall_stats);
} stats SEC(".maps");

/* ---- bonus maps ---------------------------------------------------- */

/* Observed processes (tgid -> 1), filled by user space and on fork. */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, MAX_TARGETS);
	__type(key, __u32);
	__type(value, __u8);
} targets SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_HASH);
	__uint(max_entries, MAX_TARGETS);
	__type(key, __u32); /* tgid */
	__type(value, struct ext_stats);
} ext SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 8192);
	__type(key, struct sc_key);
	__type(value, struct sc_val);
} per_syscall SEC(".maps");

/* Syscall number -> enum sc_class, filled by user space. */
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, MAX_SYSCALL_NR);
	__type(key, __u32);
	__type(value, __u8);
} sc_class SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 16384);
	__type(key, __u32); /* tid */
	__type(value, struct tstate);
} threads SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, MAX_TARGETS);
	__type(key, __u32); /* tgid */
	__type(value, struct rss_val);
} rss SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 256 * 1024);
} events SEC(".maps");

static const struct ext_stats zero_ext;
static const struct tstate zero_tstate;

static __always_inline bool is_target_tgid(__u32 tgid)
{
	return bpf_map_lookup_elem(&targets, &tgid) != NULL;
}

static __always_inline bool is_target(__u64 pid_tgid)
{
	return is_target_tgid(pid_tgid >> 32);
}

static __always_inline struct syscall_stats *this_cpu_stats(void)
{
	__u32 zero = 0;

	return bpf_map_lookup_elem(&stats, &zero);
}

static __always_inline __u32 duration_bucket(__u64 ns)
{
	if (ns < 10 * NSEC_PER_USEC)
		return 0;
	if (ns < 100 * NSEC_PER_USEC)
		return 1;
	if (ns < NSEC_PER_MSEC)
		return 2;
	if (ns < 10 * NSEC_PER_MSEC)
		return 3;
	return SYSCALL_HIST_BUCKETS - 1;
}

/* ---- bonus helpers ------------------------------------------------- */

static __always_inline __u32 log2_bucket(__u64 v)
{
	__u32 r = 0;

	if (v >> 32) { v >>= 32; r += 32; }
	if (v >> 16) { v >>= 16; r += 16; }
	if (v >> 8) { v >>= 8; r += 8; }
	if (v >> 4) { v >>= 4; r += 4; }
	if (v >> 2) { v >>= 2; r += 2; }
	if (v >> 1) { r += 1; }
	return r < LOG2_BUCKETS ? r : LOG2_BUCKETS - 1;
}

static __always_inline void hist_add(__u64 *hist, __u64 ns)
{
	__u32 b = log2_bucket(ns);

	if (b < LOG2_BUCKETS)
		hist[b]++;
}

static __always_inline struct ext_stats *get_ext(__u32 tgid)
{
	struct ext_stats *e = bpf_map_lookup_elem(&ext, &tgid);

	if (e)
		return e;
	bpf_map_update_elem(&ext, &tgid, &zero_ext, BPF_NOEXIST);
	return bpf_map_lookup_elem(&ext, &tgid);
}

/* Thread state; created as "running now" for the current thread. */
static __always_inline struct tstate *get_tstate(__u32 tid, __u32 tgid,
						 bool running, __u64 now)
{
	struct tstate *t = bpf_map_lookup_elem(&threads, &tid);

	if (t)
		return t;
	bpf_map_update_elem(&threads, &tid, &zero_tstate, BPF_NOEXIST);
	t = bpf_map_lookup_elem(&threads, &tid);
	if (!t)
		return NULL;
	t->tgid = tgid;
	if (running) {
		t->on_cpu = 1;
		t->on_ts = now;
	} else {
		t->off_ts = now; /* first seen while off CPU */
	}
	return t;
}

/* ---- syscalls ------------------------------------------------------ */

SEC("tracepoint/raw_syscalls/sys_enter")
int on_sys_enter(struct trace_event_raw_sys_enter *ctx)
{
	__u64 pid_tgid = bpf_get_current_pid_tgid();
	struct syscall_stats *s;
	struct ext_stats *e;
	struct tstate *t;
	__u64 ts;

	if (!is_target(pid_tgid))
		return 0;

	ts = bpf_ktime_get_ns();
	if (bpf_map_update_elem(&syscall_start, &pid_tgid, &ts, BPF_ANY)) {
		s = this_cpu_stats();
		if (s)
			s->start_failures++;
		e = get_ext(pid_tgid >> 32);
		if (e)
			e->sc_start_failures++;
	}

	/* bonus: snapshot per-thread counters to explain slow syscalls */
	t = get_tstate((__u32)pid_tgid, pid_tgid >> 32, true, ts);
	if (t) {
		t->sc_start = ts;
		t->sc_nr = (__u32)ctx->id;
		t->snap_blocked_ns = t->blocked_ns;
		t->snap_runq_ns = t->runq_ns;
		t->snap_preemptions = t->preemptions;
		t->snap_migrations = t->migrations;
		t->snap_faults = t->faults;
		t->snap_voluntary = t->voluntary;
	}
	return 0;
}

static __always_inline void account_syscall_ext(__u64 pid_tgid, __u32 nr,
						long ret, __u64 duration,
						bool matched)
{
	__u32 tgid = pid_tgid >> 32, tid = (__u32)pid_tgid;
	struct sc_key key = { .tgid = tgid, .nr = nr };
	struct ext_stats *e = get_ext(tgid);
	struct sc_val *v;
	struct tstate *t;
	struct event *ev;
	__u8 *cls;

	if (!e)
		return;
	if (!matched) {
		e->sc_unmatched++;
		return;
	}

	e->sc_hist[duration_bucket(duration)]++;
	hist_add(e->sc_log2, duration);
	if (ret < 0)
		e->sc_errors++;

	/* per-syscall breakdown */
	v = bpf_map_lookup_elem(&per_syscall, &key);
	if (!v) {
		struct sc_val zero = {};

		bpf_map_update_elem(&per_syscall, &key, &zero, BPF_NOEXIST);
		v = bpf_map_lookup_elem(&per_syscall, &key);
	}
	if (v) {
		__sync_fetch_and_add(&v->count, 1);
		__sync_fetch_and_add(&v->total_ns, duration);
		if (ret < 0)
			__sync_fetch_and_add(&v->errors, 1);
		if (duration > v->max_ns)
			v->max_ns = duration; /* racy max, good enough */
	}

	/* I/O classification */
	cls = bpf_map_lookup_elem(&sc_class, &nr);
	if (cls && *cls != SC_OTHER) {
		if (ret < 0) {
			e->io_errors++;
		} else if (*cls == SC_READ) {
			e->read_ops++;
			e->read_bytes += ret;
		} else if (*cls == SC_WRITE) {
			e->write_ops++;
			e->write_bytes += ret;
		} else if (*cls == SC_READ_MSGS) {
			e->read_ops++;
		} else if (*cls == SC_WRITE_MSGS) {
			e->write_ops++;
		} else {
			e->sync_ops++;
		}
		hist_add(e->io_log2, duration);
	}

	/* latency alert with root-cause evidence */
	if (!alert_ns || duration < alert_ns)
		return;
	t = bpf_map_lookup_elem(&threads, &tid);
	ev = bpf_ringbuf_reserve(&events, sizeof(*ev), 0);
	if (!ev)
		return;
	__builtin_memset(ev, 0, sizeof(*ev));
	ev->type = EV_SLOW_SYSCALL;
	ev->tgid = tgid;
	ev->tid = tid;
	ev->sc_nr = nr;
	ev->ts = bpf_ktime_get_ns();
	ev->ret = ret;
	ev->dur_ns = duration;
	if (t) {
		ev->blocked_ns = t->blocked_ns - t->snap_blocked_ns;
		ev->runq_ns = t->runq_ns - t->snap_runq_ns;
		ev->preemptions = t->preemptions - t->snap_preemptions;
		ev->migrations = t->migrations - t->snap_migrations;
		ev->faults = t->faults - t->snap_faults;
		ev->voluntary = t->voluntary - t->snap_voluntary;
		__builtin_memcpy(ev->culprit, t->culprit, COMM_LEN);
	}
	bpf_get_current_comm(ev->comm, sizeof(ev->comm));
	bpf_ringbuf_submit(ev, 0);
}

SEC("tracepoint/raw_syscalls/sys_exit")
int on_sys_exit(struct trace_event_raw_sys_exit *ctx)
{
	__u64 pid_tgid = bpf_get_current_pid_tgid();
	struct syscall_stats *s;
	__u64 *start, now, duration;

	if (!is_target(pid_tgid))
		return 0;

	s = this_cpu_stats();
	if (!s)
		return 0;

	start = bpf_map_lookup_elem(&syscall_start, &pid_tgid);
	if (!start) {
		/* e.g. the syscall began before the observer attached */
		s->unmatched_exits++;
		account_syscall_ext(pid_tgid, (__u32)ctx->id, ctx->ret, 0,
				    false);
		return 0;
	}

	now = bpf_ktime_get_ns();
	duration = now > *start ? now - *start : 0;
	bpf_map_delete_elem(&syscall_start, &pid_tgid);

	s->duration_hist[duration_bucket(duration)]++;
	if (ctx->ret < 0)
		s->errors++;

	account_syscall_ext(pid_tgid, (__u32)ctx->id, ctx->ret, duration,
			    true);
	return 0;
}

/* ---- thread / process lifecycle ------------------------------------ */

/* Returns a zeroed event that the caller must submit, or NULL. */
static __always_inline struct event *reserve_event(__u32 type, __u32 tgid,
						   __u32 tid)
{
	struct event *ev = bpf_ringbuf_reserve(&events, sizeof(*ev), 0);

	if (!ev)
		return NULL;
	__builtin_memset(ev, 0, sizeof(*ev));
	ev->type = type;
	ev->tgid = tgid;
	ev->tid = tid;
	ev->ts = bpf_ktime_get_ns();
	bpf_get_current_comm(ev->comm, sizeof(ev->comm));
	return ev;
}

static __always_inline void emit_lifecycle(__u32 type, __u32 tgid, __u32 tid)
{
	struct event *ev = reserve_event(type, tgid, tid);

	if (ev)
		bpf_ringbuf_submit(ev, 0);
}

/* Add the current on-CPU slice of a thread to its process. */
static __always_inline void commit_cpu(struct ext_stats *e, struct tstate *t,
				       __u64 now)
{
	if (t->on_cpu && now > t->on_ts)
		e->cpu_ns += now - t->on_ts;
	t->on_ts = now;
}

SEC("tracepoint/sched/sched_process_exit")
int on_thread_exit(void *ctx)
{
	/* Runs in the context of the exiting thread. */
	struct task_struct *task = (struct task_struct *)bpf_get_current_task();
	__u64 pid_tgid = bpf_get_current_pid_tgid();
	__u32 tgid = pid_tgid >> 32, tid = (__u32)pid_tgid;
	struct ext_stats *e;
	struct tstate *t;

	bpf_map_delete_elem(&syscall_start, &pid_tgid);

	/* bonus */
	t = bpf_map_lookup_elem(&threads, &tid);
	e = t ? bpf_map_lookup_elem(&ext, &tgid) : NULL;
	if (e)
		commit_cpu(e, t, bpf_ktime_get_ns());

	if (!is_target(pid_tgid)) {
		/* a sibling that exited at the same time already untracked us */
		if (t)
			bpf_map_delete_elem(&threads, &tid);
		return 0;
	}

	emit_lifecycle(EV_THREAD_EXIT, tgid, tid);
	/*
	 * The process is gone when its last thread exits, which need not be
	 * the main thread. Untracking it here frees its slot, tells user space
	 * that it ended and keeps a later process that gets the same PID from
	 * being observed. Other threads stay in the map until on_switch() sees
	 * their final switch-out.
	 */
	if (BPF_CORE_READ(task, signal, live.counter) == 0) {
		bpf_map_delete_elem(&targets, &tgid);
		bpf_map_delete_elem(&threads, &tid);
	}
	return 0;
}

SEC("tp_btf/sched_process_fork")
int BPF_PROG(on_fork, struct task_struct *parent, struct task_struct *child)
{
	__u32 ptgid = parent->tgid, ctgid = child->tgid, ctid = child->pid;
	struct event *ev;
	__u8 one = 1;

	if (!is_target_tgid(ptgid))
		return 0;

	if (ctgid == ptgid) {
		emit_lifecycle(EV_THREAD_START, ctgid, ctid);
	} else if (follow_children) {
		/* Only follow children that user space gets to know about. */
		ev = reserve_event(EV_PROCESS_START, ctgid, ctid);
		if (!ev) {
			__sync_fetch_and_add(&follow_failures, 1);
			return 0;
		}
		ev->parent_tgid = ptgid;
		if (bpf_map_update_elem(&targets, &ctgid, &one, BPF_ANY)) {
			__sync_fetch_and_add(&follow_failures, 1);
			bpf_ringbuf_discard(ev, 0);
			return 0;
		}
		bpf_ringbuf_submit(ev, 0);
	}
	return 0;
}

SEC("tp_btf/sched_process_exec")
int BPF_PROG(on_exec, struct task_struct *p, pid_t old_pid,
	     struct linux_binprm *bprm)
{
	__u32 tgid = p->tgid, old_tid = old_pid;
	__u64 old_key = ((__u64)tgid << 32) | old_tid;
	struct event *ev;

	if (!is_target_tgid(tgid))
		return 0;

	/* new address space: the old RSS values no longer apply */
	bpf_map_delete_elem(&rss, &tgid);
	/* exec() from a secondary thread: it takes over the main thread's id */
	if (old_tid != p->pid) {
		bpf_map_delete_elem(&threads, &old_tid);
		bpf_map_delete_elem(&syscall_start, &old_key);
	}

	ev = reserve_event(EV_EXEC, tgid, p->pid);
	if (!ev)
		return 0; /* nobody would resume it: do not stop it */
	/*
	 * The new program image has not run a single instruction yet: hold it
	 * until user space has attached the uprobe to the new executable. The
	 * event is submitted after the signal, so that SIGCONT comes last.
	 */
	if (stop_on_exec)
		ev->stopped = bpf_send_signal(SIGSTOP_NR) == 0;
	bpf_ringbuf_submit(ev, 0);
	return 0;
}

/* ---- scheduler ------------------------------------------------------ */

SEC("tp_btf/sched_switch")
int BPF_PROG(on_switch, bool preempt, struct task_struct *prev,
	     struct task_struct *next, unsigned int prev_state)
{
	__u32 ptgid = prev->tgid, ptid = prev->pid;
	__u32 ntgid = next->tgid, ntid = next->pid;
	__u64 now = bpf_ktime_get_ns();
	struct ext_stats *e;
	struct tstate *t;

	if (ptid && is_target_tgid(ptgid)) {
		e = get_ext(ptgid);
		t = get_tstate(ptid, ptgid, true, now);
		if (e && t) {
			commit_cpu(e, t, now);
			t->on_cpu = 0;
			t->off_ts = now;
			if (preempt || prev_state == TASK_RUNNING_STATE) {
				/*
				 * Preempted: still runnable, waits for a CPU.
				 * This includes a thread interrupted while it
				 * was about to block (state already changed).
				 */
				e->involuntary_switches++;
				t->preemptions++;
				t->off_kind = OFF_RUNNABLE;
				t->runnable_ts = now;
				t->woken = 0;
				BPF_CORE_READ_STR_INTO(&t->culprit, next, comm);
			} else {
				e->voluntary_switches++;
				t->voluntary++;
				t->off_kind = OFF_BLOCKED;
			}
		}
	}
	/* An exited thread never runs again, even if its process is gone. */
	if (ptid && (prev_state & TASK_DEAD_STATE))
		bpf_map_delete_elem(&threads, &ptid);

	if (ntid && is_target_tgid(ntgid)) {
		e = get_ext(ntgid);
		t = get_tstate(ntid, ntgid, false, now);
		if (e && t) {
			if (t->off_kind == OFF_RUNNABLE && now > t->runnable_ts) {
				__u64 d = now - t->runnable_ts;

				e->runq_ns += d;
				t->runq_ns += d;
				hist_add(e->runq_log2, d);
				if (t->woken)
					hist_add(e->wakeup_log2, d);
			} else if (t->off_kind == OFF_BLOCKED &&
				   now > t->off_ts) {
				/* missed the wakeup: count it all as blocked */
				e->off_blocked_ns += now - t->off_ts;
				t->blocked_ns += now - t->off_ts;
			}
			if (t->off_kind != OFF_NONE && now > t->off_ts)
				hist_add(e->off_log2, now - t->off_ts);
			t->off_kind = OFF_NONE;
			t->on_cpu = 1;
			t->on_ts = now;
		}
	}
	return 0;
}

static __always_inline void on_wakeup_common(struct task_struct *p, bool new)
{
	__u32 tgid = p->tgid, tid = p->pid;
	__u64 now = bpf_ktime_get_ns();
	__u32 waker = bpf_get_current_pid_tgid() >> 32;
	struct ext_stats *e;
	struct tstate *t;

	if (!is_target_tgid(tgid))
		return;
	e = get_ext(tgid);
	t = get_tstate(tid, tgid, false, now);
	if (!e || !t || t->on_cpu)
		return;

	if (new) {
		t->off_ts = now;
	} else if (t->off_kind == OFF_BLOCKED && now > t->off_ts) {
		e->off_blocked_ns += now - t->off_ts;
		t->blocked_ns += now - t->off_ts;
	} else if (t->off_kind == OFF_RUNNABLE) {
		return; /* already waiting for a CPU */
	}
	t->off_kind = OFF_RUNNABLE;
	t->runnable_ts = now;
	t->woken = 1;
	if (waker != tgid && is_target_tgid(waker))
		e->cross_wakeups++;
}

SEC("tp_btf/sched_wakeup")
int BPF_PROG(on_wakeup, struct task_struct *p)
{
	on_wakeup_common(p, false);
	return 0;
}

SEC("tp_btf/sched_wakeup_new")
int BPF_PROG(on_wakeup_new, struct task_struct *p)
{
	on_wakeup_common(p, true);
	return 0;
}

SEC("tp_btf/sched_migrate_task")
int BPF_PROG(on_migrate, struct task_struct *p, int dest_cpu)
{
	__u32 tgid = p->tgid, tid = p->pid;
	struct ext_stats *e;
	struct tstate *t;

	if (!is_target_tgid(tgid))
		return 0;
	e = get_ext(tgid);
	if (e)
		e->migrations++;
	t = bpf_map_lookup_elem(&threads, &tid);
	if (t)
		t->migrations++;
	return 0;
}

/* ---- memory ---------------------------------------------------------- */

SEC("fentry/handle_mm_fault")
int BPF_PROG(on_fault_enter, struct vm_area_struct *vma, unsigned long address)
{
	__u64 pid_tgid = bpf_get_current_pid_tgid();
	struct tstate *t;
	__u64 now;

	if (!is_target(pid_tgid))
		return 0;
	now = bpf_ktime_get_ns();
	t = get_tstate((__u32)pid_tgid, pid_tgid >> 32, true, now);
	/* a retry of the same fault keeps its first start time */
	if (t && (!t->fault_start || t->fault_addr != address)) {
		t->fault_start = now;
		t->fault_addr = address;
	}
	return 0;
}

SEC("fexit/handle_mm_fault")
int BPF_PROG(on_fault_exit, struct vm_area_struct *vma, unsigned long address,
	     unsigned int flags, struct pt_regs *regs, vm_fault_t ret)
{
	__u64 pid_tgid = bpf_get_current_pid_tgid();
	__u32 tid = (__u32)pid_tgid;
	struct ext_stats *e;
	struct tstate *t;
	__u64 now;

	if (!is_target(pid_tgid))
		return 0;
	/*
	 * Same rules as the kernel's own accounting (mm_account_fault): a
	 * fault that must be retried is counted once, when it completes.
	 */
	if (ret & VM_FAULT_RETRY)
		return 0;
	e = get_ext(pid_tgid >> 32);
	if (!e)
		return 0;
	e->faults++;
	if ((ret & VM_FAULT_MAJOR) || (flags & FAULT_FLAG_TRIED))
		e->major_faults++;
	t = bpf_map_lookup_elem(&threads, &tid);
	if (t) {
		t->faults++;
		now = bpf_ktime_get_ns();
		if (t->fault_start && now > t->fault_start)
			hist_add(e->fault_log2, now - t->fault_start);
		t->fault_start = 0;
	}
	return 0;
}

/*
 * rss_stat only reports the counter that changed. For a process that was
 * already running, start from the current value of all counters. The per-CPU
 * part of the counters is ignored, so a seeded value can be slightly off until
 * the kernel reports that counter.
 */
static __always_inline void seed_rss(struct rss_val *r)
{
	struct task_struct *task = (struct task_struct *)bpf_get_current_task();
	struct mm_struct *mm = BPF_CORE_READ(task, mm);
	struct percpu_counter *c;
	__s64 pages;
	int i;

	__builtin_memset(r, 0, sizeof(*r));
	if (!mm)
		return;
	c = __builtin_preserve_access_index(&mm->rss_stat[0]);
	for (i = 0; i < RSS_MEMBERS; i++) {
		pages = BPF_CORE_READ(c + i, count);
		r->member[i] = pages > 0 ? pages * page_size : 0;
	}
}

SEC("tracepoint/kmem/rss_stat")
int on_rss_stat(struct trace_event_raw_rss_stat *ctx)
{
	__u32 tgid = bpf_get_current_pid_tgid() >> 32;
	struct rss_val *r, seed;
	int m = ctx->member;

	/* curr: the counter belongs to the current task's mm */
	if (!ctx->curr || !is_target_tgid(tgid))
		return 0;
	if (m < 0 || m >= RSS_MEMBERS)
		return 0;
	r = bpf_map_lookup_elem(&rss, &tgid);
	if (!r) {
		seed_rss(&seed);
		bpf_map_update_elem(&rss, &tgid, &seed, BPF_NOEXIST);
		r = bpf_map_lookup_elem(&rss, &tgid);
		if (!r)
			return 0;
	}
	r->member[m] = ctx->size;
	return 0;
}

/* ---- application level: market update latency ------------------------ */

/*
 * Attached by user space (no workload change) to map_set(map, symbol,
 * price) in the consumers. symbol points into the received PacketData,
 * which carries the producer's CLOCK_MONOTONIC send timestamp. Two layouts
 * exist in the workloads:
 *   shm, unix-sock: { struct timespec timestamp; unsigned price; char symbol[7]; }
 *                   -> timestamp at symbol - 20
 *   net-sock (#pragma pack(1)): { char symbol[7]; unsigned price;
 *                   struct timespec timestamp; } -> timestamp at symbol + 11
 * The first candidate that is a plausible recent timestamp is used.
 */
#define LAYOUT_NATURAL_OFFSET (-20)
#define LAYOUT_PACKED_OFFSET 11
/* Older timestamps are garbage; queued messages can wait for over a minute. */
#define MAX_MSG_AGE_NS (300 * NSEC_PER_SEC)

static __always_inline __u64 read_sent_ts(const char *p, __u64 now)
{
	struct { __s64 sec, nsec; } ts;
	__u64 sent;

	if (bpf_probe_read_user(&ts, sizeof(ts), p))
		return 0;
	if (ts.sec <= 0 || ts.nsec < 0 || ts.nsec >= (__s64)NSEC_PER_SEC)
		return 0;
	sent = (__u64)ts.sec * NSEC_PER_SEC + (__u64)ts.nsec;
	if (sent > now || now - sent > MAX_MSG_AGE_NS)
		return 0;
	return sent;
}

SEC("uprobe")
int BPF_UPROBE(on_map_set, void *map, const char *symbol)
{
	__u64 pid_tgid = bpf_get_current_pid_tgid();
	struct ext_stats *e;
	__u64 sent, now;

	if (!is_target(pid_tgid))
		return 0;
	e = get_ext(pid_tgid >> 32);
	if (!e)
		return 0;
	now = bpf_ktime_get_ns();
	sent = read_sent_ts(symbol + LAYOUT_NATURAL_OFFSET, now);
	if (!sent)
		sent = read_sent_ts(symbol + LAYOUT_PACKED_OFFSET, now);
	if (!sent) {
		e->msgs_invalid++;
		return 0;
	}
	e->msgs++;
	hist_add(e->e2e_log2, now - sent);
	return 0;
}
