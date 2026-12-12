#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>
#include "observer.h"

#define NSEC_PER_USEC 1000ULL
#define NSEC_PER_MSEC 1000000ULL
#define NSEC_PER_SEC 1000000000ULL

/* Thread is still runnable and does not need a wakeup to run again. */
#define TASK_RUNNING_STATE 0
/* Final switch-out of a terminating thread. */
#define TASK_DEAD_STATE 0x80

char LICENSE[] SEC("license") = "Dual BSD/GPL";

/* Alert threshold in nanoseconds; 0 disables slow-syscall alerts. */
const volatile __u64 alert_ns;
const volatile __u32 return_nr = ~0U;
/* Follow child processes on fork when -f is enabled. */
const volatile bool follow_children;
/* Are scheduling probes (sched_switch) active?
 * Under --basic, sched_switch is disabled, so we must know in order to clean up
 * the `threads` map directly on thread exit (otherwise stale entries would leak). */
const volatile bool sched_active = true;
/* Briefly pause targets on exec (SIGSTOP) only when requested via -s. */
const volatile bool stop_on_exec;
const volatile __u32 page_size = 4096;

/* Count of children missed because the targets map or ring buffer was full. */
__u64 follow_failures;

#define SIGSTOP_NR 19

/* Key combines TGID (PID) and TID so concurrent threads never overwrite each other. */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 16384);
	__type(key, __u64);   /* pid_tgid */
	__type(value, __u64); /* Entry timestamp in ns. */
} syscall_start SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct syscall_stats);
} stats SEC(".maps");

/* Maps for bonus/extended metrics. */

/* Tracked PIDs come from CLI arguments or fork events (-f). */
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

/* Syscall I/O class table populated from user space by syscall name. */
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

/* Each boundary belongs to the next bucket; comparisons are in nanoseconds. */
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

/* Helper functions for histograms and thread state. */

/* Find the highest set bit via binary halving, using integer shifts only (no floats in BPF). */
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

#include "metrics.bpf.h"

static __always_inline struct ext_stats *get_ext(__u32 tgid)
{
	struct ext_stats *e = bpf_map_lookup_elem(&ext, &tgid);

	if (e)
		return e;
	bpf_map_update_elem(&ext, &tgid, &zero_ext, BPF_NOEXIST);
	e = bpf_map_lookup_elem(&ext, &tgid);
	if (!e)
		count_failure();
	return e;
}

/* On first sighting of a thread, initialize only the interval we actually observe. */
static __always_inline struct tstate *get_tstate(__u32 tid, __u32 tgid,
						 bool running, __u64 now)
{
	struct tstate *t = bpf_map_lookup_elem(&threads, &tid);

	if (t)
		return t;
	bpf_map_update_elem(&threads, &tid, &zero_tstate, BPF_NOEXIST);
	t = bpf_map_lookup_elem(&threads, &tid);
	if (!t) {
		count_failure();
		return NULL;
	}
	t->tgid = tgid;
	if (running) {
		t->on_ts = now;
		barrier();
		t->on_cpu = 1;
	} else {
		t->off_ts = now; /* First observation occurs while off-CPU. */
	}
	return t;
}

/* Use the same error accounting when a successful exec changes the syscall's TID. */
static __always_inline void save_start(__u64 pid_tgid, __u64 ts)
{
	struct syscall_stats *s;
	struct ext_stats *e;

	if (!bpf_map_update_elem(&syscall_start, &pid_tgid, &ts, BPF_ANY))
		return;
	s = this_cpu_stats();
	if (s)
		s->start_failures++;
	if (!basic_only) {
		e = get_ext(pid_tgid >> 32);
		if (e)
			e->sc_start_failures++;
	}
}

/* System call entry and exit hooks. */

SEC("tracepoint/raw_syscalls/sys_enter")
int on_sys_enter(struct trace_event_raw_sys_enter *ctx)
{
	__u64 pid_tgid = bpf_get_current_pid_tgid();
	struct tstate *t;
	__u64 ts;

	if (!is_target(pid_tgid))
		return 0;

	ts = bpf_ktime_get_ns();
	save_start(pid_tgid, ts);

	/* In --basic mode or without sched_switch, skip creating/updating thread state. */
	if (basic_only || !sched_active)
		return 0;
	t = get_tstate((__u32)pid_tgid, pid_tgid >> 32, true, ts);
	if (!t)
		return 0;
	/* Write snapshots before publishing sc_start so lockless user-space reads
	 * never pair a new sc_start with stale snap_* counters (avoiding underflow). */
	if (collect_snapshots) {
		t->snap_blocked_ns = t->blocked_ns;
		t->snap_runq_ns = t->runq_ns;
		t->snap_preemptions = t->preemptions;
		t->snap_migrations = t->migrations;
		t->snap_faults = t->faults;
		t->snap_voluntary = t->voluntary;
		barrier();
	}
	if (collect_details) {
		__u32 nr = (__u32)ctx->id;
		__u8 *cls = bpf_map_lookup_elem(&sc_class, &nr);

		/* Keep return_nr intact (it is < MAX_SYSCALL_NR); clamp out-of-range IDs. */
		t->sc_nr = nr < MAX_SYSCALL_NR ? nr : MAX_SYSCALL_NR - 1;
		t->sc_start = ts;
		if (cls && *cls)
			identify_fd(t, ctx->args[0]);
	}
	return 0;
}

static __always_inline void account_syscall_ext(__u64 pid_tgid, __u32 nr,
						long ret, __u64 duration,
						bool matched)
{
	__u32 tgid = pid_tgid >> 32, tid = (__u32)pid_tgid;
	struct sc_key key;
	__u64 usual = 0;
	bool slow, unusual = false;
	struct ext_stats *e = get_ext(tgid);
	struct sc_val *v;
	struct tstate *t = NULL;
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

	/* Skip detailed per-syscall/I/O/alert tracking when disabled (e.g. --profile sched). */
	if (!collect_details)
		return;
	/* Use the same "other" slot for reporting and cleanup of unknown numbers. */
	if (nr >= MAX_SYSCALL_NR)
		nr = MAX_SYSCALL_NR - 1;
	key.tgid = tgid;
	key.nr = nr;
	if (collect_slowest)
		record_slow(tgid, tid, nr, duration, ret);
	/* Cumulative statistics grouped by syscall type. */
	v = bpf_map_lookup_elem(&per_syscall, &key);
	if (!v) {
		struct sc_val zero = {};

		bpf_map_update_elem(&per_syscall, &key, &zero, BPF_NOEXIST);
		v = bpf_map_lookup_elem(&per_syscall, &key);
	}
	if (!v)
		count_failure();
	if (v) {
		if (adaptive_ratio)
			unusual = check_unusual(v, duration, &usual);
		__sync_fetch_and_add(&v->count, 1);
		__sync_fetch_and_add(&v->total_ns, duration);
		if (ret < 0)
			__sync_fetch_and_add(&v->errors, 1);
	}

	/* Count actual bytes returned by successful I/O syscalls. */
	cls = bpf_map_lookup_elem(&sc_class, &nr);
	if (cls && *cls != SC_OTHER) {
		t = bpf_map_lookup_elem(&threads, &tid);
		if (t) {
			record_io(t, *cls, ret);
			record_stage(t, e, *cls, ret, duration);
		}
		if (ret < 0) {
			e->io_errors++;
		} else if (*cls == SC_READ || *cls == SC_RECV) {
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

	/* Slow-syscall alerts carry only the counter deltas accumulated during this call. */
	slow = alert_ns && duration >= alert_ns;
	if (!slow && !unusual)
		return;
	if (!t)
		t = bpf_map_lookup_elem(&threads, &tid);
	ev = bpf_ringbuf_reserve(&events, sizeof(*ev), 0);
	if (!ev) {
		__sync_fetch_and_add(&dropped, 1);
		return;
	}
	__builtin_memset(ev, 0, sizeof(*ev));
	ev->type = EV_SLOW_SYSCALL;
	ev->tgid = tgid;
	ev->tid = tid;
	ev->sc_nr = nr;
	ev->ts = bpf_ktime_get_ns();
	ev->ret = ret;
	ev->dur_ns = duration;
	ev->adaptive = !slow;
	ev->usual_ns = usual;
	if (t) {
		ev->blocked_ns = t->blocked_ns - t->snap_blocked_ns;
		ev->runq_ns = t->runq_ns - t->snap_runq_ns;
		ev->preemptions = t->preemptions - t->snap_preemptions;
		ev->migrations = t->migrations - t->snap_migrations;
		ev->faults = t->faults - t->snap_faults;
		ev->voluntary = t->voluntary - t->snap_voluntary;
		if (ev->preemptions)
			__builtin_memcpy(ev->culprit, t->culprit, COMM_LEN);
	}
	bpf_get_current_comm(ev->comm, sizeof(ev->comm));
	bpf_ringbuf_submit(ev, 0);
}

/* On x86 (Linux 6.11+), returning from a uretprobe goes through an internal
 * uretprobe syscall trampoline whose sys_exit reports id == -1.
 * Count these returns separately in probe_returns so they do not inflate syscall_count. */
static __always_inline bool is_probe_return(__u64 pid_tgid, long id)
{
	__u32 tid = (__u32)pid_tgid;
	struct tstate *t;
	struct ext_stats *e;

	/* Not a trampoline in --basic mode, for normal (>=0) syscall IDs, or if arch lacks sys_uretprobe. */
	if (basic_only || id >= 0 || return_nr == ~0U)
		return false;
	/* Check whether this thread's last entered syscall was actually uretprobe. */
	t = bpf_map_lookup_elem(&threads, &tid);
	if (!t || t->sc_nr != return_nr)
		return false;
	/* Clear sc_nr so the same entry cannot match a second time. */
	t->sc_nr = ~0U;
	/* Record the probe return in the separate per-PID counter. */
	e = get_ext(pid_tgid >> 32);
	if (e)
		e->probe_returns++;
	return true;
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

	/* Look up the entry timestamp saved by on_sys_enter for this thread. */
	start = bpf_map_lookup_elem(&syscall_start, &pid_tgid);
	if (!start) {
		/* Even if the start entry is missing (e.g. map full), ignore uretprobe
		 * trampolines so they do not inflate unmatched_exits. */
		if (is_probe_return(pid_tgid, ctx->id))
			return 0;
		/* Syscall may have already been in progress when the observer attached. */
		s->unmatched_exits++;
		if (basic_only)
			return 0;
		account_syscall_ext(pid_tgid, (__u32)ctx->id, ctx->ret, 0,
				    false);
		return 0;
	}

	/* Compute elapsed duration (now - entry_time) and remove the entry from syscall_start. */
	now = bpf_ktime_get_ns();
	duration = now > *start ? now - *start : 0;
	bpf_map_delete_elem(&syscall_start, &pid_tgid);

	/* Ignore uretprobe trampolines so we do not count them as application syscalls. */
	if (is_probe_return(pid_tgid, ctx->id))
		return 0;
	s->duration_hist[duration_bucket(duration)]++;
	if (ctx->ret < 0)
		s->errors++;

	if (basic_only)
		return 0;
	trace(TR_SYSCALL, pid_tgid >> 32, (__u32)pid_tgid, (__u32)ctx->id,
	      now - duration, now, ctx->ret, NULL);
	account_syscall_ext(pid_tgid, (__u32)ctx->id, ctx->ret, duration,
			    true);
	return 0;
}

/* Thread and process lifecycle events. */

/* Every ring-buffer reservation must be followed by either submit or discard. */
static __always_inline struct event *reserve_event(__u32 type, __u32 tgid,
						   __u32 tid)
{
	struct event *ev = bpf_ringbuf_reserve(&events, sizeof(*ev), 0);

	if (!ev) {
		__sync_fetch_and_add(&dropped, 1);
		return NULL;
	}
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

/* Close the current on-CPU slice and advance its origin to `now`. */
static __always_inline void commit_cpu(struct ext_stats *e, struct tstate *t,
				       __u32 tid, __u64 now)
{
	if (t->on_cpu && now > t->on_ts) {
		e->cpu_ns += now - t->on_ts;
		trace(TR_CPU, t->tgid, tid, bpf_get_smp_processor_id(), t->on_ts,
		      now, 0, NULL);
	}
	t->on_ts = now;
}

SEC("tracepoint/sched/sched_process_exit")
int on_thread_exit(void *ctx)
{
	/* Runs in the context of the terminating thread itself. */
	struct task_struct *task = (struct task_struct *)bpf_get_current_task();
	__u64 pid_tgid = bpf_get_current_pid_tgid();
	__u32 tgid = pid_tgid >> 32, tid = (__u32)pid_tgid;
	struct ext_stats *e;
	struct tstate *t;

	bpf_map_delete_elem(&syscall_start, &pid_tgid);

	if (basic_only) {
		if (is_target(pid_tgid) && BPF_CORE_READ(task, signal, live.counter) == 0)
			bpf_map_delete_elem(&targets, &tgid);
		return 0;
	}
	t = bpf_map_lookup_elem(&threads, &tid);
	e = t ? bpf_map_lookup_elem(&ext, &tgid) : NULL;
	if (e)
		commit_cpu(e, t, tid, bpf_ktime_get_ns());

	if (!is_target(pid_tgid)) {
		/* Multiple threads can see live == 0 during exit_group. */
		if (t && e && t->tgid == tgid)
			emit_lifecycle(EV_THREAD_EXIT, tgid, tid);
		if (t)
			bpf_map_delete_elem(&threads, &tid);
		return 0;
	}

	emit_lifecycle(EV_THREAD_EXIT, tgid, tid);
	/* If sched_switch is not loaded (e.g. -b -f), clean up the thread entry immediately. */
	if (!sched_active && t)
		bpf_map_delete_elem(&threads, &tid);
	/* The last exiting thread may not be the leader; release the PID only when live == 0. */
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
		/* Register the child process only if we can also notify user space about it. */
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

/* A worker that execs becomes the leader. sys_exit will use its new TID,
 * and no later exit event will retire the old keys. */
static __always_inline void move_exec_state(__u32 tgid, __u32 old_tid)
{
	__u64 old_key = ((__u64)tgid << 32) | old_tid;
	__u64 new_key = ((__u64)tgid << 32) | tgid;
	__u64 *start = bpf_map_lookup_elem(&syscall_start, &old_key);
	struct tstate *t;

	if (start) {
		__u64 ts = *start;

		bpf_map_delete_elem(&syscall_start, &old_key);
		save_start(new_key, ts);
	}
	if (!sched_active)
		return;
	t = bpf_map_lookup_elem(&threads, &old_tid);
	if (t) {
		struct tstate state = *t;

		bpf_map_delete_elem(&threads, &old_tid);
		if (bpf_map_update_elem(&threads, &tgid, &state, BPF_ANY))
			count_failure();
	}
}

SEC("tp_btf/sched_process_exec")
int BPF_PROG(on_exec, struct task_struct *p, pid_t old_pid,
	     struct linux_binprm *bprm)
{
	__u32 tgid = p->tgid, old_tid = old_pid;
	struct event *ev;

	if (!is_target_tgid(tgid))
		return 0;
	if (old_tid != tgid)
		move_exec_state(tgid, old_tid);
	if (!sched_active)
		return 0;

	/* After exec, RSS counters from the previous memory image are no longer valid. */
	bpf_map_delete_elem(&rss, &tgid);

	ev = reserve_event(EV_EXEC, tgid, p->pid);
	if (!ev)
		return 0; /* Never stop the process if we cannot emit the resume event. */
	/* Send SIGSTOP before publishing the exec event so user space can attach uprobes first. */
	if (stop_on_exec) {
		ev->stopped = bpf_send_signal(SIGSTOP_NR) == 0;
		if (!ev->stopped)
			__sync_fetch_and_add(&stop_failures, 1);
	}
	bpf_ringbuf_submit(ev, 0);
	return 0;
}

/* Scheduling: on-CPU time, blocked time, and runnable queue delay. */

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
			commit_cpu(e, t, ptid, now);
			t->on_cpu = 0;
			t->off_ts = now;
			if (preempt || prev_state == TASK_RUNNING_STATE) {
				/* A preempted thread may already have changed state before blocking. */
				e->involuntary_switches++;
				t->preemptions++;
				t->runnable_ts = now;
				barrier();
				t->off_kind = OFF_RUNNABLE;
				t->woken = 0;
				if (alert_ns || adaptive_ratio)
					BPF_CORE_READ_STR_INTO(&t->culprit, next, comm);
			} else {
				e->voluntary_switches++;
				t->voluntary++;
				barrier();
				t->off_kind = OFF_BLOCKED;
			}
		}
	}
	/* Free the thread entry on its final switch-out. */
	if (ptid && (prev_state & TASK_DEAD_STATE))
		bpf_map_delete_elem(&threads, &ptid);

	if (ntid && is_target_tgid(ntgid)) {
		e = get_ext(ntgid);
		t = get_tstate(ntid, ntgid, false, now);
		if (e && t) {
			/* Record the full runnable wait duration upon returning to CPU. */
			if (t->off_kind == OFF_RUNNABLE && now > t->runnable_ts) {
				__u64 d = now - t->runnable_ts;

				/* Skip zero-duration blocked slices for newly created threads (off_ts == runnable_ts). */
				if (t->woken && t->runnable_ts > t->off_ts)
					trace(TR_BLOCKED, ntgid, ntid, 0, t->off_ts,
					      t->runnable_ts, 0, NULL);
				trace(TR_RUNNABLE, ntgid, ntid, 0, t->runnable_ts, now,
				      0, NULL);
				e->runq_ns += d;
				/* Atomic update: another CPU may concurrently touch this thread on wakeup/migration. */
				__sync_fetch_and_add(&t->runq_ns, d);
				hist_add(e->runq_log2, d);
				if (t->woken)
					hist_add(e->wakeup_log2, d);
				/* Complete the wakeup edge once the woken thread actually gets CPU. */
				if (t->woken && t->waker) {
					struct event *ev = reserve_event(EV_WAKE, ntgid, ntid);

					e->cross_wakeups++;
					if (ev) {
						ev->parent_tgid = t->waker;
						ev->dur_ns = d;
						ev->migrations = t->migrations - t->wake_migrations;
						bpf_ringbuf_submit(ev, 0);
					}
				}
			} else if (t->off_kind == OFF_BLOCKED &&
				   now > t->off_ts) {
				/* If no intermediate wakeup was observed, attribute the whole off-CPU span as blocked. */
				trace(TR_BLOCKED, ntgid, ntid, 0, t->off_ts, now, 0, NULL);
				e->off_blocked_ns += now - t->off_ts;
				__sync_fetch_and_add(&t->blocked_ns, now - t->off_ts);
			}
			if (t->off_kind != OFF_NONE && now > t->off_ts)
				hist_add(e->off_log2, now - t->off_ts);
			t->off_kind = OFF_NONE;
			t->on_ts = now;
			barrier();
			t->on_cpu = 1;
		}
	}
	return 0;
}

static __always_inline void on_wakeup_common(struct task_struct *p, bool new)
{
	__u32 tgid = p->tgid, waker;
	__u64 now;
	struct ext_stats *e;
	struct tstate *t;

	if (!is_target_tgid(tgid))
		return;
	now = bpf_ktime_get_ns();
	e = get_ext(tgid);
	t = get_tstate(p->pid, tgid, false, now);
	if (!e || !t || t->on_cpu)
		return;

	/* Wakeup splits off-CPU time into blocked time (before) and runnable delay (after). */
	if (new) {
		t->off_ts = now;
	} else if (t->off_kind == OFF_BLOCKED && now > t->off_ts) {
		e->off_blocked_ns += now - t->off_ts;
		/* Wakeups often execute on another process's CPU, so update atomically. */
		__sync_fetch_and_add(&t->blocked_ns, now - t->off_ts);
	} else if (t->off_kind == OFF_RUNNABLE) {
		return; /* Avoid resetting a runnable wait that already started. */
	}
	t->runnable_ts = now;
	barrier();
	t->off_kind = OFF_RUNNABLE;
	t->woken = 1;
	t->waker = 0;
	waker = bpf_get_current_pid_tgid() >> 32;
	if (waker != tgid && is_target_tgid(waker)) {
		t->waker = waker;
		t->wake_migrations = t->migrations;
	}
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
		/* Migrations can be triggered from another CPU, so increment atomically. */
		__sync_fetch_and_add(&t->migrations, 1);
	return 0;
}

/* Page faults and resident set size (RSS). */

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
	/* On fault retry, keep the start timestamp of the initial faulting access. */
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
	/* A retried page fault is counted only once, when it finally completes. */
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

/* Global mm->rss_stat counters may temporarily lag behind per-CPU deltas until flushed. */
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

	/* Only accept RSS updates belonging to the current process's own mm. */
	if (!ctx->curr || !is_target_tgid(tgid))
		return 0;
	if (m < 0 || m >= RSS_MEMBERS)
		return 0;
	r = bpf_map_lookup_elem(&rss, &tgid);
	if (!r) {
		seed_rss(&seed);
		bpf_map_update_elem(&rss, &tgid, &seed, BPF_NOEXIST);
		r = bpf_map_lookup_elem(&rss, &tgid);
		if (!r) {
			count_failure();
			return 0;
		}
	}
	r->member[m] = ctx->size;
	__sync_fetch_and_or(&r->seen, 1ULL << m);
	return 0;
}

/* End-to-end market message latency, from producer publish to consumer map_set(). */

/* In map_set(map, symbol, price), `symbol` points inside the consumer's PacketData struct.
 * Workloads use two struct layouts:
 *   1) SHM / UNIX (natural alignment): [timestamp (16B)] [price (4B)] [symbol (7B)]
 *      => relative to `symbol`, price is at -4 bytes and timestamp at -20 bytes.
 *   2) TCP (#pragma pack(1)):          [symbol (7B)] [price (4B)] [timestamp (16B)]
 *      => relative to `symbol`, price is at +7 bytes and timestamp at +11 bytes. */
#define LAYOUT_NATURAL_OFFSET (-20)
#define LAYOUT_NATURAL_PRICE_OFFSET (-4)
#define LAYOUT_PACKED_OFFSET 11
#define LAYOUT_PACKED_PRICE_OFFSET 7

/* Read 4 bytes from consumer user memory at `p` and check if they match map_set's 3rd arg (`price`). */
static __always_inline bool match_price(const char *p, __u32 price)
{
	__u32 val = 0;

	return bpf_probe_read_user(&val, sizeof(val), p) == 0 && val == price;
}

/* Read struct timespec {sec, nsec} from user space at `p` and validate it is a
 * plausible monotonic timestamp within the last MAX_MSG_AGE_NS (300s). */
static __always_inline __u64 read_sent_ts(const char *p, __u64 now)
{
	struct { __s64 sec, nsec; } ts;
	__u64 sent;

	/* Return 0 if the user address cannot be read. */
	if (bpf_probe_read_user(&ts, sizeof(ts), p))
		return 0;
	/* Reject invalid seconds or out-of-range nanoseconds. */
	if (ts.sec <= 0 || (__u64)ts.sec > now / NSEC_PER_SEC || ts.nsec < 0 || ts.nsec >= (__s64)NSEC_PER_SEC)
		return 0;
	/* Convert {sec, nsec} to total nanoseconds and reject future or overly old timestamps. */
	sent = (__u64)ts.sec * NSEC_PER_SEC + (__u64)ts.nsec;
	if (sent > now || now - sent > MAX_MSG_AGE_NS)
		return 0;
	return sent;
}

SEC("uprobe")
int BPF_UPROBE(on_map_set, void *map, const char *symbol, unsigned int price)
{
	__u64 pid_tgid = bpf_get_current_pid_tgid();
	struct ext_stats *e;
	__u64 sent = 0, now;

	if (!is_target(pid_tgid))
		return 0;
	e = get_ext(pid_tgid >> 32);
	if (!e)
		return 0;
	now = bpf_ktime_get_ns();
	/* Disambiguate the struct layout by matching `price` first, avoiding the risk of
	 * accidentally reading a neighboring stack timespec (such as rec_timestamp in io-intensive). */
	if (match_price(symbol + LAYOUT_NATURAL_PRICE_OFFSET, price))
		sent = read_sent_ts(symbol + LAYOUT_NATURAL_OFFSET, now);
	if (!sent && match_price(symbol + LAYOUT_PACKED_PRICE_OFFSET, price))
		sent = read_sent_ts(symbol + LAYOUT_PACKED_OFFSET, now);
	if (!sent) {
		/* No valid timestamp found in either struct layout. */
		e->msgs_invalid++;
		return 0;
	}
	e->msgs++;
	hist_add(e->e2e_log2, now - sent);
	if (stale_ns && now - sent > stale_ns)
		e->msgs_stale++;
	if (track_symbols || tracing) {
		struct symbol_key key = { .tgid = pid_tgid >> 32 };

		bpf_probe_read_user_str(key.name, sizeof(key.name), symbol);
		if (track_symbols)
			record_symbol(&key, now - sent);
		trace(TR_MESSAGE, key.tgid, (__u32)pid_tgid, 0, sent, now, price,
		      key.name);
	}
	struct tstate *t = get_tstate((__u32)pid_tgid, pid_tgid >> 32, true, now);

	if (t) {
		/* Only socket transports have an observable recv syscall timestamp. */
		if (t->received >= sent && t->received <= now) {
			hist_add(e->published_recv, t->received - sent);
			hist_add(e->recv_to_map, now - t->received);
		}
		t->received = 0;
		t->mapped = 0;
		t->published = sent;
		t->map_start = now;
		t->map_runq = t->runq_ns;
		t->map_blocked = t->blocked_ns;
	}
	return 0;
}

/* Returning from map_set completes the in-memory processing stage of a message. */
SEC("uretprobe")
int BPF_URETPROBE(on_map_return, int result)
{
	__u64 id = bpf_get_current_pid_tgid(), now = bpf_ktime_get_ns();
	__u32 tid = id;
	struct tstate *t = bpf_map_lookup_elem(&threads, &tid);
	struct ext_stats *e;

	if (!t || !t->map_start || !is_target(id))
		return 0;
	e = get_ext(id >> 32);
	if (e && result >= 0 && now >= t->map_start) {
		hist_add(e->map_time, now - t->map_start);
		t->mapped = now;
		e->map_runq_ns += t->runq_ns - t->map_runq;
		e->map_blocked_ns += t->blocked_ns - t->map_blocked;
	}
	t->map_start = 0;
	return 0;
}
