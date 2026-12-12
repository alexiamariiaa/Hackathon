/* Types shared by observer.bpf.c and main.c. */
#ifndef OBSERVER_H
#define OBSERVER_H

/* <10us, <100us, <1ms, <10ms, >=10ms */
#define SYSCALL_HIST_BUCKETS 5

struct syscall_stats {
	/* Completed syscalls, bucketed by duration. */
	__u64 duration_hist[SYSCALL_HIST_BUCKETS];
	/* Negative return values. */
	__u64 errors;
	/* Exits without a recorded entry. */
	__u64 unmatched_exits;
	/* Entry timestamps that could not be stored. */
	__u64 start_failures;
};

/* ------------------------------------------------------------------ */
/* Bonus: extended per-process metrics                                 */
/* ------------------------------------------------------------------ */

/* Bucket b of a log2 histogram counts values (ns) in [2^b, 2^(b+1)). */
#define LOG2_BUCKETS 40

/* Highest syscall number we keep per-syscall statistics for. */
#define MAX_SYSCALL_NR 512

/* Processes observed at the same time. */
#define MAX_TARGETS 256

#define COMM_LEN 16

/* Values of the sc_class map: what kind of I/O a syscall performs. */
enum sc_class {
	SC_OTHER = 0,
	SC_READ = 1,  /* read, recvfrom, ... : ret = bytes read */
	SC_WRITE = 2, /* write, sendto, ... : ret = bytes written */
	SC_SYNC = 3,  /* fsync, fdatasync */
	SC_READ_MSGS = 4,  /* recvmmsg: ret = messages, not bytes */
	SC_WRITE_MSGS = 5, /* sendmmsg: ret = messages, not bytes */
};

/*
 * Per-process counters, one copy per CPU (PERCPU_HASH keyed by tgid).
 * Everything is cumulative; user space computes per-interval deltas.
 */
struct ext_stats {
	/* syscalls (same semantics as struct syscall_stats) */
	__u64 sc_hist[SYSCALL_HIST_BUCKETS];
	__u64 sc_errors;
	__u64 sc_unmatched;
	__u64 sc_start_failures;
	__u64 sc_log2[LOG2_BUCKETS];

	/* I/O through read/write-like syscalls */
	__u64 read_bytes;
	__u64 write_bytes;
	__u64 read_ops;
	__u64 write_ops;
	__u64 sync_ops;
	__u64 io_errors;
	__u64 io_log2[LOG2_BUCKETS];

	/* scheduling */
	__u64 cpu_ns;		/* time on CPU, committed at switch-out */
	__u64 voluntary_switches;   /* switched out while blocking */
	__u64 involuntary_switches; /* preempted while still runnable */
	__u64 migrations;
	__u64 runq_ns;		/* runnable but waiting for a CPU */
	__u64 runq_log2[LOG2_BUCKETS];
	__u64 off_blocked_ns;	/* off CPU, waiting for an event */
	__u64 off_log2[LOG2_BUCKETS];	/* whole off-CPU periods */
	__u64 wakeup_log2[LOG2_BUCKETS];/* wakeup -> on CPU (IPC handoff) */
	__u64 cross_wakeups;	/* woken by another observed process */

	/* memory */
	__u64 faults;
	__u64 major_faults;
	__u64 fault_log2[LOG2_BUCKETS];

	/* application level: market update end-to-end latency (uprobe) */
	__u64 msgs;
	__u64 msgs_invalid;
	__u64 e2e_log2[LOG2_BUCKETS];
};

struct sc_key {
	__u32 tgid;
	__u32 nr;
};

struct sc_val {
	__u64 count;
	__u64 errors;
	__u64 total_ns;
	__u64 max_ns;
};

/* Per-thread scheduler state, also read by user space for live CPU time. */
struct tstate {
	__u32 tgid;
	__u8 on_cpu;
	__u8 off_kind; /* OFF_* */
	__u8 woken;    /* runnable because of a wakeup (not a preemption) */
	__u8 pad;
	__u64 on_ts;	   /* last switch-in */
	__u64 off_ts;	   /* last switch-out */
	__u64 runnable_ts; /* became runnable */

	/* per-thread cumulative counters, used to explain slow syscalls */
	__u64 blocked_ns;
	__u64 runq_ns;
	__u32 preemptions;
	__u32 migrations;
	__u32 faults;
	__u32 voluntary;
	char culprit[COMM_LEN]; /* who took the CPU at the last preemption */

	/* snapshot taken at syscall entry */
	__u64 sc_start;
	__u64 snap_blocked_ns;
	__u64 snap_runq_ns;
	__u32 snap_preemptions;
	__u32 snap_migrations;
	__u32 snap_faults;
	__u32 snap_voluntary;
	__u32 sc_nr;
	__u32 pad2;

	__u64 fault_start;
	__u64 fault_addr;
};

enum off_kind {
	OFF_NONE = 0,
	OFF_BLOCKED = 1,
	OFF_RUNNABLE = 2,
};

/* RSS snapshot, in bytes, per mm counter (file, anon, swap, shmem). */
#define RSS_MEMBERS 4
struct rss_val {
	__s64 member[RSS_MEMBERS];
};

enum event_type {
	EV_THREAD_START = 1,
	EV_THREAD_EXIT = 2,
	EV_PROCESS_START = 3,
	EV_SLOW_SYSCALL = 4,
	EV_EXEC = 5,
};

/* Events delivered through the ring buffer. */
struct event {
	__u32 type;
	__u32 tgid;
	__u32 tid;
	__u32 sc_nr;
	__u64 ts;
	__s64 ret;
	__u64 dur_ns;
	__u64 blocked_ns;
	__u64 runq_ns;
	__u32 preemptions;
	__u32 migrations;
	__u32 faults;
	__u32 voluntary;
	__u32 parent_tgid;
	__u32 stopped; /* EV_EXEC: held with SIGSTOP until user space resumes it */
	char comm[COMM_LEN];
	char culprit[COMM_LEN];
};

#endif /* OBSERVER_H */
