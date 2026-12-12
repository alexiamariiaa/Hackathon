/* Shared types for the eBPF kernel side and the user-space C observer. */
#ifndef OBSERVER_H
#define OBSERVER_H

/* <10us, <100us, <1ms, <10ms, >=10ms */
#define SYSCALL_HIST_BUCKETS 5
#define MAX_MSG_AGE_NS 300000000000ULL

struct syscall_stats {
	/* Completed syscalls grouped by duration bucket. */
	__u64 duration_hist[SYSCALL_HIST_BUCKETS];
	/* Calls that returned a negative error code. */
	__u64 errors;
	/* Syscall exits without a matching observed entry. */
	__u64 unmatched_exits;
	/* Syscall entries where saving the start timestamp failed (map full). */
	__u64 start_failures;
};

/* ------------------------------------------------------------------ */
/* Additional per-process metrics. */
/* ------------------------------------------------------------------ */

/* Bucket b covers [2^b, 2^(b+1)) nanoseconds (bucket 0 covers [0, 2)). */
#define LOG2_BUCKETS 40

/* Last slot is reserved for out-of-range/unknown syscall numbers. */
#define MAX_SYSCALL_NR 512

/* Maximum number of processes observed simultaneously. */
#define MAX_TARGETS 256
#define MAX_RESOURCES 4096

#define COMM_LEN 16

/* Syscall I/O class determines how the return value is interpreted. */
enum sc_class {
	SC_OTHER = 0,
	SC_READ = 1,       /* Return value is bytes read. */
	SC_WRITE = 2,      /* Return value is bytes written. */
	SC_SYNC = 3,       /* fsync, fdatasync */
	SC_READ_MSGS = 4,  /* recvmmsg returns message count, not bytes. */
	SC_WRITE_MSGS = 5, /* sendmmsg returns message count, not bytes. */
	SC_RECV = 6,       /* Last socket receive marks message arrival. */
};

/* Each CPU keeps a cumulative copy; per-interval deltas are computed in main.c. */
struct ext_stats {
	/* Same core fields tracked per PID. */
	__u64 sc_hist[SYSCALL_HIST_BUCKETS];
	__u64 sc_errors;
	__u64 sc_unmatched;
	__u64 sc_start_failures, probe_returns;
	__u64 sc_log2[LOG2_BUCKETS];

	/* I/O transfers and syncs recorded on syscall exit. */
	__u64 read_bytes;
	__u64 write_bytes;
	__u64 read_ops;
	__u64 write_ops;
	__u64 sync_ops;
	__u64 io_errors;
	__u64 io_log2[LOG2_BUCKETS];

	/* Scheduling metrics. */
	__u64 cpu_ns;		/* Completed on-CPU slices. */
	__u64 voluntary_switches;   /* Thread blocked/slept voluntarily. */
	__u64 involuntary_switches; /* Thread was preempted while still runnable. */
	__u64 migrations;
	__u64 runq_ns;		/* Runnable time spent waiting for a CPU. */
	__u64 runq_log2[LOG2_BUCKETS];
	__u64 off_blocked_ns;	/* Off-CPU time spent waiting on an event/resource. */
	__u64 off_log2[LOG2_BUCKETS];	/* Complete off-CPU periods. */
	__u64 wakeup_log2[LOG2_BUCKETS];/* Wakeup-to-schedule latency. */
	__u64 cross_wakeups;	/* Scheduled after a wakeup by another tracked process. */

	/* Memory metrics. */
	__u64 faults;
	__u64 major_faults;
	__u64 fault_log2[LOG2_BUCKETS];

	/* End-to-end market message latency measured via uprobe/uretprobe. */
	__u64 msgs;
	__u64 msgs_invalid;
	__u64 msgs_stale;	/* Prices applied after the --stale-us threshold. */
	__u64 recv_to_map[LOG2_BUCKETS];
	__u64 map_time[LOG2_BUCKETS];
	__u64 after_map[LOG2_BUCKETS];
	__u64 publish_sync[LOG2_BUCKETS];
	__u64 sync_time[LOG2_BUCKETS];
	__u64 map_runq_ns, map_blocked_ns, published_recv[LOG2_BUCKETS];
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
	__u64 usual_ns;	/* Moving average where the new call weighs 1/16. */
};

/* The adaptive threshold needs some history and ignores negligible durations. */
#define ADAPT_MIN_CALLS 32
#define ADAPT_MIN_NS 50000ULL

/* Latency per market symbol: at most 6 characters and a terminator. */
#define SYMBOL_LEN 8
#define MAX_SYMBOLS 4096
struct symbol_key {
	__u32 tgid;
	char name[SYMBOL_LEN];
};

struct symbol_val {
	__u64 count, total_ns, max_ns, stale;
};

/* Slices for the interactive timeline (--trace). */
enum segment_type {
	TR_CPU = 1,
	TR_BLOCKED = 2,
	TR_RUNNABLE = 3,
	TR_SYSCALL = 4,
	TR_MESSAGE = 5,
};

#define TRACE_BUFFER (4 * 1024 * 1024)
struct trace_rec {
	__u32 type, tgid, tid;
	__u32 nr; /* Syscall number or CPU, depending on the type. */
	__u64 ts, dur;
	__s64 ret;
	char name[SYMBOL_LEN];
};

/* Keep the top slowest calls per CPU, then merge across CPUs in user space. */
#define SLOW_N 8
struct slow_call {
	__u64 ns;
	__u32 nr, tid;
	__s64 ret;
};

struct slow_list {
	__u64 epoch;
	struct slow_call calls[SLOW_N];
};

struct slow_pair {
	struct slow_list slot[2];
};

/* An FD number can be reused for another file; identity comes from (dev, inode). */
struct resource_key {
	__u64 ino;
	__u32 dev, tgid, kind, fd;
};

struct io_total {
	__u64 reads, writes, read_bytes, write_bytes, syncs, errors;
};

struct disk_total {
	__u64 hist[LOG2_BUCKETS];
	__u64 reissues, errors;
};

struct disk_start {
	__u64 ts;
	__u32 major, minor;
};

struct disk_key {
	__u32 major, minor;
};

struct edge {
	__u64 count, total_ns, migrated, hist[LOG2_BUCKETS];
};

/* Per-thread state tracked in kernel space. User space copies it without a lock,
 * so on_cpu and off_kind stay before the timestamps they validate, and the kernel
 * writes each timestamp before the flag that publishes it. */
struct tstate {
	__u32 tgid;
	__u8 on_cpu;
	__u8 off_kind; /* OFF_* */
	__u8 woken;    /* Entered run queue via wakeup (not preemption). */
	__u8 pad;
	__u64 on_ts;	   /* Last switch-in timestamp. */
	__u64 off_ts;	   /* Last switch-out timestamp. */
	__u64 runnable_ts; /* Timestamp when the thread became runnable. */

	/* Cumulative per-thread counters. */
	__u64 blocked_ns;
	__u64 runq_ns;
	__u32 preemptions;
	__u32 migrations;
	__u32 faults;
	__u32 voluntary;
	char culprit[COMM_LEN]; /* Comm of the task scheduled after the last preemption. */

	/* Snapshots taken at syscall entry to explain slow syscall duration. */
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
	struct resource_key resource;
	__u32 waker, wake_migrations;
	__u64 received, published, map_start, mapped;
	__u64 map_runq, map_blocked;
};

enum off_kind {
	OFF_NONE = 0,
	OFF_BLOCKED = 1,
	OFF_RUNNABLE = 2,
};

/* RSS counters in bytes for file, anonymous, swap, and shared memory. */
#define RSS_MEMBERS 4
struct rss_val {
	__s64 member[RSS_MEMBERS];
	__u64 seen;
};

enum event_type {
	EV_THREAD_START = 1,
	EV_THREAD_EXIT = 2,
	EV_PROCESS_START = 3,
	EV_SLOW_SYSCALL = 4,
	EV_EXEC = 5,
	EV_WAKE = 6,
};

/* Individual events streamed to user space via ring buffer. */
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
	__u32 stopped; /* Non-zero if the exec probe actually sent SIGSTOP. */
	__u32 adaptive; /* Raised by the adaptive threshold, not the fixed one. */
	__u32 pad;
	__u64 usual_ns;
	char comm[COMM_LEN];
	char culprit[COMM_LEN];
};

#endif /* OBSERVER_H */
