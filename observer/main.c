#include <errno.h>
#include <fcntl.h>
#include <getopt.h>
#include <limits.h>
#include <poll.h>
#include <signal.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <sys/pidfd.h>
#include <sys/stat.h>
#include <linux/types.h>
#include <bpf/bpf.h>
#include <bpf/libbpf.h>

#include "observer.h"
#include "observer.skel.h"
#include "syscall_names.h"

#define SAMPLE_INTERVAL_SEC 1
#define DEFAULT_TOP_N 5
/* An open call this old is reported as stuck. */
#define DEFAULT_STUCK_MS 5000
/* Prices applied later than this are counted as stale. */
#define DEFAULT_STALE_US 1000
#define MAX_INTERVAL_SEC 86400.0
#define MAX_DURATION_SEC 1e9
#define ARRAY_SIZE(a) (sizeof(a) / sizeof((a)[0]))
/* Window during which we resend SIGCONT after an exec pause. */
#define RELEASE_NS (500 * 1000000ULL)

static volatile sig_atomic_t stopping;

static void on_signal(int sign)
{
	(void)sign;
	stopping = 1;
}

/* Accept only positive PIDs, rejecting suffixes or partial conversions. */
static int parse_pid(const char *str, pid_t *pid)
{
	char *end;
	long val;

	errno = 0;
	val = strtol(str, &end, 10);
	if (errno || end == str || *end || val <= 0 || val > INT_MAX)
		return -1;

	*pid = (pid_t)val;
	return 0;
}

/* Sum per-CPU fields across all CPUs, including error counters. */
static void stats_add(struct syscall_stats *dst,
			  const struct syscall_stats *src)
{
	int b;

	for (b = 0; b < SYSCALL_HIST_BUCKETS; b++)
		dst->duration_hist[b] += src->duration_hist[b];

	dst->errors += src->errors;
	dst->unmatched_exits += src->unmatched_exits;
	dst->start_failures += src->start_failures;
}

/* Kernel maps stay cumulative; subtract the previous sample on a local copy. */
static void stats_sub(struct syscall_stats *dst,
			  const struct syscall_stats *src)
{
	int b;

	for (b = 0; b < SYSCALL_HIST_BUCKETS; b++)
		dst->duration_hist[b] -= src->duration_hist[b];

	dst->errors -= src->errors;
	dst->unmatched_exits -= src->unmatched_exits;
	dst->start_failures -= src->start_failures;
}

static int read_totals(const struct bpf_map *map, struct syscall_stats *percpu,
			   int ncpus, struct syscall_stats *total)
{
	__u32 zero = 0;
	int cpu;
	int err;

	memset(total, 0, sizeof(*total));

	/* Per-CPU maps allocate one value slot for every possible CPU. */
	err = bpf_map__lookup_elem(map, &zero, sizeof(zero), percpu,
				   (size_t)ncpus * sizeof(*percpu), 0);
	if (err)
		return err;

	for (cpu = 0; cpu < ncpus; cpu++)
		stats_add(total, &percpu[cpu]);

	return 0;
}

/* ================================================================== */
/* CLI options, extended metrics, and ring-buffer events. */
/* ================================================================== */

enum profile { CORE, SCHED, MEMORY, APP, FULL };

/* Long-only options use values outside the range of short option characters. */
enum { OPT_BLOCK = 1000, OPT_PROFILE, OPT_STUCK_MS, OPT_STALE_US, OPT_ADAPTIVE,
       OPT_SYMBOLS, OPT_PROBE_COST, OPT_TRACE };

struct options {
	enum profile level;
	bool block;
	double interval;	/* Seconds between samples. */
	double duration;	/* Seconds; 0 means run until all targets exit. */
	const char *out_path;
	const char *log_path;
	int verbosity;		/* 0 quiet, 1 normal, 2 verbose. */
	__u64 alert_us;
	bool follow;
	bool basic;		/* Print only the 7 required fields. */
	bool live;
	bool no_uprobe;
	bool stop_on_exec;
	int top_n;
	__u64 stuck_ms;		/* Zero disables it. */
	__u64 stale_us;		/* Zero disables it. */
	__u32 adaptive;		/* Times slower than usual. Zero disables it. */
	bool symbols;
	bool probe_cost;
	const char *trace_path;
};

static struct options opt = {
	.level = FULL,
	.interval = SAMPLE_INTERVAL_SEC,
	.verbosity = 1,
	.top_n = DEFAULT_TOP_N,
	.stuck_ms = DEFAULT_STUCK_MS,
	.stale_us = DEFAULT_STALE_US,
};

static FILE *out;
static FILE *diag;

static void logmsg(int level, const char *fmt, ...)
{
	va_list ap;

	if (level > opt.verbosity)
		return;
	va_start(ap, fmt);
	vfprintf(diag, fmt, ap);
	va_end(ap);
	fflush(diag);
}

static bool libbpf_quiet; /* Missing map_set symbol is expected on producers. */

static int libbpf_print(enum libbpf_print_level level, const char *fmt,
			va_list ap)
{
	if (libbpf_quiet && opt.verbosity < 2)
		return 0;
	if (level == LIBBPF_DEBUG && opt.verbosity < 3)
		return 0;
	if (level == LIBBPF_INFO && opt.verbosity < 2)
		return 0;
	return vfprintf(diag, fmt, ap);
}

struct target {
	pid_t pid;
	int pidfd;
	bool done;
	bool have_prev;
	bool uprobe_tried;
	/* Resend SIGCONT only for targets paused by our exec probe (-s). */
	__u64 release_until;
	struct ext_stats prev, snapshot;
	struct sc_val prev_sc[MAX_SYSCALL_NR];
	__u64 open_ns;	/* Oldest unfinished call at the last sample. */
	__u32 open_nr;
	struct bpf_link *uprobe, *retprobe;
};

static struct target targets[MAX_TARGETS];
static int ntargets;
static bool single_mode; /* Single PID without child tracking (-f). */

static struct target *find_target(pid_t pid)
{
	int i;

	for (i = 0; i < ntargets; i++)
		if (targets[i].pid == pid)
			return &targets[i];
	return NULL;
}

static struct observer_bpf *skel;
static int ncpus;
static struct ext_stats *ext_percpu;
static struct syscall_stats *stats_percpu;
static __u64 read_errors;
static __u32 *thread_keys;
static struct tstate *thread_vals;
static __u32 nthreads; /* Valid entries in the last `threads` snapshot. */
static struct syscall_stats stats_prev;

/* Monotonic clock never jumps when wall-clock time is adjusted. */
static __u64 mono_ns(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (__u64)ts.tv_sec * 1000000000ULL + ts.tv_nsec;
}

static const char *sc_name(__u32 nr, char *buf, size_t len)
{
	if (nr == MAX_SYSCALL_NR - 1)
		return "other";
	if (nr < ARRAY_SIZE(syscall_names) &&
	    syscall_names[nr])
		return syscall_names[nr];
	snprintf(buf, len, "sys_%u", nr);
	return buf;
}

/* Sanitize characters that could break JSON string literals. */
static void json_comm(char *dst, const char *src)
{
	int i;

	for (i = 0; i < COMM_LEN - 1 && src[i]; i++)
		dst[i] = (src[i] == '"' || src[i] == '\\' ||
			  (unsigned char)src[i] < 0x20 ||
			  (unsigned char)src[i] >= 0x7f) ? '_' : src[i];
	dst[i] = '\0';
}

#define EXT_WORDS (sizeof(struct ext_stats) / sizeof(__u64))

/* ext_stats consists exclusively of u64 scalars and u64 arrays. */
static void ext_add(struct ext_stats *dst, const struct ext_stats *src)
{
	__u64 *d = (__u64 *)dst;
	const __u64 *s = (const __u64 *)src;
	size_t i;

	for (i = 0; i < EXT_WORDS; i++)
		d[i] += s[i];
}

static void ext_sub(struct ext_stats *dst, const struct ext_stats *src)
{
	__u64 *d = (__u64 *)dst;
	const __u64 *s = (const __u64 *)src;
	size_t i;

	for (i = 0; i < EXT_WORDS; i++)
		d[i] -= s[i];
}

static int read_ext(pid_t pid, struct ext_stats *total)
{
	__u32 key = pid;
	int cpu, err;

	memset(total, 0, sizeof(*total));
	err = bpf_map__lookup_elem(skel->maps.ext, &key, sizeof(key),
				   ext_percpu,
				   (size_t)ncpus * sizeof(*ext_percpu), 0);
	if (err)
		return err == -ENOENT ? 0 : err;
	for (cpu = 0; cpu < ncpus; cpu++)
		ext_add(total, &ext_percpu[cpu]);
	return 0;
}

/* Read the entire kernel `threads` map ONCE per tick (not once per PID).
 * Loop over bpf_map_lookup_batch() because the kernel may return partial chunks
 * until ENOENT signals the end of the hash map. */
static void load_threads(void)
{
	__u32 cap = bpf_map__max_entries(skel->maps.threads);
	__u32 total = 0, token = 0, *in_batch = NULL;
	int fd = bpf_map__fd(skel->maps.threads);

	while (total < cap) {
		/* Request at most as many entries as still fit in our buffer. */
		__u32 batch = cap - total;
		int err = bpf_map_lookup_batch(fd, in_batch, &token,
					       thread_keys + total,
					       thread_vals + total, &batch,
					       NULL);

		if (!err) {
			/* Got a valid batch; advance cursor (`in_batch = &token`) and continue. */
			total += batch;
			in_batch = &token;
			if (!batch)
				break;
			continue;
		}
		if (errno == ENOENT) {
			/* ENOENT means this was the final batch; include what was returned and stop. */
			total += batch;
			break;
		}
		/* Report any other lookup failure in observer_health.read_errors_total. */
		read_errors++;
		break;
	}
	nthreads = total;
}

/* Add the still-open slice of each thread's current state (on-CPU, runnable, or blocked),
 * so e.g. a thread spinning continuously on CPU without context switching is still accounted. */
static void add_pending(pid_t pid, __u64 now, struct ext_stats *total)
{
	__u32 i;

	for (i = 0; i < nthreads; i++) {
		const struct tstate *t = &thread_vals[i];

		/* Filter to threads belonging to this PID. */
		if (t->tgid != (__u32)pid)
			continue;
		if (t->on_cpu && now > t->on_ts)
			total->cpu_ns += now - t->on_ts;
		else if (t->off_kind == OFF_RUNNABLE && now > t->runnable_ts)
			total->runq_ns += now - t->runnable_ts;
		else if (t->off_kind == OFF_BLOCKED && now > t->off_ts)
			total->off_blocked_ns += now - t->off_ts;
	}
}

static __u64 hist_total(const __u64 *h)
{
	__u64 n = 0;
	int b;

	for (b = 0; b < LOG2_BUCKETS; b++)
		n += h[b];
	return n;
}

/* Estimate a percentile from a nanosecond log2 histogram and return microseconds. */
static double estimate_us(const __u64 *h, double p, double limit_ns, double *bounds)
{
	__u64 total = hist_total(h), cum = 0;
	double target, lo, hi;
	int b;

	if (!total)
		return 0;
	target = p * total;
	/* Linearly interpolate within the bucket (including single-element buckets). */
	for (b = 0; b < LOG2_BUCKETS; b++) {
		if (!h[b])
			continue;
		if (cum + h[b] >= target) {
			lo = b ? (double)(1ULL << b) : 0;
			hi = (double)(1ULL << (b + 1));
			if (limit_ns) {
				/* Keep lo <= hi even if limit_ns is below the bucket's lower bound. */
				if (lo > limit_ns)
					lo = limit_ns;
				if (hi > limit_ns)
					hi = limit_ns;
			}
			if (bounds) {
				bounds[0] = lo / 1000.0;
				bounds[1] = hi / 1000.0;
			}
			return (lo + (hi - lo) * (target - cum) / h[b]) / 1000.0;
		}
		cum += h[b];
	}
	return (double)(1ULL << LOG2_BUCKETS) / 1000.0;
}

static double hist_pct_us(const __u64 *h, double p)
{
	return estimate_us(h, p, 0, NULL);
}

static void print_pcts(const char *name, const __u64 *h)
{
	/* Also expose bucket bounds (p99_range_us) to avoid false precision in the tail. */
	double bounds[2] = {};
	bool bounded = !strcmp(name, "e2e_latency_us") || !strcmp(name, "publish_to_recv_us");
	double cap = bounded ? MAX_MSG_AGE_NS : 0;
	double p99 = estimate_us(h, .99, cap, bounds);

	fprintf(out, ",\"%s\":{\"count\":%llu,\"p50\":%.1f,\"p95\":%.1f"
		     ",\"p99\":%.1f,\"p999\":%.1f,\"p99_range_us\":[%.3f,%.3f]}",
		name, hist_total(h), estimate_us(h, .50, cap, NULL),
		estimate_us(h, .95, cap, NULL), p99, estimate_us(h, .999, cap, NULL),
		bounds[0], bounds[1]);
}

/* Emit non-empty buckets as [upper_bound_us, count] pairs. */
static void print_hist_us(const char *name, const __u64 *h)
{
	bool first = true;
	int b;

	fprintf(out, ",\"%s\":[", name);
	for (b = 0; b < LOG2_BUCKETS; b++) {
		if (!h[b])
			continue;
		fprintf(out, "%s[%.3f,%llu]", first ? "" : ",",
			(double)(1ULL << (b + 1)) / 1000.0,
			(unsigned long long)h[b]);
		first = false;
	}
	fprintf(out, "]");
}

#include "metrics.h"

struct sc_row {
	__u32 nr;
	struct sc_val v;
};

/* Break ties by syscall number so output ordering is deterministic. */
static int cmp_sc_row(const void *a, const void *b)
{
	const struct sc_row *x = a, *y = b;

	if (x->v.total_ns != y->v.total_ns)
		return x->v.total_ns < y->v.total_ns ? 1 : -1;
	if (x->v.count != y->v.count)
		return x->v.count < y->v.count ? 1 : -1;
	return (x->nr > y->nr) - (x->nr < y->nr);
}

static void print_top_syscalls(struct target *t)
{
	int fd = bpf_map__fd(skel->maps.per_syscall);
	struct sc_key key, next, *prev = NULL;
	static struct sc_row rows[MAX_SYSCALL_NR];
	int n = 0, i;
	struct sc_val v;
	char buf[32];

	while (!bpf_map_get_next_key(fd, prev, &next)) {
		key = next;
		prev = &key;
		if (key.tgid != (__u32)t->pid || key.nr >= MAX_SYSCALL_NR)
			continue;
		if (bpf_map_lookup_elem(fd, &key, &v)) {
			read_errors++;
			continue;
		}
		rows[n].nr = key.nr;
		rows[n].v.count = v.count - t->prev_sc[key.nr].count;
		rows[n].v.errors = v.errors - t->prev_sc[key.nr].errors;
		rows[n].v.total_ns = v.total_ns - t->prev_sc[key.nr].total_ns;
		t->prev_sc[key.nr] = v;
		if (rows[n].v.count)
			n++;
	}
	qsort(rows, n, sizeof(rows[0]), cmp_sc_row);

	/* Emit full per-syscall counts so totals can be summed accurately across a run. */
	fprintf(out, ",\"syscall_counts\":{");
	for (i = 0; i < n; i++)
		fprintf(out, "%s\"%s\":%llu", i ? "," : "",
			sc_name(rows[i].nr, buf, sizeof(buf)), rows[i].v.count);
	fprintf(out, "}");

	fprintf(out, ",\"top_syscalls\":[");
	for (i = 0; i < n && i < opt.top_n; i++)
		fprintf(out, "%s{\"name\":\"%s\",\"count\":%llu,\"errors\":%llu"
			     ",\"total_us\":%.1f,\"avg_us\":%.2f}",
			i ? "," : "", sc_name(rows[i].nr, buf, sizeof(buf)),
			(unsigned long long)rows[i].v.count,
			(unsigned long long)rows[i].v.errors,
			rows[i].v.total_ns / 1000.0,
			rows[i].v.total_ns / 1000.0 / rows[i].v.count);
	fprintf(out, "]");
}

static void print_rss(pid_t pid)
{
	__u32 key = pid;
	struct rss_val r;
	long long bytes;

	if (bpf_map__lookup_elem(skel->maps.rss, &key, sizeof(key), &r,
				 sizeof(r), 0)) {
		fprintf(out, ",\"rss_bytes\":null,\"rss_complete\":false");
		return;
	}
	/* RSS includes file-backed, anonymous, and shared memory pages (excluding swap).
	 * Kernel per-CPU counters can briefly drift negative, so clamp the sum at 0. */
	bytes = r.member[0] + r.member[1] + r.member[3];
	if (bytes < 0)
		bytes = 0;
	fprintf(out, ",\"rss_bytes\":%lld,\"rss_complete\":%s", bytes,
		(r.seen & 11) == 11 ? "true" : "false");
}

static void print_sample(pid_t pid, const struct syscall_stats *s)
{
	unsigned long long calls = 0;
	int b;

	for (b = 0; b < SYSCALL_HIST_BUCKETS; b++)
		calls += s->duration_hist[b];

	fprintf(out, "{\"timestamp\":%lld,\"pid\":%d", (long long)time(NULL),
		pid);
	fprintf(out, ",\"syscall_count\":%llu", calls);
	fprintf(out, ",\"syscall_errors\":%llu", (unsigned long long)s->errors);
	fprintf(out, ",\"unmatched_exits\":%llu",
		(unsigned long long)s->unmatched_exits);
	fprintf(out, ",\"start_failures\":%llu",
		(unsigned long long)s->start_failures);
	fprintf(out, ",\"syscall_duration_histogram\":[");
	for (b = 0; b < SYSCALL_HIST_BUCKETS; b++)
		fprintf(out, "%s%llu", b ? "," : "",
			(unsigned long long)s->duration_hist[b]);
	fprintf(out, "]");
}

#include "insight.h"

struct live_row {
	pid_t pid;
	double cpu_pct;
	__u64 calls;
	double p50, p99;
	__u64 csw, invol, migr, faults, msgs;
	double runq_ms, blocked_ms, e2e_p99;
};

static struct live_row live_rows[MAX_TARGETS];
static int nlive;
static char live_alerts[5][256];
static int nalerts;

static void sample_target(struct target *t, double wall_s, __u64 now)
{
	struct syscall_stats base, cur;
	struct ext_stats e = t->snapshot, d;
	__u64 cpu_total, cpu_delta;
	double cpu_pct;
	int b;

	if (!opt.basic) {
		if (!t->done)
			add_pending(t->pid, now, &e);
		/* Maps are read sequentially; prevent a context switch between reads from causing a negative delta. */
		if (e.cpu_ns < t->prev.cpu_ns)
			e.cpu_ns = t->prev.cpu_ns;
		if (e.runq_ns < t->prev.runq_ns)
			e.runq_ns = t->prev.runq_ns;
		if (e.off_blocked_ns < t->prev.off_blocked_ns)
			e.off_blocked_ns = t->prev.off_blocked_ns;
	}
	d = e;
	if (t->have_prev)
		ext_sub(&d, &t->prev);

	if (single_mode && opt.basic) {
		/* In single-PID basic mode, read directly from the required per-CPU `stats` map. */
		if (read_totals(skel->maps.stats, stats_percpu, ncpus, &cur)) {
			read_errors++;
			logmsg(1, "observer: cannot read stats\n");
			return;
		}
		base = cur;
		stats_sub(&base, &stats_prev);
		stats_prev = cur;
	} else {
		memset(&base, 0, sizeof(base));
		for (b = 0; b < SYSCALL_HIST_BUCKETS; b++)
			base.duration_hist[b] = d.sc_hist[b];
		base.errors = d.sc_errors;
		base.unmatched_exits = d.sc_unmatched;
		base.start_failures = d.sc_start_failures;
	}

	cpu_total = e.cpu_ns;
	cpu_delta = d.cpu_ns;
	cpu_pct = wall_s > 0 ? cpu_delta / 1e9 / wall_s * 100.0 : 0;

	print_sample(t->pid, &base);
	if (!opt.basic) {
		fprintf(out, ",\"event\":\"sample\",\"interval_s\":%.6f", wall_s);
		fprintf(out, ",\"probe_returns\":%llu", d.probe_returns);
		print_details(t, &d);
		print_pcts("syscall_latency_us", d.sc_log2);
		print_hist_us("syscall_latency_histogram_us", d.sc_log2);
		print_top_syscalls(t);
		fprintf(out, ",\"read_bytes\":%llu,\"write_bytes\":%llu"
			     ",\"read_operations\":%llu,\"write_operations\":%llu"
			     ",\"sync_operations\":%llu,\"io_errors\":%llu",
			(unsigned long long)d.read_bytes,
			(unsigned long long)d.write_bytes,
			(unsigned long long)d.read_ops,
			(unsigned long long)d.write_ops,
			(unsigned long long)d.sync_ops,
			(unsigned long long)d.io_errors);
		print_pcts("io_latency_us", d.io_log2);
		fprintf(out, ",\"cpu_time_ms\":%.3f,\"cpu_percent\":%.1f",
			cpu_total / 1e6, cpu_pct);
		fprintf(out, ",\"context_switches\":%llu"
			     ",\"voluntary_switches\":%llu"
			     ",\"involuntary_switches\":%llu"
			     ",\"cpu_migrations\":%llu",
			(unsigned long long)(d.voluntary_switches +
					     d.involuntary_switches),
			(unsigned long long)d.voluntary_switches,
			(unsigned long long)d.involuntary_switches,
			(unsigned long long)d.migrations);
		fprintf(out, ",\"runnable_delay_ms\":%.3f", d.runq_ns / 1e6);
		print_hist_us("runnable_delay_histogram_us", d.runq_log2);
		fprintf(out, ",\"off_cpu_time_ms\":%.3f"
			     ",\"off_cpu_blocked_ms\":%.3f"
			     ",\"off_cpu_runnable_ms\":%.3f",
			(d.off_blocked_ns + d.runq_ns) / 1e6,
			d.off_blocked_ns / 1e6, d.runq_ns / 1e6);
		print_hist_us("off_cpu_histogram_us", d.off_log2);
		print_pcts("wakeup_latency_us", d.wakeup_log2);
		fprintf(out, ",\"cross_process_wakeups\":%llu",
			(unsigned long long)d.cross_wakeups);
		/* Guard against unsigned underflow if major_faults incremented right across a sample boundary. */
		fprintf(out, ",\"page_faults\":%llu,\"minor_page_faults\":%llu"
			     ",\"major_page_faults\":%llu",
			(unsigned long long)d.faults,
			(unsigned long long)(d.faults >= d.major_faults ?
					     d.faults - d.major_faults : 0),
			(unsigned long long)d.major_faults);
		print_pcts("page_fault_latency_us", d.fault_log2);
		print_rss(t->pid);
		fprintf(out, ",\"messages\":%llu,\"messages_per_sec\":%.1f"
			     ",\"messages_invalid\":%llu,\"messages_stale\":%llu"
			     ",\"stale_threshold_us\":%llu",
			(unsigned long long)d.msgs,
			wall_s > 0 ? d.msgs / wall_s : 0,
			(unsigned long long)d.msgs_invalid,
			(unsigned long long)d.msgs_stale,
			(unsigned long long)opt.stale_us);
		print_pcts("e2e_latency_us", d.e2e_log2);
		print_hist_us("e2e_latency_histogram_us", d.e2e_log2);
	}
	fprintf(out, "}\n");
	fflush(out);

	if (opt.live && nlive < MAX_TARGETS) {
		struct live_row *r = &live_rows[nlive++];
		__u64 calls = 0;

		for (b = 0; b < SYSCALL_HIST_BUCKETS; b++)
			calls += base.duration_hist[b];
		r->pid = t->pid;
		r->cpu_pct = cpu_pct;
		r->calls = calls;
		r->p50 = hist_pct_us(d.sc_log2, 0.5);
		r->p99 = hist_pct_us(d.sc_log2, 0.99);
		r->csw = d.voluntary_switches + d.involuntary_switches;
		r->invol = d.involuntary_switches;
		r->migr = d.migrations;
		r->faults = d.faults;
		r->msgs = d.msgs;
		r->runq_ms = d.runq_ns / 1e6;
		r->blocked_ms = d.off_blocked_ns / 1e6;
		r->e2e_p99 = estimate_us(d.e2e_log2, .99, MAX_MSG_AGE_NS, NULL);
	}

	t->prev = e;
	t->have_prev = true;
}

static void draw_live(void)
{
	int i;

	fprintf(stderr, "\033[H\033[2J");
	fprintf(stderr, "eBPF observer  interval %.2fs  (Ctrl-C to stop)\n\n",
		opt.interval);
	fprintf(stderr, "%7s %6s %8s %9s %9s %6s %6s %5s %7s %9s %9s %7s %9s\n",
		"PID", "CPU%", "SYSCALLS", "p50(us)", "p99(us)", "CSW",
		"INVOL", "MIGR", "FAULTS", "RUNQ(ms)", "BLOCK(ms)", "MSGS",
		"E2Ep99us");
	for (i = 0; i < nlive; i++) {
		struct live_row *r = &live_rows[i];

		fprintf(stderr, "%7d %6.1f %8llu %9.1f %9.1f %6llu %6llu %5llu"
				" %7llu %9.2f %9.2f %7llu %9.1f\n",
			r->pid, r->cpu_pct, (unsigned long long)r->calls,
			r->p50, r->p99, (unsigned long long)r->csw,
			(unsigned long long)r->invol,
			(unsigned long long)r->migr,
			(unsigned long long)r->faults, r->runq_ms,
			r->blocked_ms, (unsigned long long)r->msgs,
			r->e2e_p99);
	}
	fprintf(stderr, "\nLatest alerts:\n");
	for (i = 0; i < nalerts; i++)
		fprintf(stderr, "  %s\n", live_alerts[i]);
	nlive = 0;
}

/* A readable pidfd indicates exit, including a zombie whose parent has not waited. */
static bool target_alive(const struct target *t)
{
	struct pollfd fd = { .fd = t->pidfd, .events = POLLIN };
	int ret;

	if (fd.fd < 0)
		return false;
	do {
		ret = poll(&fd, 1, 0);
	} while (ret < 0 && errno == EINTR);
	if (ret < 0)
		read_errors++;
	return ret == 0;
}

/* Resolve map_set on the running executable, even if its pathname was replaced. */
static void attach_uprobe(struct target *t)
{
	LIBBPF_OPTS(bpf_uprobe_opts, uo, .func_name = "map_set");
	char path[64];

	t->uprobe_tried = true;
	if (opt.no_uprobe)
		return;
	snprintf(path, sizeof(path), "/proc/%d/exe", t->pid);
	bpf_link__destroy(t->uprobe);
	bpf_link__destroy(t->retprobe);
	t->retprobe = NULL;
	libbpf_quiet = true;
	t->uprobe = bpf_program__attach_uprobe_opts(skel->progs.on_map_set,
						    t->pid, path, 0, &uo);
	if (t->uprobe) {
		uo.retprobe = true;
		t->retprobe = bpf_program__attach_uprobe_opts(skel->progs.on_map_return,
								 t->pid, path, 0, &uo);
	}
	libbpf_quiet = false;
	if (!t->uprobe)
		logmsg(2, "observer: no map_set() in %s, no e2e latency for %d\n",
		       path, t->pid);
	else
		logmsg(2, "observer: e2e latency uprobe on %s:map_set\n", path);
}

/* Reserve a slot for `pid` without creating duplicate entries. */
static struct target *add_target(pid_t pid)
{
	struct target *t;
	int i;

	for (i = 0; i < ntargets; i++)
		if (targets[i].pid == pid)
			return &targets[i];
	if (ntargets >= MAX_TARGETS)
		return NULL;
	t = &targets[ntargets++];
	memset(t, 0, sizeof(*t));
	t->pid = pid;
	/* A followed child may already have exited. Keep its slot for the final sample. */
	t->pidfd = pidfd_open(pid, 0);
	if (t->pidfd < 0 && errno != ESRCH)
		read_errors++;
	return t;
}

/* Register a CLI-supplied PID in the kernel `targets` map. */
static int track_pid(pid_t pid)
{
	__u32 key = pid;
	__u8 one = 1;

	return bpf_map__update_elem(skel->maps.targets, &key, sizeof(key), &one,
				    sizeof(one), BPF_ANY);
}

/* Release all kernel map entries for `pid` after its final sample. */
static void forget_pid(pid_t pid)
{
	int fd = bpf_map__fd(skel->maps.per_syscall);
	struct sc_key sc = { .tgid = pid };
	__u32 key = pid;

	bpf_map__delete_elem(skel->maps.targets, &key, sizeof(key), 0);
	bpf_map__delete_elem(skel->maps.ext, &key, sizeof(key), 0);
	bpf_map__delete_elem(skel->maps.rss, &key, sizeof(key), 0);
	if (opt.level < APP)
		return;
	release_resources(pid);
	release_symbols(pid);
	for (sc.nr = 0; sc.nr < MAX_SYSCALL_NR; sc.nr++)
		bpf_map_delete_elem(fd, &sc);
}

static void close_target(struct target *t)
{
	bpf_link__destroy(t->uprobe);
	bpf_link__destroy(t->retprobe);
	if (t->pidfd >= 0)
		close(t->pidfd);
}

/* Compact the targets array so freed slots can track newly forked children. */
static void remove_done_targets(void)
{
	int i, kept = 0;

	for (i = 0; i < ntargets; i++) {
		if (targets[i].done) {
			close_target(&targets[i]);
			forget_pid(targets[i].pid);
			continue;
		}
		if (kept != i)
			targets[kept] = targets[i];
		kept++;
	}
	ntargets = kept;
}

static void warn_unfollowed(void)
{
	static __u64 reported;
	__u64 failures = skel->bss->follow_failures;

	if (failures == reported)
		return;
	logmsg(1, "observer: %llu child process(es) not followed "
		  "(at most %d at a time)\n",
	       (unsigned long long)(failures - reported), MAX_TARGETS);
	reported = failures;
}

/* The kernel may admit a child while an exited PID still awaits its final sample.
 * Keep a pidfd for any exec stop that arrives before a user-space slot is free. */
static struct {
	int pidfd;
	__u64 until;
} extra_release[MAX_TARGETS];

static void resume_exec(struct target *t, pid_t pid)
{
	int fd = t ? t->pidfd : pidfd_open(pid, 0);
	__u64 until = mono_ns() + RELEASE_NS;

	if (fd < 0) {
		/* If the descriptor limit was reached, avoid leaving a stopped child behind. */
		if (kill(pid, SIGCONT) && errno != ESRCH)
			read_errors++;
		return;
	}
	if (pidfd_send_signal(fd, SIGCONT, NULL, 0) && errno != ESRCH)
		read_errors++;
	if (t) {
		t->release_until = until;
		return;
	}
	for (int i = 0; i < MAX_TARGETS; i++) {
		if (!extra_release[i].until) {
			extra_release[i].pidfd = fd;
			extra_release[i].until = until;
			return;
		}
	}
	close(fd);
	read_errors++;
}

/* Retry briefly because a signal sent by BPF may not have been delivered yet. */
static bool resume_pending(__u64 now)
{
	bool pending = false;

	if (!opt.stop_on_exec)
		return false;
	for (int i = 0; i < ntargets; i++) {
		struct target *t = &targets[i];

		if (t->release_until <= now)
			continue;
		if (pidfd_send_signal(t->pidfd, SIGCONT, NULL, 0)) {
			if (errno != ESRCH)
				read_errors++;
			t->release_until = 0;
		} else {
			pending = true;
		}
	}
	for (int i = 0; i < MAX_TARGETS; i++) {
		if (!extra_release[i].until)
			continue;
		if (extra_release[i].until > now &&
		    !pidfd_send_signal(extra_release[i].pidfd, SIGCONT, NULL, 0)) {
			pending = true;
			continue;
		}
		close(extra_release[i].pidfd);
		extra_release[i].until = 0;
	}
	return pending;
}

static void release_stopped_targets(struct ring_buffer *rb)
{
	if (!opt.stop_on_exec)
		return;
	/* Detach first so no new targets can be stopped during shutdown. */
	bpf_link__destroy(skel->links.on_exec);
	skel->links.on_exec = NULL;
	do {
		usleep(10000);
		if (ring_buffer__consume(rb) < 0)
			read_errors++;
	} while (resume_pending(mono_ns()));
}

/* Summarize the dominant latency component (diagnostic hint, not formal proof). */
static const char *verdict(const struct event *e, char *buf, size_t len)
{
	__u64 on_cpu = e->dur_ns > e->blocked_ns + e->runq_ns ?
			       e->dur_ns - e->blocked_ns - e->runq_ns : 0;
	char culprit[COMM_LEN], nb[32];

	json_comm(culprit, e->culprit);
	if (e->runq_ns >= e->blocked_ns && e->runq_ns >= on_cpu) {
		if (e->preemptions && culprit[0])
			snprintf(buf, len, "CPU contention (%u preemptions, last switch to %s)",
				 e->preemptions, culprit);
		else
			snprintf(buf, len, "CPU contention: runnable after wakeup");
	} else if (e->blocked_ns >= on_cpu)
		snprintf(buf, len, "blocked in %s waiting for an event "
				   "(I/O, lock or IPC peer)",
			 sc_name(e->sc_nr, nb, sizeof(nb)));
	else if (e->faults)
		snprintf(buf, len, "on-CPU kernel work incl. %u page fault(s)",
			 e->faults);
	else
		snprintf(buf, len, "on-CPU kernel work in %s",
			 sc_name(e->sc_nr, nb, sizeof(nb)));
	if (e->migrations) {
		size_t l = strlen(buf);

		snprintf(buf + l, len - l, "; migrated %u time(s)",
			 e->migrations);
	}
	return buf;
}

/* Individual events arrive via ring buffer independently of periodic counter reads. */
static int on_event(void *ctx, void *data, size_t size)
{
	const struct event *e = data;
	char comm[COMM_LEN], nb[32], vb[160];
	struct target *t;

	(void)ctx;
	if (size < sizeof(*e))
		return 0;
	if (opt.basic) {
		if (e->type == EV_PROCESS_START && !add_target(e->tgid)) {
			read_errors++;
			forget_pid(e->tgid);
		}
		return 0;
	}
	if (e->type == EV_WAKE) {
		add_wake(e);
		return 0;
	}
	json_comm(comm, e->comm);

	switch (e->type) {
	case EV_THREAD_START:
	case EV_THREAD_EXIT:
		fprintf(out, "{\"timestamp\":%lld,\"event\":\"%s\",\"pid\":%u"
			     ",\"tid\":%u,\"comm\":\"%s\"}\n",
			(long long)time(NULL),
			e->type == EV_THREAD_START ? "thread_start" :
						     "thread_exit",
			e->tgid, e->tid, comm);
		break;
	case EV_PROCESS_START:
		fprintf(out, "{\"timestamp\":%lld,\"event\":\"process_start\""
			     ",\"pid\":%u,\"parent_pid\":%u,\"comm\":\"%s\"}\n",
			(long long)time(NULL), e->tgid, e->parent_tgid, comm);
		t = add_target(e->tgid);
		if (t) {
			logmsg(1, "observer: following child %d\n", t->pid);
		} else {
			read_errors++;
			logmsg(1, "observer: no free slot for child %u\n", e->tgid);
			forget_pid(e->tgid);
		}
		/* For a child that does not exec, attempt uprobe attachment on its first sample. */
		break;
	case EV_EXEC:
		fprintf(out, "{\"timestamp\":%lld,\"event\":\"exec\",\"pid\":%u"
			     ",\"comm\":\"%s\"}\n",
			(long long)time(NULL), e->tgid, comm);
		t = find_target(e->tgid);
		if (t)
			attach_uprobe(t);
		/* Resume the process even if the targets array was full. */
		if (e->stopped)
			resume_exec(t, e->tgid);
		break;
	case EV_SLOW_SYSCALL:
		verdict(e, vb, sizeof(vb));
		fprintf(out, "{\"timestamp\":%lld,\"event\":\"slow_syscall\""
			     ",\"pid\":%u,\"tid\":%u,\"comm\":\"%s\""
			     ",\"syscall\":\"%s\",\"ret\":%lld"
			     ",\"duration_us\":%.1f,\"blocked_us\":%.1f"
			     ",\"runnable_us\":%.1f,\"on_cpu_us\":%.1f"
			     ",\"preemptions\":%u,\"voluntary_switches\":%u"
			     ",\"migrations\":%u,\"page_faults\":%u"
			     ",\"trigger\":\"%s\",\"usual_us\":%.1f"
			     ",\"verdict\":\"%s\"}\n",
			(long long)time(NULL), e->tgid, e->tid, comm,
			sc_name(e->sc_nr, nb, sizeof(nb)), (long long)e->ret,
			e->dur_ns / 1e3, e->blocked_ns / 1e3, e->runq_ns / 1e3,
			e->dur_ns > e->blocked_ns + e->runq_ns ?
				(e->dur_ns - e->blocked_ns - e->runq_ns) / 1e3 :
				0.0,
			e->preemptions, e->voluntary, e->migrations, e->faults,
			e->adaptive ? "adaptive" : "fixed", e->usual_ns / 1e3, vb);
		if (opt.live) {
			memmove(live_alerts[1], live_alerts[0],
				sizeof(live_alerts[0]) * 4);
			snprintf(live_alerts[0], sizeof(live_alerts[0]),
				 "pid %u %s %.0fus: %s", e->tgid,
				 sc_name(e->sc_nr, nb, sizeof(nb)),
				 e->dur_ns / 1e3, vb);
			if (nalerts < 5)
				nalerts++;
		}
		break;
	}
	fflush(out);
	return 0;
}

/* Syscall numbers vary by architecture; classify them by name from syscall_names.h. */
static void fill_sc_class(void)
{
	static const char *const rd[] = { "read", "readv", "pread64",
		"preadv", "preadv2", "recvfrom", "recvmsg" };
	static const char *const wr[] = { "write", "writev", "pwrite64",
		"pwritev", "pwritev2", "sendto", "sendmsg", "sendfile" };
	static const char *const sy[] = { "fsync", "fdatasync" };
	size_t n = ARRAY_SIZE(syscall_names), i, j;

	for (i = 0; i < n && i < MAX_SYSCALL_NR; i++) {
		__u32 key = i;
		__u8 cls = SC_OTHER;

		if (!syscall_names[i])
			continue;
		for (j = 0; j < ARRAY_SIZE(rd); j++)
			if (!strcmp(syscall_names[i], rd[j]))
				cls = SC_READ;
		for (j = 0; j < ARRAY_SIZE(wr); j++)
			if (!strcmp(syscall_names[i], wr[j]))
				cls = SC_WRITE;
		for (j = 0; j < ARRAY_SIZE(sy); j++)
			if (!strcmp(syscall_names[i], sy[j]))
				cls = SC_SYNC;
		if (!strcmp(syscall_names[i], "recvmmsg"))
			cls = SC_READ_MSGS;
		if (!strcmp(syscall_names[i], "sendmmsg"))
			cls = SC_WRITE_MSGS;
		if (!strcmp(syscall_names[i], "recvfrom") || !strcmp(syscall_names[i], "recvmsg"))
			cls = SC_RECV;
		if (cls != SC_OTHER)
			bpf_map__update_elem(skel->maps.sc_class, &key,
					     sizeof(key), &cls, sizeof(cls),
					     BPF_ANY);
	}
}

/* If optional probes fail to load/attach, caller can retry with optional=false. */
static int setup_bpf(bool optional)
{
	int err;

	skel = observer_bpf__open();
	if (!skel) {
		logmsg(0, "Failed to open BPF object\n");
		return -1;
	}
	if (!opt.no_uprobe) {
		for (size_t i = 0; i < ARRAY_SIZE(syscall_names); i++)
			if (syscall_names[i] && !strcmp(syscall_names[i], "uretprobe"))
				skel->rodata->return_nr = i;
	}
	skel->rodata->alert_ns = opt.alert_us * 1000ULL;
	skel->rodata->follow_children = opt.follow;
	skel->rodata->stop_on_exec = opt.stop_on_exec;
	skel->rodata->page_size = sysconf(_SC_PAGESIZE);
	/* Basic mode still needs sched_process_exec when a worker assumes the leader TID. */
	skel->rodata->basic_only = opt.basic && single_mode;
	/* Tell the kernel whether sched_switch is active so `threads` never leaks on exit. */
	skel->rodata->sched_active = !opt.basic;
	skel->rodata->collect_details = opt.level >= APP;
	skel->rodata->collect_slowest = opt.level >= APP && opt.top_n > 0;
	skel->rodata->collect_snapshots = opt.level >= APP &&
		(opt.alert_us || opt.adaptive || opt.stuck_ms);
	skel->rodata->adaptive_ratio = opt.adaptive;
	skel->rodata->stale_ns = opt.stale_us * 1000ULL;
	skel->rodata->track_symbols = opt.symbols;
	skel->rodata->tracing = opt.trace_path != NULL;
	/* Unused optional maps should not occupy kernel memory. */
	if (!opt.symbols)
		bpf_map__set_max_entries(skel->maps.symbols, 1);
	if (!opt.trace_path)
		bpf_map__set_max_entries(skel->maps.trace_events, sysconf(_SC_PAGESIZE));
	memory_active = optional && opt.level >= MEMORY;
	disk_active = opt.block && optional;
	if (!disk_active) {
		bpf_program__set_autoload(skel->progs.on_issue, false);
		bpf_program__set_autoload(skel->progs.on_complete, false);
	}
	if (opt.no_uprobe) {
		bpf_program__set_autoload(skel->progs.on_map_set, false);
		bpf_program__set_autoload(skel->progs.on_map_return, false);
	}
	if (opt.basic) {
		bpf_program__set_autoload(skel->progs.on_switch, false);
		bpf_program__set_autoload(skel->progs.on_migrate, false);
		bpf_program__set_autoload(skel->progs.on_wakeup, false);
		bpf_program__set_autoload(skel->progs.on_wakeup_new, false);
		bpf_program__set_autoload(skel->progs.on_fork, opt.follow);
	}
	if (!memory_active) {
		bpf_program__set_autoload(skel->progs.on_fault_enter, false);
		bpf_program__set_autoload(skel->progs.on_fault_exit, false);
		bpf_program__set_autoload(skel->progs.on_rss_stat, false);
	}

	err = observer_bpf__load(skel);
	if (!err)
		err = observer_bpf__attach(skel);
	if (err) {
		observer_bpf__destroy(skel);
		skel = NULL;
		return err;
	}
	return 0;
}

static void usage(FILE *stream, const char *prog)
{
	fprintf(stream,
		"Usage: %s [options] PID [PID...]\n"
		"  -i, --interval SEC   sampling interval (default 1)\n"
		"  -d, --duration SEC   stop after SEC seconds\n"
		"  -o, --output FILE    write JSON lines to FILE (default stdout)\n"
		"  -l, --log FILE       diagnostics log (default stderr)\n"
		"  -a, --alert-us US    report syscalls slower than US with root cause\n"
		"  -f, --follow         also observe child processes\n"
		"  -t, --top N          syscall types (default %d), individual calls capped at 8\n"
		"  --profile NAME       basic, sched, memory, app, full (default)\n"
		"  --block              include device-wide block I/O events\n"
		"  --stuck-ms MS        report a syscall still running after MS (default %d, 0 = off)\n"
		"  --stale-us US        count messages older than US as stale (default %d, 0 = off)\n"
		"  --adaptive N         alert when a syscall takes N times longer than usual (2-1000)\n"
		"  --symbols            latency for each market symbol, printed at the end\n"
		"  --probe-cost         time spent in each eBPF program, printed at the end\n"
		"  --trace FILE         interactive timeline, open it at ui.perfetto.dev\n"
		"  -b, --basic          print only the required fields\n"
		"  -L, --live           live dashboard on stderr\n"
		"  -U, --no-uprobe      no end-to-end market latency uprobe\n"
		"  -s, --stop-on-exec   pause a target after exec() until the uprobe is\n"
		"                       attached, so that no message is missed\n"
		"  -v, --verbose        more diagnostics (repeatable)\n"
		"  -q, --quiet          no diagnostics\n"
		"  -h, --help           show this help\n",
		prog, DEFAULT_TOP_N, DEFAULT_STUCK_MS, DEFAULT_STALE_US);
}

/* Closed interval check excludes NaN, infinity, and underflow/overflow (errno == ERANGE).
 * Without checking errno, `-d 1e-400` would underflow to 0.0 (= infinite duration!). */
static int parse_double(const char *str, double min, double max, double *val)
{
	char *end;

	errno = 0;
	*val = strtod(str, &end);
	if (errno || end == str || *end || !(*val >= min && *val <= max))
		return -1;
	return 0;
}

/* Open output/log/trace files with O_NOFOLLOW and O_NONBLOCK so symlinks and
 * blocking FIFOs cannot clobber files or hang the observer when running as root. */
static FILE *open_write_nofollow(const char *path)
{
	int fd = open(path, O_WRONLY | O_CREAT | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK, 0644);
	struct stat st;
	FILE *f;

	if (fd < 0)
		return NULL;
	if (fstat(fd, &st) || S_ISFIFO(st.st_mode)) {
		close(fd);
		errno = S_ISFIFO(st.st_mode) ? EINVAL : errno;
		return NULL;
	}
	/* Clear O_NONBLOCK once we know it is not a FIFO so stdio writes stay blocking. */
	int flags = fcntl(fd, F_GETFL);
	if (flags >= 0)
		fcntl(fd, F_SETFL, flags & ~O_NONBLOCK);
	f = fdopen(fd, "w");
	if (!f)
		close(fd);
	return f;
}

static int parse_long(const char *str, long min, long max, long *val)
{
	char *end;

	errno = 0;
	*val = strtol(str, &end, 10);
	if (errno || end == str || *end || *val < min || *val > max)
		return -1;
	return 0;
}

static int parse_args(int argc, char **argv)
{
	static const struct option lopts[] = {
		{ "block", no_argument, NULL, OPT_BLOCK },
		{ "profile", required_argument, NULL, OPT_PROFILE },
		{ "stuck-ms", required_argument, NULL, OPT_STUCK_MS },
		{ "stale-us", required_argument, NULL, OPT_STALE_US },
		{ "adaptive", required_argument, NULL, OPT_ADAPTIVE },
		{ "symbols", no_argument, NULL, OPT_SYMBOLS },
		{ "probe-cost", no_argument, NULL, OPT_PROBE_COST },
		{ "trace", required_argument, NULL, OPT_TRACE },
		{ "interval", required_argument, NULL, 'i' },
		{ "duration", required_argument, NULL, 'd' },
		{ "output", required_argument, NULL, 'o' },
		{ "log", required_argument, NULL, 'l' },
		{ "alert-us", required_argument, NULL, 'a' },
		{ "follow", no_argument, NULL, 'f' },
		{ "top", required_argument, NULL, 't' },
		{ "basic", no_argument, NULL, 'b' },
		{ "live", no_argument, NULL, 'L' },
		{ "no-uprobe", no_argument, NULL, 'U' },
		{ "stop-on-exec", no_argument, NULL, 's' },
		{ "verbose", no_argument, NULL, 'v' },
		{ "quiet", no_argument, NULL, 'q' },
		{ "help", no_argument, NULL, 'h' },
		{ 0 }
	};
	long val;
	int c;

	while ((c = getopt_long(argc, argv, "i:d:o:l:a:ft:bLUsvqh", lopts,
				NULL)) != -1) {
		switch (c) {
		case OPT_BLOCK:
			opt.block = true;
			break;
		case OPT_PROFILE: {
			static const char *profiles[] = {"basic", "sched", "memory", "app", "full"};
			int i;

			for (i = CORE; i <= FULL; i++)
				if (!strcmp(profiles[i], optarg))
					break;
			if (i > FULL)
				return -1;
			opt.level = i;
			break;
		}
		case OPT_STUCK_MS:
			if (parse_long(optarg, 0, 86400000, &val))
				return -1;
			opt.stuck_ms = val;
			break;
		case OPT_STALE_US:
			if (parse_long(optarg, 0, MAX_MSG_AGE_NS / 1000, &val))
				return -1;
			opt.stale_us = val;
			break;
		case OPT_ADAPTIVE:
			if (parse_long(optarg, 2, 1000, &val))
				return -1;
			opt.adaptive = val;
			break;
		case OPT_SYMBOLS:
			opt.symbols = true;
			break;
		case OPT_PROBE_COST:
			opt.probe_cost = true;
			break;
		case OPT_TRACE:
			opt.trace_path = optarg;
			break;
		case 'h':
			usage(stdout, argv[0]);
			exit(EXIT_SUCCESS);
		case 'i':
			if (parse_double(optarg, 0.05, MAX_INTERVAL_SEC,
					 &opt.interval))
				return -1;
			break;
		case 'd':
			if (parse_double(optarg, 0, MAX_DURATION_SEC,
					 &opt.duration) || (opt.duration > 0 && opt.duration < 1e-9))
				return -1;
			break;
		case 'o':
			opt.out_path = optarg;
			break;
		case 'l':
			opt.log_path = optarg;
			break;
		case 'a':
			if (parse_long(optarg, 0, LONG_MAX / 1000, &val))
				return -1;
			opt.alert_us = val;
			break;
		case 'f':
			opt.follow = true;
			break;
		case 't':
			if (parse_long(optarg, 0, MAX_SYSCALL_NR, &val))
				return -1;
			opt.top_n = val;
			break;
		case 'b':
			opt.basic = true;
			break;
		case 'L':
			opt.live = true;
			break;
		case 'U':
			opt.no_uprobe = true;
			break;
		case 's':
			opt.stop_on_exec = true;
			break;
		case 'v':
			opt.verbosity++;
			break;
		case 'q':
			opt.verbosity = 0;
			break;
		default:
			return -1;
		}
	}
	if (opt.basic)
		opt.level = CORE;
	opt.basic = opt.level == CORE;
	if (opt.level < APP) {
		opt.no_uprobe = true;
		/* Stuck-syscall detection requires collect_details (t->sc_start). */
		opt.stuck_ms = 0;
	}
	if (opt.no_uprobe) {
		opt.stop_on_exec = false;
		opt.symbols = false;
		/* Do not advertise a stale threshold when message uprobes are disabled. */
		opt.stale_us = 0;
	}
	if (opt.basic) {
		opt.block = false;
		opt.live = false;
		if (opt.trace_path) {
			logmsg(0, "--trace needs the scheduler probes, which --basic disables\n");
			return -1;
		}
	}
	if (opt.level < FULL)
		opt.alert_us = opt.adaptive = 0;
	return optind < argc ? 0 : -1;
}

/* Pin the identity of each target before opening files or loading probes. */
static int add_cli_targets(int argc, char **argv)
{
	pid_t pid;

	if (argc - optind > MAX_TARGETS) {
		logmsg(0, "Too many processes (at most %d)\n", MAX_TARGETS);
		return -1;
	}
	for (int i = optind; i < argc; i++) {
		struct target *t;

		if (parse_pid(argv[i], &pid)) {
			usage(stderr, argv[0]);
			return -1;
		}
		t = add_target(pid);
		if (!t || !target_alive(t)) {
			logmsg(0, "Cannot observe PID %d (exited or unavailable)\n", pid);
			return -1;
		}
	}
	return 0;
}

/* Truncate only after every path was opened and checked. Compare the actual
 * descriptors so aliases and hard links cannot mix two outputs in one file. */
static int open_outputs(void)
{
	struct {
		const char *path;
		FILE **stream;
		struct stat st;
	} files[] = { { opt.out_path, &out, {} }, { opt.log_path, &diag, {} },
		      { opt.trace_path, &trace_file, {} } };
	size_t i, j;

	for (i = 0; i < ARRAY_SIZE(files); i++) {
		FILE *f = files[i].path ? open_write_nofollow(files[i].path) : *files[i].stream;

		if (files[i].path && !f) {
			perror(files[i].path);
			return -1;
		}
		*files[i].stream = f;
		if (f && fstat(fileno(f), &files[i].st)) {
			perror("fstat");
			return -1;
		}
		for (j = 0; j < i; j++) {
			/* Both standard streams may share a file if the caller redirected them. */
			if ((files[i].path || files[j].path) && S_ISREG(files[i].st.st_mode) &&
			    files[i].st.st_dev == files[j].st.st_dev &&
			    files[i].st.st_ino == files[j].st.st_ino) {
				fprintf(stderr, "Output, log and timeline must be distinct\n");
				return -1;
			}
		}
	}
	for (i = 0; i < ARRAY_SIZE(files); i++) {
		if (files[i].path && S_ISREG(files[i].st.st_mode) &&
		    ftruncate(fileno(*files[i].stream), 0)) {
			perror("ftruncate");
			return -1;
		}
	}
	return 0;
}

/* Allocate only the read buffers required by the selected profile. */
static int alloc_buffers(void)
{
	bool ok;

	if (skel->rodata->basic_only) {
		stats_percpu = calloc(ncpus, sizeof(*stats_percpu));
		ok = stats_percpu;
	} else {
		ext_percpu = calloc(ncpus, sizeof(*ext_percpu));
		ok = ext_percpu;
	}
	if (skel->rodata->collect_slowest) {
		slow_cpu = calloc(ncpus, sizeof(*slow_cpu));
		ok = ok && slow_cpu;
	}
	if (!opt.basic) {
		__u32 count = bpf_map__max_entries(skel->maps.threads);

		thread_keys = calloc(count, sizeof(*thread_keys));
		thread_vals = calloc(count, sizeof(*thread_vals));
		ok = ok && thread_keys && thread_vals;
	}
	if (!ok)
		perror("calloc");
	return ok ? 0 : -1;
}

/* Emit one sample per target covering the interval from `last` to `now`. */
static int sample_all(__u64 last, __u64 now, bool finished)
{
	double wall_s = (now - last) / 1e9;
	int i;

	/* Read committed totals before open slices. If a thread switches between
	 * reads we defer part of the slice to the next tick instead of adding it twice. */
	for (i = 0; i < ntargets; i++) {
		struct target *t = &targets[i];

		t->done = !target_alive(t);
		if (!skel->rodata->basic_only && read_ext(t->pid, &t->snapshot)) {
			logmsg(0, "observer: cannot read stats for %d\n", t->pid);
			return -1;
		}
	}
	if (!opt.basic)
		load_threads();
	for (i = 0; i < ntargets; i++) {
		struct target *t = &targets[i];

		/* A followed child that forked without exec has no uprobe yet. */
		if (!t->done && !t->uprobe_tried)
			attach_uprobe(t);
		sample_target(t, wall_s, now);
	}
	edge_count = 0;
	if (disk_active)
		print_disks(wall_s);
	if (!opt.basic) {
		scan_open_calls(last, now);
		for (i = 0; i < ntargets; i++) {
			if (!finished && !targets[i].done)
				continue;
			print_diagnosis(&targets[i]);
			print_symbols(targets[i].pid);
		}
	}
	return fflush(out) || ferror(out) ? -1 : 0;
}

/* Process events and sample until a signal, the duration, or the last target exit.
 * Counting begins at `last`, when the first target was registered. */
static int observe(struct ring_buffer *rb, __u64 last)
{
	__u64 start = mono_ns(), period = (__u64)(opt.interval * 1e9);
	__u64 deadline = start + period;
	__u64 end = opt.duration ? start + (__u64)(opt.duration * 1e9) : ~0ULL;

	for (;;) {
		__u64 next = deadline < end ? deadline : end, now = mono_ns();
		bool finished;
		long wait_ms = !stopping && next > now ? (long)((next - now + 999999) / 1000000) : 0;
		int err;

		if (resume_pending(now) && wait_ms > 10)
			wait_ms = 10;
		err = ring_buffer__poll(rb, (int)wait_ms);
		if (err < 0 && err != -EINTR) {
			logmsg(0, "ring buffer poll failed: %s\n", strerror(-err));
			return -1;
		}
		now = mono_ns();
		if (!stopping && now < next)
			continue;

		/* On signal or duration expiry, still emit the final partial interval. */
		partial = now < deadline;
		late_ms = now > next ? (now - next) / 1e6 : 0;
		sample_epoch = skel->bss->epoch++;
		if (ring_buffer__consume(rb) < 0)
			return -1;
		warn_unfollowed();
		now = mono_ns();
		finished = stopping || now >= end;
		if (sample_all(last, now, finished))
			return -1;
		remove_done_targets();
		if (opt.live)
			draw_live();
		last = now;
		deadline += period;
		if (deadline < now)
			deadline = now + period;

		/* A child process may have been forked during sampling. */
		if (!ntargets && ring_buffer__consume(rb) < 0)
			return -1;
		if (!ntargets)
			logmsg(1, "observer: all targets exited\n");
		if (finished || !ntargets)
			break;
	}
	if (trace_file) {
		/* Drain slices that closed during the last sample, then refresh thread states
		 * so finish_trace() only closes slices that are genuinely still open. */
		ring_buffer__consume(rb);
		if (!opt.basic && ntargets)
			load_threads();
		finish_trace(mono_ns());
	}
	return 0;
}

int main(int argc, char **argv)
{
	struct ring_buffer *rb = NULL;
	int ret = 1, err, i, stats_fd = -1;
	__u64 first;

	out = stdout;
	diag = stderr;
	if (parse_args(argc, argv)) {
		usage(stderr, argv[0]);
		return 1;
	}
	libbpf_set_print(libbpf_print);

	ncpus = libbpf_num_possible_cpus();
	if (ncpus <= 0) {
		logmsg(0, "Cannot determine CPU count: %s\n", strerror(-ncpus));
		return 1;
	}
	if (add_cli_targets(argc, argv))
		goto out;

	/* Install signal handlers before attaching so stopped targets are always released on exit. */
	signal(SIGINT, on_signal);
	signal(SIGTERM, on_signal);
	signal(SIGHUP, on_signal);
	signal(SIGPIPE, on_signal);

	if (open_outputs())
		goto out;
	single_mode = ntargets == 1 && !opt.follow;
	err = setup_bpf(true);
	/* Retry without optional probes only when optional probes were actually requested. */
	if (err && (opt.level >= MEMORY || opt.block)) {
		logmsg(1, "observer: optional probes unavailable (%s), "
			  "retrying without them\n", strerror(-err));
		err = setup_bpf(false);
	}
	if (err) {
		logmsg(0, "Failed to load/attach BPF programs: %s\n",
		       strerror(-err));
		goto out;
	}
	if (opt.level >= APP)
		fill_sc_class();
	if (alloc_buffers())
		goto out;
	rb = ring_buffer__new(bpf_map__fd(skel->maps.events), on_event, NULL,
			      NULL);
	if (!rb) {
		logmsg(0, "Failed to create ring buffer\n");
		goto out;
	}
	if (trace_file && ring_buffer__add(rb, bpf_map__fd(skel->maps.trace_events),
					   on_trace, NULL)) {
		logmsg(0, "Failed to create the timeline buffer\n");
		goto out;
	}
	if (opt.probe_cost) {
		/* The kernel times programs for as long as this descriptor stays open. */
		stats_fd = bpf_enable_stats(BPF_STATS_RUN_TIME);
		if (stats_fd < 0)
			logmsg(0, "observer: probe cost unavailable: %s\n", strerror(errno));
	}

	first = mono_ns();
	for (i = 0; i < ntargets; i++) {
		struct target *t = &targets[i];

		if (track_pid(t->pid) || !target_alive(t)) {
			logmsg(0, "Cannot observe process %d\n", t->pid);
			goto out;
		}
		attach_uprobe(t);
	}

	/* Readiness banner waited on by run.sh and check.py. */
	fprintf(stderr, "Watching PID %d; Ctrl-C to stop.\n", targets[0].pid);
	for (i = 1; i < ntargets; i++)
		logmsg(1, "Watching PID %d\n", targets[i].pid);

	ret = observe(rb, first) ? 1 : 0;
	if (stats_fd >= 0)
		print_probe_cost();
	if (fflush(out))
		ret = 1;

out:
	if (rb)
		release_stopped_targets(rb);
	ring_buffer__free(rb);
	for (i = 0; i < ntargets; i++)
		close_target(&targets[i]);
	if (stats_fd >= 0)
		close(stats_fd);
	observer_bpf__destroy(skel);
	free(slow_cpu);
	free(stats_percpu);
	free(ext_percpu);
	free(thread_keys);
	free(thread_vals);
	if (out && out != stdout && fclose(out))
		ret = 1;
	if (trace_file) {
		/* Ensure the Chrome Trace JSON array is always valid even on early error exit. */
		close_trace_json();
		if (fclose(trace_file))
			ret = 1;
	}
	if (diag && diag != stderr && fclose(diag))
		ret = 1;
	return read_errors ? 1 : ret;
}
