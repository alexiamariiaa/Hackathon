#include <errno.h>
#include <getopt.h>
#include <limits.h>
#include <signal.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <linux/types.h>
#include <bpf/bpf.h>
#include <bpf/libbpf.h>

#include "observer.h"
#include "observer.skel.h"
#include "syscall_names.h"

#define SAMPLE_INTERVAL_SEC 1
#define DEFAULT_TOP_N 5
#define MAX_INTERVAL_SEC 86400.0
#define MAX_DURATION_SEC 1e9
/* How long a target stopped on exec is resumed for, see struct target. */
#define RELEASE_NS (500 * 1000000ULL)

static volatile sig_atomic_t stopping;

static void on_signal(int sign)
{
	(void)sign;
	stopping = 1;
}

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

	/* For per-CPU maps the value buffer holds one entry per possible CPU. */
	err = bpf_map__lookup_elem(map, &zero, sizeof(zero), percpu,
				   (size_t)ncpus * sizeof(*percpu), 0);
	if (err)
		return err;

	for (cpu = 0; cpu < ncpus; cpu++)
		stats_add(total, &percpu[cpu]);

	return 0;
}

/* ================================================================== */
/* Bonus: options, extended metrics, events                            */
/* ================================================================== */

struct options {
	double interval;	/* seconds */
	double duration;	/* seconds, 0 = until the targets exit */
	const char *out_path;
	const char *log_path;
	int verbosity;		/* 0 quiet, 1 normal, 2 verbose */
	__u64 alert_us;
	bool follow;
	bool basic;		/* only the fields required by the task */
	bool live;
	bool no_uprobe;
	bool stop_on_exec;
	int top_n;
};

static struct options opt = {
	.interval = SAMPLE_INTERVAL_SEC,
	.verbosity = 1,
	.top_n = DEFAULT_TOP_N,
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

static bool libbpf_quiet; /* expected failures, e.g. probing for map_set */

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
	bool done;
	bool have_prev;
	bool uprobe_tried;
	/*
	 * With --stop-on-exec the BPF side stops the target with SIGSTOP. The
	 * kernel may deliver it slightly late, after our first SIGCONT, so keep
	 * resuming the target for a short while.
	 */
	__u64 release_until;
	struct ext_stats prev;
	__u64 prev_cpu_ns;
	struct sc_val prev_sc[MAX_SYSCALL_NR];
	struct bpf_link *uprobe;
};

static struct target targets[MAX_TARGETS];
static int ntargets;
static bool single_mode; /* exactly one PID, no follow: use the TODO path */

static struct observer_bpf *skel;
static int ncpus;
static struct ext_stats *ext_percpu;
static struct syscall_stats *stats_percpu;
static __u32 *thread_keys;
static struct tstate *thread_vals;
static struct syscall_stats stats_prev;

static __u64 mono_ns(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (__u64)ts.tv_sec * 1000000000ULL + ts.tv_nsec;
}

static const char *sc_name(__u32 nr, char *buf, size_t len)
{
	if (nr < sizeof(syscall_names) / sizeof(syscall_names[0]) &&
	    syscall_names[nr])
		return syscall_names[nr];
	snprintf(buf, len, "sys_%u", nr);
	return buf;
}

/*
 * Copy a kernel comm into a JSON-safe string. A process can put any bytes in
 * its name, so everything except printable ASCII is replaced.
 */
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

/* CPU time of threads that are on a CPU right now (not yet committed). */
static __u64 running_cpu_ns(pid_t pid, __u64 now)
{
	__u32 count = bpf_map__max_entries(skel->maps.threads), token, i;
	__u64 sum = 0;

	/*
	 * Read the map in one batch: threads exit meanwhile, and iterating with
	 * get_next_key() starts over when the current key is deleted. ENOENT
	 * only means that the end of the map was reached.
	 */
	if (bpf_map_lookup_batch(bpf_map__fd(skel->maps.threads), NULL, &token,
				 thread_keys, thread_vals, &count, NULL) &&
	    errno != ENOENT)
		return 0;
	for (i = 0; i < count; i++) {
		const struct tstate *t = &thread_vals[i];

		if (t->tgid == (__u32)pid && t->on_cpu && now > t->on_ts)
			sum += now - t->on_ts;
	}
	return sum;
}

static __u64 hist_total(const __u64 *h)
{
	__u64 n = 0;
	int b;

	for (b = 0; b < LOG2_BUCKETS; b++)
		n += h[b];
	return n;
}

/* Percentile (0..1) of a log2 ns histogram, in microseconds. */
static double hist_pct_us(const __u64 *h, double p)
{
	__u64 total = hist_total(h), cum = 0;
	double target, lo, hi;
	int b;

	if (!total)
		return 0;
	target = p * total;
	if (target < 1)
		target = 1;
	for (b = 0; b < LOG2_BUCKETS; b++) {
		if (!h[b])
			continue;
		if (cum + h[b] >= target) {
			lo = b ? (double)(1ULL << b) : 0;
			hi = (double)(1ULL << (b + 1));
			return (lo + (hi - lo) * (target - cum) / h[b]) / 1000.0;
		}
		cum += h[b];
	}
	return (double)(1ULL << LOG2_BUCKETS) / 1000.0;
}

static void print_pcts(const char *name, const __u64 *h)
{
	fprintf(out, ",\"%s\":{\"count\":%llu,\"p50\":%.1f,\"p95\":%.1f"
		     ",\"p99\":%.1f,\"p999\":%.1f}",
		name, (unsigned long long)hist_total(h), hist_pct_us(h, 0.50),
		hist_pct_us(h, 0.95), hist_pct_us(h, 0.99),
		hist_pct_us(h, 0.999));
}

/* Non-empty buckets as [upper bound in us, count]. */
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

struct sc_row {
	__u32 nr;
	struct sc_val v;
};

static int cmp_sc_row(const void *a, const void *b)
{
	const struct sc_row *x = a, *y = b;

	if (x->v.total_ns != y->v.total_ns)
		return x->v.total_ns < y->v.total_ns ? 1 : -1;
	return x->v.count < y->v.count ? 1 : -1;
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
		if (bpf_map_lookup_elem(fd, &key, &v))
			continue;
		rows[n].nr = key.nr;
		rows[n].v.count = v.count - t->prev_sc[key.nr].count;
		rows[n].v.errors = v.errors - t->prev_sc[key.nr].errors;
		rows[n].v.total_ns = v.total_ns - t->prev_sc[key.nr].total_ns;
		rows[n].v.max_ns = v.max_ns;
		t->prev_sc[key.nr] = v;
		if (rows[n].v.count)
			n++;
	}
	qsort(rows, n, sizeof(rows[0]), cmp_sc_row);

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
		fprintf(out, ",\"rss_bytes\":null");
		return;
	}
	/* file + anon + shmem; the tracepoint reports bytes */
	bytes = r.member[0] + r.member[1] + r.member[3];
	fprintf(out, ",\"rss_bytes\":%lld", bytes);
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
	struct ext_stats e, d;
	__u64 cpu_total, cpu_delta;
	double cpu_pct;
	int b;

	if (read_ext(t->pid, &e)) {
		logmsg(1, "observer: cannot read stats for %d\n", t->pid);
		return;
	}
	d = e;
	if (t->have_prev)
		ext_sub(&d, &t->prev);

	if (single_mode) {
		/* the required path: global per-CPU stats map */
		if (read_totals(skel->maps.stats, stats_percpu, ncpus, &cur)) {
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

	cpu_total = e.cpu_ns + running_cpu_ns(t->pid, now);
	/*
	 * A thread switched out between the two reads above is in neither of
	 * them. Never go backwards; the next sample catches up.
	 */
	if (cpu_total < t->prev_cpu_ns)
		cpu_total = t->prev_cpu_ns;
	cpu_delta = cpu_total - t->prev_cpu_ns;
	cpu_pct = wall_s > 0 ? cpu_delta / 1e9 / wall_s * 100.0 : 0;

	print_sample(t->pid, &base);
	if (!opt.basic) {
		fprintf(out, ",\"event\":\"sample\",\"interval_s\":%.3f", wall_s);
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
		fprintf(out, ",\"page_faults\":%llu,\"minor_page_faults\":%llu"
			     ",\"major_page_faults\":%llu",
			(unsigned long long)d.faults,
			(unsigned long long)(d.faults - d.major_faults),
			(unsigned long long)d.major_faults);
		print_pcts("page_fault_latency_us", d.fault_log2);
		print_rss(t->pid);
		fprintf(out, ",\"messages\":%llu,\"messages_per_sec\":%.1f"
			     ",\"messages_invalid\":%llu",
			(unsigned long long)d.msgs,
			wall_s > 0 ? d.msgs / wall_s : 0,
			(unsigned long long)d.msgs_invalid);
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
		r->e2e_p99 = hist_pct_us(d.e2e_log2, 0.99);
	}

	t->prev = e;
	t->prev_cpu_ns = cpu_total;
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

static bool pid_exists(pid_t pid)
{
	return kill(pid, 0) == 0 || errno == EPERM;
}

/*
 * The BPF side removes a process from the targets map when its last thread
 * exits. kill() alone is not enough: it also succeeds for zombies.
 */
static bool target_alive(pid_t pid)
{
	__u32 key = pid;
	__u8 val;

	return !bpf_map__lookup_elem(skel->maps.targets, &key, sizeof(key),
				     &val, sizeof(val), 0) && pid_exists(pid);
}

static void attach_uprobe(struct target *t)
{
	LIBBPF_OPTS(bpf_uprobe_opts, uo, .func_name = "map_set");
	char exe[64], path[PATH_MAX];
	ssize_t n;

	if (opt.no_uprobe)
		return;
	t->uprobe_tried = true;
	snprintf(exe, sizeof(exe), "/proc/%d/exe", t->pid);
	n = readlink(exe, path, sizeof(path) - 1);
	if (n <= 0)
		return;
	path[n] = '\0';
	bpf_link__destroy(t->uprobe); /* previous image, after an exec */
	libbpf_quiet = true;
	t->uprobe = bpf_program__attach_uprobe_opts(skel->progs.on_map_set,
						    t->pid, path, 0, &uo);
	libbpf_quiet = false;
	if (!t->uprobe)
		logmsg(2, "observer: no map_set() in %s, no e2e latency for %d\n",
		       path, t->pid);
	else
		logmsg(2, "observer: e2e latency uprobe on %s:map_set\n", path);
}

/* Start reporting a process; returns NULL if there is no free slot. */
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
	return t;
}

/* Tell the BPF side to observe a process given on the command line. */
static int track_pid(pid_t pid)
{
	__u32 key = pid;
	__u8 one = 1;

	return bpf_map__update_elem(skel->maps.targets, &key, sizeof(key), &one,
				    sizeof(one), BPF_ANY);
}

/* Drop everything the BPF side keeps for a process. */
static void forget_pid(pid_t pid)
{
	int fd = bpf_map__fd(skel->maps.per_syscall);
	struct sc_key sc = { .tgid = pid };
	__u32 key = pid;

	bpf_map__delete_elem(skel->maps.targets, &key, sizeof(key), 0);
	bpf_map__delete_elem(skel->maps.ext, &key, sizeof(key), 0);
	bpf_map__delete_elem(skel->maps.rss, &key, sizeof(key), 0);
	for (sc.nr = 0; sc.nr < MAX_SYSCALL_NR; sc.nr++)
		bpf_map_delete_elem(fd, &sc);
}

/* Free the slots of the processes that reported their last interval. */
static void remove_done_targets(void)
{
	int i, kept = 0;

	for (i = 0; i < ntargets; i++) {
		if (targets[i].done) {
			bpf_link__destroy(targets[i].uprobe);
			forget_pid(targets[i].pid);
			continue;
		}
		if (kept != i)
			targets[kept] = targets[i];
		kept++;
	}
	ntargets = kept;
}

static struct target *find_target(pid_t pid)
{
	int i;

	for (i = 0; i < ntargets; i++)
		if (targets[i].pid == pid)
			return &targets[i];
	return NULL;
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

/*
 * Let go of every target stopped by --stop-on-exec. No new process may be
 * stopped once we stop listening, so the order matters: detach the program
 * that stops them, handle the events it already sent, resume the targets.
 */
static void release_stopped_targets(struct ring_buffer *rb)
{
	bool pending;
	int i;

	if (!opt.stop_on_exec)
		return;
	bpf_link__destroy(skel->links.on_exec);
	skel->links.on_exec = NULL;
	do {
		usleep(10000); /* also lets a running on_exec() finish */
		ring_buffer__consume(rb);
		pending = false;
		for (i = 0; i < ntargets; i++) {
			if (targets[i].release_until <= mono_ns())
				continue;
			kill(targets[i].pid, SIGCONT);
			pending = true;
		}
	} while (pending);
}

static const char *verdict(const struct event *e, char *buf, size_t len)
{
	__u64 on_cpu = e->dur_ns > e->blocked_ns + e->runq_ns ?
			       e->dur_ns - e->blocked_ns - e->runq_ns : 0;
	char culprit[COMM_LEN], nb[32];

	json_comm(culprit, e->culprit);
	if (e->runq_ns >= e->blocked_ns && e->runq_ns >= on_cpu)
		snprintf(buf, len, "CPU contention: runnable but waiting for "
				   "a CPU (%u preemption(s), last by %s)",
			 e->preemptions, culprit[0] ? culprit : "?");
	else if (e->blocked_ns >= on_cpu)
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

		snprintf(buf + l, len - l, "; migrated %u time(s) (cold cache)",
			 e->migrations);
	}
	return buf;
}

static int on_event(void *ctx, void *data, size_t size)
{
	const struct event *e = data;
	char comm[COMM_LEN], nb[32], vb[160];
	struct target *t;

	(void)ctx;
	if (size < sizeof(*e))
		return 0;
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
			logmsg(1, "observer: no free slot for child %u\n", e->tgid);
			forget_pid(e->tgid);
		}
		/* the child exec()s later; its uprobe is attached lazily */
		break;
	case EV_EXEC:
		fprintf(out, "{\"timestamp\":%lld,\"event\":\"exec\",\"pid\":%u"
			     ",\"comm\":\"%s\"}\n",
			(long long)time(NULL), e->tgid, comm);
		t = find_target(e->tgid);
		if (t)
			attach_uprobe(t);
		/* resume it even if we have no slot for it */
		if (e->stopped) {
			kill((pid_t)e->tgid, SIGCONT);
			if (t)
				t->release_until = mono_ns() + RELEASE_NS;
		}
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
			     ",\"verdict\":\"%s\"}\n",
			(long long)time(NULL), e->tgid, e->tid, comm,
			sc_name(e->sc_nr, nb, sizeof(nb)), (long long)e->ret,
			e->dur_ns / 1e3, e->blocked_ns / 1e3, e->runq_ns / 1e3,
			e->dur_ns > e->blocked_ns + e->runq_ns ?
				(e->dur_ns - e->blocked_ns - e->runq_ns) / 1e3 :
				0.0,
			e->preemptions, e->voluntary, e->migrations, e->faults,
			vb);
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

static void fill_sc_class(void)
{
	static const char *const rd[] = { "read", "readv", "pread64",
		"preadv", "preadv2", "recvfrom", "recvmsg" };
	static const char *const wr[] = { "write", "writev", "pwrite64",
		"pwritev", "pwritev2", "sendto", "sendmsg", "sendfile" };
	static const char *const sy[] = { "fsync", "fdatasync" };
	size_t n = sizeof(syscall_names) / sizeof(syscall_names[0]), i, j;

	for (i = 0; i < n && i < MAX_SYSCALL_NR; i++) {
		__u32 key = i;
		__u8 cls = SC_OTHER;

		if (!syscall_names[i])
			continue;
		for (j = 0; j < sizeof(rd) / sizeof(rd[0]); j++)
			if (!strcmp(syscall_names[i], rd[j]))
				cls = SC_READ;
		for (j = 0; j < sizeof(wr) / sizeof(wr[0]); j++)
			if (!strcmp(syscall_names[i], wr[j]))
				cls = SC_WRITE;
		for (j = 0; j < sizeof(sy) / sizeof(sy[0]); j++)
			if (!strcmp(syscall_names[i], sy[j]))
				cls = SC_SYNC;
		if (!strcmp(syscall_names[i], "recvmmsg"))
			cls = SC_READ_MSGS;
		if (!strcmp(syscall_names[i], "sendmmsg"))
			cls = SC_WRITE_MSGS;
		if (cls != SC_OTHER)
			bpf_map__update_elem(skel->maps.sc_class, &key,
					     sizeof(key), &cls, sizeof(cls),
					     BPF_ANY);
	}
}

/* Open, load and attach; retry without optional programs if needed. */
static int setup_bpf(pid_t first_pid, bool optional)
{
	int err;

	skel = observer_bpf__open();
	if (!skel) {
		logmsg(0, "Failed to open BPF object\n");
		return -1;
	}
	skel->rodata->target_tgid = first_pid;
	skel->rodata->alert_ns = opt.alert_us * 1000ULL;
	skel->rodata->follow_children = opt.follow;
	skel->rodata->stop_on_exec = opt.stop_on_exec;
	skel->rodata->page_size = sysconf(_SC_PAGESIZE);
	if (!optional) {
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

static void usage(const char *prog)
{
	fprintf(stderr,
		"Usage: %s [options] PID [PID...]\n"
		"  -i, --interval SEC   sampling interval (default 1)\n"
		"  -d, --duration SEC   stop after SEC seconds\n"
		"  -o, --output FILE    write JSON lines to FILE (default stdout)\n"
		"  -l, --log FILE       diagnostics log (default stderr)\n"
		"  -a, --alert-us US    report syscalls slower than US with root cause\n"
		"  -f, --follow         also observe child processes\n"
		"  -t, --top N          per-syscall breakdown size (default %d)\n"
		"  -b, --basic          print only the required fields\n"
		"  -L, --live           live dashboard on stderr\n"
		"  -U, --no-uprobe      no end-to-end market latency uprobe\n"
		"  -s, --stop-on-exec   pause a target after exec() until the uprobe is\n"
		"                       attached, so that no message is missed\n"
		"  -v, --verbose        more diagnostics (repeatable)\n"
		"  -q, --quiet          no diagnostics\n",
		prog, DEFAULT_TOP_N);
}

/* Parse a number in [min, max]; also rejects nan, inf and empty strings. */
static int parse_double(const char *str, double min, double max, double *val)
{
	char *end;

	*val = strtod(str, &end);
	if (end == str || *end || !(*val >= min && *val <= max))
		return -1;
	return 0;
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
		case 'i':
			if (parse_double(optarg, 0.05, MAX_INTERVAL_SEC,
					 &opt.interval))
				return -1;
			break;
		case 'd':
			if (parse_double(optarg, 0, MAX_DURATION_SEC,
					 &opt.duration))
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
	return optind < argc ? 0 : -1;
}

int main(int argc, char **argv)
{
	struct ring_buffer *rb = NULL;
	__u64 start, last, deadline, now;
	int ret = 1, err, i;
	pid_t pid;

	out = stdout;
	diag = stderr;
	if (parse_args(argc, argv)) {
		usage(argv[0]);
		return 1;
	}
	if (opt.out_path && !(out = fopen(opt.out_path, "w"))) {
		perror(opt.out_path);
		return 1;
	}
	if (opt.log_path && !(diag = fopen(opt.log_path, "w"))) {
		perror(opt.log_path);
		return 1;
	}
	libbpf_set_print(libbpf_print);

	ncpus = libbpf_num_possible_cpus();
	if (ncpus <= 0) {
		logmsg(0, "Cannot determine CPU count: %s\n", strerror(-ncpus));
		return 1;
	}

	stats_percpu = calloc(ncpus, sizeof(*stats_percpu));
	ext_percpu = calloc(ncpus, sizeof(*ext_percpu));
	if (!stats_percpu || !ext_percpu) {
		perror("calloc");
		goto out;
	}

	if (argc - optind > MAX_TARGETS) {
		logmsg(0, "Too many processes (at most %d)\n", MAX_TARGETS);
		goto out;
	}
	/* from the last to the first, so that pid ends up as the first one */
	for (i = argc - 1; i >= optind; i--) {
		if (parse_pid(argv[i], &pid)) {
			usage(argv[0]);
			goto out;
		}
		if (!pid_exists(pid)) {
			logmsg(0, "Process %d does not exist\n", pid);
			goto out;
		}
	}

	/*
	 * Handled before anything is attached: whatever ends the observer, the
	 * targets must be released. SIGPIPE: the reader of our output is gone.
	 */
	signal(SIGINT, on_signal);
	signal(SIGTERM, on_signal);
	signal(SIGHUP, on_signal);
	signal(SIGPIPE, on_signal);

	err = setup_bpf(pid, true);
	if (err) {
		logmsg(1, "observer: optional probes unavailable (%s), "
			  "retrying without them\n", strerror(-err));
		err = setup_bpf(pid, false);
	}
	if (err) {
		logmsg(0, "Failed to load/attach BPF programs: %s\n",
		       strerror(-err));
		goto out;
	}
	fill_sc_class();

	thread_keys = calloc(bpf_map__max_entries(skel->maps.threads),
			     sizeof(*thread_keys));
	thread_vals = calloc(bpf_map__max_entries(skel->maps.threads),
			     sizeof(*thread_vals));
	if (!thread_keys || !thread_vals) {
		perror("calloc");
		goto out;
	}

	rb = ring_buffer__new(bpf_map__fd(skel->maps.events), on_event, NULL,
			      NULL);
	if (!rb) {
		logmsg(0, "Failed to create ring buffer\n");
		goto out;
	}

	for (i = optind; i < argc; i++) {
		struct target *t;

		if (parse_pid(argv[i], &pid))
			goto out; /* checked above */
		t = add_target(pid);
		if (!t || track_pid(pid)) {
			logmsg(0, "Cannot observe process %d\n", pid);
			goto out;
		}
		attach_uprobe(t);
	}
	single_mode = ntargets == 1 && !opt.follow;

	/* run.sh waits for this line: the programs are attached now */
	fprintf(stderr, "Watching PID %d; Ctrl-C to stop.\n", targets[0].pid);
	for (i = 1; i < ntargets; i++)
		logmsg(1, "Watching PID %d\n", targets[i].pid);

	start = last = mono_ns();
	deadline = start + (__u64)(opt.interval * 1e9);
	while (!stopping) {
		long wait_ms;

		now = mono_ns();
		wait_ms = deadline > now ? (long)((deadline - now) / 1000000) : 0;
		for (i = 0; i < ntargets; i++) {
			if (targets[i].release_until > now) {
				kill(targets[i].pid, SIGCONT);
				if (wait_ms > 10)
					wait_ms = 10;
			}
		}
		err = ring_buffer__poll(rb, (int)wait_ms);
		if (err < 0 && err != -EINTR) {
			logmsg(0, "ring buffer poll failed: %s\n",
			       strerror(-err));
			break;
		}
		if (stopping)
			break; /* don't emit a partial interval */
		now = mono_ns();
		if (now < deadline)
			continue;

		ring_buffer__consume(rb);
		warn_unfollowed();
		for (i = 0; i < ntargets; i++) {
			struct target *t = &targets[i];
			/* checked first: the last sample must be complete */
			bool alive = target_alive(t->pid);

			if (alive && !t->uprobe_tried)
				attach_uprobe(t); /* forked without exec() */
			sample_target(t, (now - last) / 1e9, now);
			t->done = !alive;
		}
		remove_done_targets();
		if (opt.live)
			draw_live();
		last = now;
		deadline += (__u64)(opt.interval * 1e9);
		if (deadline < now)
			deadline = now + (__u64)(opt.interval * 1e9);

		if (!ntargets)
			ring_buffer__consume(rb); /* children that just started */
		if (!ntargets) {
			logmsg(1, "observer: all targets exited\n");
			break;
		}
		if (opt.duration > 0 && now - start >= opt.duration * 1e9)
			break;
	}
	ret = 0;

out:
	if (rb)
		release_stopped_targets(rb);
	ring_buffer__free(rb);
	for (i = 0; i < ntargets; i++)
		bpf_link__destroy(targets[i].uprobe);
	observer_bpf__destroy(skel);
	free(stats_percpu);
	free(ext_percpu);
	free(thread_keys);
	free(thread_vals);
	if (out && out != stdout)
		fclose(out);
	if (diag && diag != stderr)
		fclose(diag);
	return ret;
}
