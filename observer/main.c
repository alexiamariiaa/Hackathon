#include <errno.h>
#include <fcntl.h>
#include <getopt.h>
#include <limits.h>
#include <signal.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <sys/stat.h>
#include <unistd.h>
#include <linux/types.h>
#include <bpf/bpf.h>
#include <bpf/libbpf.h>

#include "observer.h"
#include "observer.skel.h"
#include "syscall_names.h"

#define SAMPLE_INTERVAL_SEC 1
#define DEFAULT_TOP_N 5
/* Un apel deschis de atâta timp este raportat ca blocat. */
#define DEFAULT_STUCK_MS 5000
/* Vârsta de la care un preț este considerat expirat. */
#define DEFAULT_STALE_US 1000
#define MAX_INTERVAL_SEC 86400.0
#define MAX_DURATION_SEC 1e9
/* Perioada în care repetăm SIGCONT după exec. */
#define RELEASE_NS (500 * 1000000ULL)

static volatile sig_atomic_t stopping;

static void on_signal(int sign)
{
	(void)sign;
	stopping = 1;
}

/* Acceptăm doar PID-uri pozitive, fără sufixe sau conversii parțiale. */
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

/* Adunăm aceleași câmpuri pentru toate nucleele, inclusiv erorile. */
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

/* Hărțile rămân cumulative. Scădem citirea precedentă doar din copie. */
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

	/* Harta rezervă câte o valoare pentru fiecare CPU posibil. */
	err = bpf_map__lookup_elem(map, &zero, sizeof(zero), percpu,
				   (size_t)ncpus * sizeof(*percpu), 0);
	if (err)
		return err;

	for (cpu = 0; cpu < ncpus; cpu++)
		stats_add(total, &percpu[cpu]);

	return 0;
}

/* ================================================================== */
/* Opțiuni, metrici suplimentare și evenimente. */
/* ================================================================== */

enum profile { CORE, SCHED, MEMORY, APP, FULL };

struct options {
	enum profile level;
	bool block;
	double interval;	/* Secunde între citiri. */
	double duration;	/* Secunde. Zero înseamnă până ies toate procesele. */
	const char *out_path;
	const char *log_path;
	int verbosity;		/* 0 minim, 1 normal, 2 detaliat. */
	__u64 alert_us;
	bool follow;
	bool basic;		/* Doar câmpurile obligatorii. */
	bool live;
	bool no_uprobe;
	bool stop_on_exec;
	int top_n;
	__u64 stuck_ms;		/* Zero dezactivează. */
	__u64 stale_us;		/* Zero dezactivează. */
	__u32 adaptive;		/* De câte ori peste durata obișnuită. Zero dezactivează. */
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

static bool libbpf_quiet; /* Lipsa simbolului map_set este normală la producători. */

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
	bool alive, read_ok;	/* Starea și reușita citirii curente. */
	/* Repetăm SIGCONT doar pentru o țintă oprită de noi la exec. */
	__u64 release_until;
	struct ext_stats prev, cur;
	struct sc_val prev_sc[MAX_SYSCALL_NR];
	__u64 open_ns;	/* Cel mai vechi apel neterminat la ultima citire. */
	__u32 open_nr;
	struct bpf_link *uprobe, *retprobe;
};

static struct target targets[MAX_TARGETS];
static int ntargets;

static struct target *find_target(pid_t pid)
{
	int i;

	for (i = 0; i < ntargets; i++)
		if (targets[i].pid == pid)
			return &targets[i];
	return NULL;
}

static bool single_mode; /* Un singur PID, fără urmărirea copiilor. */

static struct observer_bpf *skel;
static int ncpus;
static struct ext_stats *ext_percpu;
static struct syscall_stats *stats_percpu;
static __u64 read_errors;
static __u32 *thread_keys;
static struct tstate *thread_vals;
static struct syscall_stats stats_prev;

/* Ceasul monoton nu sare când se modifică ora sistemului. */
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
	if (nr < sizeof(syscall_names) / sizeof(syscall_names[0]) &&
	    syscall_names[nr])
		return syscall_names[nr];
	snprintf(buf, len, "sys_%u", nr);
	return buf;
}

/* Filtrăm caracterele care ar putea strica șirurile JSON. */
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

/* ext_stats conține exclusiv valori u64 și tablouri de u64. */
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

/* Citim întreaga hartă `threads` din kernel O SINGURĂ DATĂ pe interval (nu pentru fiecare PID).
 * Folosim o buclă cu bpf_map_lookup_batch() pentru că kernelul poate întoarce datele pe bucăți
 * (batch-uri parțiale) până când semnalează ENOENT (= nu mai sunt intrări de citit). */
static __u32 load_threads(void)
{
	__u32 cap = bpf_map__max_entries(skel->maps.threads);
	__u32 total = 0, token = 0, *in_batch = NULL;
	int fd = bpf_map__fd(skel->maps.threads);

	while (total < cap) {
		/* Cerem cel mult câte locuri libere mai avem în buffer. */
		__u32 batch = cap - total;
		int err = bpf_map_lookup_batch(fd, in_batch, &token,
					       thread_keys + total,
					       thread_vals + total, &batch,
					       NULL);

		if (!err) {
			/* Am primit un lot valid; avansăm cursorul (`in_batch = &token`) și continuăm. */
			total += batch;
			in_batch = &token;
			if (!batch)
				break;
			continue;
		}
		if (errno == ENOENT) {
			/* ENOENT înseamnă că acesta a fost ultimul lot; adăugăm elementele citite și ieșim. */
			total += batch;
			break;
		}
		/* Orice altă eroare este raportată în observer_health.read_errors_total. */
		read_errors++;
		break;
	}
	return total;
}

/* Adăugăm porțiunea încă „deschisă” (în desfășurare chiar acum) pentru fiecare fir al procesului:
 * ex. un fir care rulează continuu pe CPU fără context switch tot trebuie contorizat la cpu_ns. */
static void add_pending(pid_t pid, __u64 now, struct ext_stats *total,
			__u32 nthreads)
{
	__u32 i;

	for (i = 0; i < nthreads; i++) {
		const struct tstate *t = &thread_vals[i];

		/* Ne uităm doar la firele care aparțin acestui PID. */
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

/* Estimăm percentila din histograma în ns și o afișăm în µs. */
static double estimate_us(const __u64 *h, double p, double limit_ns, double *bounds)
{
	__u64 total = hist_total(h), cum = 0;
	double target, lo, hi;
	int b;

	if (!total)
		return 0;
	target = p * total;
	/* Interpolare în interiorul clasei, inclusiv pentru un singur element. */
	for (b = 0; b < LOG2_BUCKETS; b++) {
		if (!h[b])
			continue;
		if (cum + h[b] >= target) {
			lo = b ? (double)(1ULL << b) : 0;
			hi = (double)(1ULL << (b + 1));
			if (limit_ns) {
				/* Asigurăm lo <= hi chiar dacă limita e sub marginea inferioară a clasei. */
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
	/* Expunem și limitele clasei pentru a evita falsa precizie în coada distribuției. */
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

/* Clase nenule în formatul [limită superioară în µs, număr]. */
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

/* La egalitate folosim numărul apelului pentru o ordine reproductibilă. */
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
		if (bpf_map_lookup_elem(fd, &key, &v))
			continue;
		rows[n].nr = key.nr;
		rows[n].v.count = v.count - t->prev_sc[key.nr].count;
		rows[n].v.errors = v.errors - t->prev_sc[key.nr].errors;
		rows[n].v.total_ns = v.total_ns - t->prev_sc[key.nr].total_ns;
		t->prev_sc[key.nr] = v;
		if (rows[n].v.count)
			n++;
	}
	qsort(rows, n, sizeof(rows[0]), cmp_sc_row);

	/* Lista completă permite însumarea corectă pe toată rularea. */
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
	/* RSS include pagini de fișier, anonime și partajate. Excludem swap.
	 * Contoarele per-CPU din kernel pot avea temporar derivă negativă, deci limităm la 0. */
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

/*
 * Citim totalurile tuturor țintelor înainte de harta threads. În ordinea inversă,
 * o perioadă încheiată între cele două citiri ar fi numărată de două ori: o dată
 * în total și o dată ca porțiune deschisă. Așa poate doar să lipsească temporar,
 * iar eșantionul următor o recuperează.
 */
static void read_targets(void)
{
	int i;

	for (i = 0; i < ntargets; i++) {
		struct target *t = &targets[i];

		memset(&t->cur, 0, sizeof(t->cur));
		t->read_ok = skel->rodata->basic_only || !read_ext(t->pid, &t->cur);
		if (!t->read_ok) {
			read_errors++;
			logmsg(1, "observer: cannot read stats for %d\n", t->pid);
		}
	}
}

static void sample_target(struct target *t, double wall_s, __u64 now,
			  __u32 nthreads)
{
	struct syscall_stats base, cur;
	struct ext_stats e, d;
	__u64 cpu_total, cpu_delta;
	double cpu_pct;
	int b;

	if (!t->read_ok)
		return;
	e = t->cur;
	if (!opt.basic) {
		add_pending(t->pid, now, &e, nthreads);
		/* Hărțile se citesc separat. O comutare între citiri nu trebuie să dea delta negativă. */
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
		/* În modul simplu citim harta obligatorie, câte o valoare per CPU. */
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
		/* Evităm underflow unsigned dacă major_faults a fost incrementat chiar între două citiri. */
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

static bool pid_exists(pid_t pid)
{
	return kill(pid, 0) == 0 || errno == EPERM;
}

/* Un proces zombie încă răspunde la kill(pid, 0). Verificăm și harta din kernel. */
static bool target_alive(pid_t pid)
{
	__u32 key = pid;
	__u8 val;

	return !bpf_map__lookup_elem(skel->maps.targets, &key, sizeof(key),
				     &val, sizeof(val), 0) && pid_exists(pid);
}

/* Calea executabilului este necesară pentru simbol, nu pentru colectarea metricilor. */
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

/* Rezervăm un loc pentru PID fără să dublăm țintele. */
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

/* Înregistrăm în kernel un PID primit din linia de comandă. */
static int track_pid(pid_t pid)
{
	__u32 key = pid;
	__u8 one = 1;

	return bpf_map__update_elem(skel->maps.targets, &key, sizeof(key), &one,
				    sizeof(one), BPF_ANY);
}

/* Eliberăm contoarele după ultimul eșantion. */
static void forget_pid(pid_t pid)
{
	int fd = bpf_map__fd(skel->maps.per_syscall);
	struct sc_key sc = { .tgid = pid };
	__u32 key = pid;

	release_resources(pid);
	bpf_map__delete_elem(skel->maps.targets, &key, sizeof(key), 0);
	bpf_map__delete_elem(skel->maps.ext, &key, sizeof(key), 0);
	bpf_map__delete_elem(skel->maps.rss, &key, sizeof(key), 0);
	for (sc.nr = 0; sc.nr < MAX_SYSCALL_NR; sc.nr++)
		bpf_map_delete_elem(fd, &sc);
}

/* Compactăm lista ca să putem urmări alți copii. */
static void remove_done_targets(void)
{
	int i, kept = 0;

	for (i = 0; i < ntargets; i++) {
		if (targets[i].done) {
			bpf_link__destroy(targets[i].uprobe);
			bpf_link__destroy(targets[i].retprobe);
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

/* Coadă de rezervă pentru copiii opriți prin `-s` (SIGSTOP la exec) atunci când
 * lista principală `targets` e deja plină (256 procese).
 * Fără coada asta, un singur SIGCONT trimis imediat ar putea ajunge înainte ca
 * kernelul să livreze SIGSTOP-ul, iar copilul ar rămâne înghețat pe vecie în starea T. */
#define EXTRA_RELEASE_MAX 32
static struct {
	pid_t pid;
	__u64 until; /* Timestamp monotonic până la care retrimitem SIGCONT. */
} extra_release[EXTRA_RELEASE_MAX];

static void queue_extra_release(pid_t pid, __u64 until)
{
	int i, slot = 0;

	/* Căutăm PID-ul existent, un slot gol sau cel mai vechi slot din coadă. */
	for (i = 0; i < EXTRA_RELEASE_MAX; i++) {
		if (extra_release[i].pid == pid || !extra_release[i].until) {
			slot = i;
			break;
		}
		if (extra_release[i].until < extra_release[slot].until)
			slot = i;
	}
	extra_release[slot].pid = pid;
	extra_release[slot].until = until;
}

/* La oprirea observerului: detașăm mai întâi sonda `on_exec` ca să nu mai oprească
 * procese noi, apoi retrimitem SIGCONT doar țintelor care încă sunt vii. */
static void release_stopped_targets(struct ring_buffer *rb)
{
	bool pending;
	int i;

	if (!opt.stop_on_exec)
		return;
	/* Oprim sonda de SIGSTOP din kernel înainte de a debloca procesele. */
	bpf_link__destroy(skel->links.on_exec);
	skel->links.on_exec = NULL;
	do {
		__u64 now;

		usleep(10000); /* Așteptăm 10 ms și eventualele exec-uri aflate deja în curs. */
		ring_buffer__consume(rb);
		now = mono_ns();
		pending = false;
		for (i = 0; i < ntargets; i++) {
			if (targets[i].release_until <= now)
				continue;
			/* Verificăm că PID-ul încă există în harta targets ca să nu trimitem
			 * SIGCONT (ca root!) unui proces nou care a reciclat PID-ul. */
			if (!target_alive(targets[i].pid)) {
				targets[i].release_until = 0;
				continue;
			}
			kill(targets[i].pid, SIGCONT);
			pending = true;
		}
		for (i = 0; i < EXTRA_RELEASE_MAX; i++) {
			if (extra_release[i].until <= now) {
				extra_release[i].until = 0;
				continue;
			}
			/* Dacă procesul a dispărut deja (ESRCH), eliberăm slotul. */
			if (kill(extra_release[i].pid, SIGCONT) && errno == ESRCH) {
				extra_release[i].until = 0;
				continue;
			}
			pending = true;
		}
	} while (pending);
}

/* Oferim o interpretare a componentei dominante, nu o dovadă a cauzei. */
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

/* Evenimentele individuale circulă separat de contoarele periodice. */
static int on_event(void *ctx, void *data, size_t size)
{
	const struct event *e = data;
	char comm[COMM_LEN], nb[32], vb[160];
	struct target *t;

	(void)ctx;
	if (size < sizeof(*e))
		return 0;
	if (opt.basic) {
		if (e->type == EV_PROCESS_START && !add_target(e->tgid))
			forget_pid(e->tgid);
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
			logmsg(1, "observer: no free slot for child %u\n", e->tgid);
			forget_pid(e->tgid);
		}
		/* Pentru un copil fără exec încercăm atașarea la prima citire. */
		break;
	case EV_EXEC:
		fprintf(out, "{\"timestamp\":%lld,\"event\":\"exec\",\"pid\":%u"
			     ",\"comm\":\"%s\"}\n",
			(long long)time(NULL), e->tgid, comm);
		t = find_target(e->tgid);
		if (t)
			attach_uprobe(t);
		/* Reluăm procesul chiar dacă lista de ținte s-a umplut. */
		if (e->stopped) {
			__u64 until = mono_ns() + RELEASE_NS;

			kill((pid_t)e->tgid, SIGCONT);
			if (t)
				t->release_until = until;
			else
				/* Păstrăm PID-ul în coada de rezervă ca să repetăm SIGCONT. */
				queue_extra_release((pid_t)e->tgid, until);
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

/* Numerele apelurilor diferă între arhitecturi. Asocierea se face după nume. */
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
		if (!strcmp(syscall_names[i], "recvfrom") || !strcmp(syscall_names[i], "recvmsg"))
			cls = SC_RECV;
		if (cls != SC_OTHER)
			bpf_map__update_elem(skel->maps.sc_class, &key,
					     sizeof(key), &cls, sizeof(cls),
					     BPF_ANY);
	}
}

/* La nevoie, repetăm încărcarea fără sondele opționale. */
static int setup_bpf(pid_t first_pid, bool optional)
{
	int err;

	skel = observer_bpf__open();
	if (!skel) {
		logmsg(0, "Failed to open BPF object\n");
		return -1;
	}
	skel->rodata->target_tgid = first_pid;
	if (!opt.no_uprobe) {
		for (size_t i = 0; i < sizeof(syscall_names) / sizeof(*syscall_names); i++)
			if (syscall_names[i] && !strcmp(syscall_names[i], "uretprobe"))
				skel->rodata->return_nr = i;
	}
	skel->rodata->alert_ns = opt.alert_us * 1000ULL;
	skel->rodata->follow_children = opt.follow;
	skel->rodata->stop_on_exec = opt.stop_on_exec;
	skel->rodata->page_size = sysconf(_SC_PAGESIZE);
	/* Modul simplu pe un PID folosește doar cele trei programe obligatorii. */
	skel->rodata->basic_only = opt.basic && single_mode;
	/* Semnalăm kernelului dacă sched_switch rulează, ca să evităm leak-uri în threads. */
	skel->rodata->sched_active = !opt.basic;
	skel->rodata->collect_details = opt.level >= APP;
	skel->rodata->adaptive_ratio = opt.adaptive;
	skel->rodata->stale_ns = opt.stale_us * 1000ULL;
	skel->rodata->track_symbols = opt.symbols;
	skel->rodata->tracing = opt.trace_path != NULL;
	/* Hărțile opționale nefolosite nu trebuie să ocupe memorie în kernel. */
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
		bpf_program__set_autoload(skel->progs.on_exec, false);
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
		"  -q, --quiet          no diagnostics\n",
		prog, DEFAULT_TOP_N, DEFAULT_STUCK_MS, DEFAULT_STALE_US);
}

/* Intervalul închis exclude NaN, infinit și underflow/overflow (errno == ERANGE).
 * Fără verificarea errno, `-d 1e-400` ar face underflow la 0.0 (= durată infinită!). */
static int parse_double(const char *str, double min, double max, double *val)
{
	char *end;

	errno = 0;
	*val = strtod(str, &end);
	if (errno || end == str || *end || !(*val >= min && *val <= max))
		return -1;
	return 0;
}

/* Deschidem fișierele de ieșire (-o / -l) cu O_NOFOLLOW ca să refuzăm symlink-urile:
 * observerul rulează ca root (sudo), deci altfel ar putea suprascrie fișiere sensibile. */
static FILE *open_write_nofollow(const char *path)
{
	int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW, 0644);
	FILE *f;

	if (fd < 0)
		return NULL;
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
		{ "block", no_argument, NULL, 1000 },
		{ "profile", required_argument, NULL, 1001 },
		{ "stuck-ms", required_argument, NULL, 1002 },
		{ "stale-us", required_argument, NULL, 1003 },
		{ "adaptive", required_argument, NULL, 1004 },
		{ "symbols", no_argument, NULL, 1005 },
		{ "probe-cost", no_argument, NULL, 1006 },
		{ "trace", required_argument, NULL, 1007 },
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
		case 1000:
			opt.block = true;
			break;
		case 1001: {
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
		case 1002:
			if (parse_long(optarg, 0, 86400000, &val))
				return -1;
			opt.stuck_ms = val;
			break;
		case 1003:
			if (parse_long(optarg, 0, MAX_MSG_AGE_NS / 1000, &val))
				return -1;
			opt.stale_us = val;
			break;
		case 1004:
			if (parse_long(optarg, 2, 1000, &val))
				return -1;
			opt.adaptive = val;
			break;
		case 1005:
			opt.symbols = true;
			break;
		case 1006:
			opt.probe_cost = true;
			break;
		case 1007:
			opt.trace_path = optarg;
			break;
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
	if (opt.basic)
		opt.level = CORE;
	opt.basic = opt.level == CORE;
	if (opt.level < APP)
		opt.no_uprobe = true;
	if (opt.no_uprobe)
		opt.stop_on_exec = false;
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
	if (opt.no_uprobe)
		opt.symbols = false;
	return optind < argc ? 0 : -1;
}

int main(int argc, char **argv)
{
	struct ring_buffer *rb = NULL;
	__u64 start, last, deadline, now, end, period;
	bool finished = false, trace_finished = false;
	int ret = 1, err, i, stats_fd = -1;
	pid_t pid;

	out = stdout;
	diag = stderr;
	if (parse_args(argc, argv)) {
		usage(argv[0]);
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
	/* Parcurgem invers ca să rămână în pid prima țintă. */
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

	/* Instalăm semnalele înainte de atașare pentru a putea elibera țintele. */
	signal(SIGINT, on_signal);
	signal(SIGTERM, on_signal);
	signal(SIGHUP, on_signal);
	signal(SIGPIPE, on_signal);

	/* Validăm PID-urile înainte de a deschide fișierele în modul de scriere. */
	struct stat out_stat, log_stat;
	if (opt.out_path && opt.log_path &&
	    (!strcmp(opt.out_path, opt.log_path) ||
	     (!stat(opt.out_path, &out_stat) && !stat(opt.log_path, &log_stat) &&
	      out_stat.st_dev == log_stat.st_dev && out_stat.st_ino == log_stat.st_ino))) {
		logmsg(0, "Output and log must be distinct\n");
		goto out;
	}
	if (opt.out_path && !(out = open_write_nofollow(opt.out_path))) {
		perror(opt.out_path);
		goto out;
	}
	if (opt.log_path && !(diag = open_write_nofollow(opt.log_path))) {
		perror(opt.log_path);
		goto out;
	}
	/* Verificăm și după deschidere (fstat) să nu fi ajuns pe același inode. */
	if (opt.out_path && opt.log_path &&
	    !fstat(fileno(out), &out_stat) && !fstat(fileno(diag), &log_stat) &&
	    S_ISREG(out_stat.st_mode) &&
	    out_stat.st_dev == log_stat.st_dev && out_stat.st_ino == log_stat.st_ino) {
		logmsg(0, "Output and log must be distinct\n");
		goto out;
	}
	if (opt.trace_path) {
		if ((opt.out_path && !strcmp(opt.trace_path, opt.out_path)) ||
		    (opt.log_path && !strcmp(opt.trace_path, opt.log_path))) {
			logmsg(0, "The timeline needs its own file\n");
			goto out;
		}
		trace_file = open_write_nofollow(opt.trace_path);
		if (!trace_file) {
			perror(opt.trace_path);
			goto out;
		}
	}
	single_mode = argc - optind == 1 && !opt.follow;
	err = setup_bpf(pid, true);
	/* Reîncercăm fără sondele opționale doar dacă acestea erau cerute efectiv. */
	if (err && (opt.level >= MEMORY || opt.block)) {
		logmsg(1, "observer: optional probes unavailable (%s), "
			  "retrying without them\n", strerror(-err));
		err = setup_bpf(pid, false);
	}
	if (err) {
		logmsg(0, "Failed to load/attach BPF programs: %s\n",
		       strerror(-err));
		goto out;
	}
	if (opt.level >= APP)
		fill_sc_class();
	slow_cpu = calloc(ncpus, sizeof(*slow_cpu));
	if (!slow_cpu) {
		perror("calloc");
		goto out;
	}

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
	if (trace_file && ring_buffer__add(rb, bpf_map__fd(skel->maps.trace_events),
					   on_trace, NULL)) {
		logmsg(0, "Failed to create the timeline buffer\n");
		goto out;
	}
	if (opt.probe_cost) {
		/* Kernelul măsoară cât timp descriptorul rămâne deschis. */
		stats_fd = bpf_enable_stats(BPF_STATS_RUN_TIME);
		if (stats_fd < 0)
			logmsg(0, "observer: probe cost unavailable: %s\n", strerror(errno));
	}

	for (i = optind; i < argc; i++) {
		struct target *t;

		if (parse_pid(argv[i], &pid))
			goto out; /* Validat anterior. */
		t = add_target(pid);
		if (!t || track_pid(pid)) {
			logmsg(0, "Cannot observe process %d\n", pid);
			goto out;
		}
		attach_uprobe(t);
	}

	/* Acesta este semnalul de pornire așteptat de run.sh. */
	fprintf(stderr, "Watching PID %d; Ctrl-C to stop.\n", targets[0].pid);
	for (i = 1; i < ntargets; i++)
		logmsg(1, "Watching PID %d\n", targets[i].pid);

	start = last = mono_ns();
	period = (__u64)(opt.interval * 1e9);
	deadline = start + period;
	end = opt.duration ? start + (__u64)(opt.duration * 1e9) : ~0ULL;
	for (;;) {
		long wait_ms;
		__u64 next = deadline < end ? deadline : end;

		now = mono_ns();
		wait_ms = !stopping && next > now ? (long)((next - now + 999999) / 1000000) : 0;
		for (i = 0; i < ntargets; i++) {
			if (targets[i].release_until <= now)
				continue;
			/* Verificăm că PID-ul mai este urmărit și activ ca să nu trimitem SIGCONT unui PID reciclat. */
			if (!target_alive(targets[i].pid)) {
				targets[i].release_until = 0;
				continue;
			}
			kill(targets[i].pid, SIGCONT);
			if (wait_ms > 10)
				wait_ms = 10;
		}
		for (i = 0; i < EXTRA_RELEASE_MAX; i++) {
			if (extra_release[i].until <= now) {
				extra_release[i].until = 0;
				continue;
			}
			if (kill(extra_release[i].pid, SIGCONT) && errno == ESRCH) {
				extra_release[i].until = 0;
				continue;
			}
			if (wait_ms > 10)
				wait_ms = 10;
		}
		err = ring_buffer__poll(rb, (int)wait_ms);
		if (err < 0 && err != -EINTR) {
			logmsg(0, "ring buffer poll failed: %s\n",
			       strerror(-err));
			goto out;
		}
		now = mono_ns();
		if (!stopping && now < next)
			continue;

		/* La semnal sau expirare păstrăm și ultimul interval incomplet. */
		partial = now < deadline;
		late_ms = now > next ? (now - next) / 1e6 : 0;
		sample_epoch = skel->bss->epoch++;
		if (ring_buffer__consume(rb) < 0)
			goto out;
		warn_unfollowed();
		for (i = 0; i < ntargets; i++) {
			struct target *t = &targets[i];

			/* Verificăm întâi dacă acesta va fi ultimul eșantion. */
			t->alive = target_alive(t->pid);
			if (t->alive && !t->uprobe_tried)
				attach_uprobe(t); /* Copil creat fără exec. */
		}
		/* Actualizăm timestamp-ul. Ordinea citirilor contează, vezi read_targets(). */
		now = mono_ns();
		read_targets();
		__u32 nthreads = opt.basic ? 0 : load_threads();
		for (i = 0; i < ntargets; i++) {
			struct target *t = &targets[i];

			sample_target(t, (now - last) / 1e9, now, nthreads);
			t->done = !t->alive;
		}
		edge_count = 0;
		if (disk_active)
			print_disks((now - last) / 1e9);
		finished = stopping || now >= end;
		if (!opt.basic) {
			scan_open_calls(last, now, nthreads);
			for (i = 0; i < ntargets; i++) {
				if (!finished && !targets[i].done)
					continue;
				print_diagnosis(&targets[i]);
				print_symbols(targets[i].pid);
			}
		}
		if (trace_file && finished) {
			ring_buffer__consume(rb); /* Segmentele închise în timpul citirii. */
			finish_trace(now, nthreads);
			trace_finished = true;
		}
		if (fflush(out) || ferror(out))
			goto out;
		remove_done_targets();
		if (opt.live)
			draw_live();
		last = now;
		deadline += (__u64)(opt.interval * 1e9);
		if (deadline < now)
			deadline = now + (__u64)(opt.interval * 1e9);

		if (!ntargets)
			ring_buffer__consume(rb); /* Un copil poate apărea în timpul citirii. */
		if (!ntargets) {
			logmsg(1, "observer: all targets exited\n");
			break;
		}
		if (finished)
			break;
	}
	if (trace_file && !trace_finished)
		finish_trace(now, 0);
	if (stats_fd >= 0)
		print_probe_cost();
	ret = read_errors || fflush(out) || (trace_file && (fflush(trace_file) || ferror(trace_file)));

out:
	if (rb)
		release_stopped_targets(rb);
	ring_buffer__free(rb);
	for (i = 0; i < ntargets; i++) {
		bpf_link__destroy(targets[i].uprobe);
		bpf_link__destroy(targets[i].retprobe);
	}
	free(slow_cpu);
	if (stats_fd >= 0)
		close(stats_fd);
	if (trace_file)
		fclose(trace_file);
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
