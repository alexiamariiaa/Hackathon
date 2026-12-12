/*
 * Concluzii trase din datele colectate: apeluri blocate, diagnostic final,
 * latență pe simbol, costul sondelor și cronologia interactivă.
 * Inclus din main.c, după funcțiile de afișare.
 */

/* ---- Apeluri care nu s-au mai terminat ---- */

/* Un apel apare în statistici abia la ieșire. Aici căutăm apelurile încă deschise.
 * Harta threads este deja citită în acest interval, deci verificăm doar dacă
 * biletul din syscall_start mai există și aparține aceluiași apel. */
static bool call_in_progress(const struct tstate *t, __u32 tid, __u64 now)
{
	__u64 key = ((__u64)t->tgid << 32) | tid, ts;

	return t->sc_start && t->sc_start < now &&
	       !bpf_map_lookup_elem(bpf_map__fd(skel->maps.syscall_start), &key, &ts) &&
	       ts == t->sc_start;
}

static const char *thread_state(const struct tstate *t)
{
	if (t->on_cpu)
		return "running";
	return t->off_kind == OFF_RUNNABLE ? "runnable" : "blocked";
}

/* Anunțăm fiecare apel o singură dată, în intervalul în care depășește pragul. */
static void scan_open_calls(__u64 last, __u64 now, __u32 nthreads)
{
	char name[32];

	for (int i = 0; i < ntargets; i++)
		targets[i].open_ns = 0;
	for (__u32 i = 0; i < nthreads; i++) {
		const struct tstate *t = &thread_vals[i];
		struct target *target = find_target(t->tgid);
		__u64 age, blocked, queued;

		if (!target || !call_in_progress(t, thread_keys[i], now))
			continue;
		age = now - t->sc_start;
		if (age > target->open_ns) {
			target->open_ns = age;
			target->open_nr = t->sc_nr;
		}
		if (!opt.stuck_ms || age < opt.stuck_ms * 1000000ULL ||
		    (last > t->sc_start && last - t->sc_start >= opt.stuck_ms * 1000000ULL))
			continue;
		blocked = t->blocked_ns - t->snap_blocked_ns;
		queued = t->runq_ns - t->snap_runq_ns;
		if (!t->on_cpu && t->off_kind == OFF_BLOCKED && now > t->off_ts)
			blocked += now - t->off_ts;
		else if (!t->on_cpu && t->off_kind == OFF_RUNNABLE && now > t->runnable_ts)
			queued += now - t->runnable_ts;
		fprintf(out, "{\"timestamp\":%lld,\"event\":\"stuck_syscall\",\"pid\":%u"
			",\"tid\":%u,\"syscall\":\"%s\",\"elapsed_ms\":%.3f"
			",\"blocked_ms\":%.3f,\"runnable_ms\":%.3f,\"state\":\"%s\"}\n",
			(long long)time(NULL), t->tgid, thread_keys[i],
			sc_name(t->sc_nr, name, sizeof(name)), age / 1e6,
			blocked / 1e6, queued / 1e6, thread_state(t));
		logmsg(1, "observer: PID %u has been in %s for %.1f s (%s)\n", t->tgid,
		       sc_name(t->sc_nr, name, sizeof(name)), age / 1e9, thread_state(t));
	}
}

/* ---- Diagnostic final ---- */

/* Tipul apelului dominant arată ce așteaptă procesul. */
static const struct hint {
	const char *calls[8];
	const char *kind, *why, *advice;
} hints[] = {
	{ { "fsync", "fdatasync", "sync_file_range", "msync" }, "disk_sync",
	  "waits for the disk to confirm writes",
	  "sync once per batch of messages instead of once per message" },
	{ { "recvfrom", "recvmsg", "recvmmsg", "accept", "accept4" }, "input",
	  "waits for data from its peer",
	  "this process is faster than its input, so look at the sender" },
	{ { "poll", "ppoll", "select", "pselect6", "epoll_wait", "epoll_pwait" }, "input",
	  "waits for an event on its descriptors",
	  "this process is faster than its input, so look at the source of events" },
	{ { "sendto", "sendmsg", "sendmmsg" }, "output",
	  "waits until the receiver makes room",
	  "speed up the receiver or enlarge the socket buffer" },
	{ { "futex" }, "lock", "waits for a lock or a condition variable",
	  "shorten the critical section and check who should wake this thread" },
	{ { "nanosleep", "clock_nanosleep" }, "sleep", "sleeps on purpose",
	  "remove or shorten the sleep if throughput matters" },
	{ { "wait4", "waitid" }, "child", "waits for a child process",
	  "observe the child, for example with --follow" },
	{ { "read", "readv", "pread64", "write", "writev", "pwrite64" }, "io",
	  "spends its time reading or writing",
	  "use larger buffers; io_by_resource shows which descriptor is involved" },
};

static const struct hint *find_hint(__u32 nr)
{
	char buf[32];
	const char *name = sc_name(nr, buf, sizeof(buf));

	for (size_t i = 0; i < sizeof(hints) / sizeof(*hints); i++)
		for (int j = 0; j < 8 && hints[i].calls[j]; j++)
			if (!strcmp(hints[i].calls[j], name))
				return &hints[i];
	return NULL;
}

/*
 * Împărțim timpul firelor în CPU, blocat și coadă, apoi alegem limita dominantă.
 * Regulile sunt euristici: arată unde s-a dus timpul, nu demonstrează cauza.
 */
static void print_diagnosis(const struct target *t)
{
	const struct ext_stats *s = &t->prev;
	double total = (double)s->cpu_ns + s->runq_ns + s->off_blocked_ns;
	double cpu, queued, blocked, share, top_ns = 0;
	const char *kind, *advice, *top;
	const struct hint *hint;
	char why[256], name[32];
	__u32 top_nr = 0;

	if (!t->have_prev || total <= 0)
		return;
	cpu = s->cpu_ns / total * 100;
	queued = s->runq_ns / total * 100;
	blocked = s->off_blocked_ns / total * 100;
	/* Apelul încă deschis nu apare în totaluri, deci îi adăugăm durata de până acum. */
	for (__u32 nr = 0; nr < MAX_SYSCALL_NR; nr++) {
		double ns = t->prev_sc[nr].total_ns;

		if (t->open_ns && nr == t->open_nr)
			ns += t->open_ns;
		if (ns > top_ns) {
			top_ns = ns;
			top_nr = nr;
		}
	}
	share = top_ns / total * 100;
	if (share > 100)
		share = 100;
	top = sc_name(top_nr, name, sizeof(name));
	hint = find_hint(top_nr);

	if (opt.stuck_ms && t->open_ns >= opt.stuck_ms * 1000000ULL) {
		char open[32];

		kind = "stuck_syscall";
		snprintf(why, sizeof(why), "still inside %s after %.1f s",
			 sc_name(t->open_nr, open, sizeof(open)), t->open_ns / 1e9);
		advice = "find out who should complete this call; the peer may be gone or waiting too";
	} else if (queued >= 25) {
		kind = "cpu_contention";
		snprintf(why, sizeof(why), "ready to run but waiting for a CPU %.0f%% of the time, "
			 "%llu involuntary switches", queued,
			 (unsigned long long)s->involuntary_switches);
		advice = "pin the competing processes to different CPUs or lower the load";
	} else if (share >= 40 && hint) {
		kind = hint->kind;
		snprintf(why, sizeof(why), "%s: %.0f%% of the thread time is in %s (calls completed: %llu)",
			 hint->why, share, top, (unsigned long long)t->prev_sc[top_nr].count);
		advice = hint->advice;
	} else if (cpu >= 50) {
		kind = "cpu";
		snprintf(why, sizeof(why), "on CPU %.0f%% of the time, at most %.0f%% in one syscall type",
			 cpu, share);
		advice = "optimize the computation, or block instead of polling if the process waits in a loop";
	} else {
		kind = "mixed";
		snprintf(why, sizeof(why), "no dominant limit: CPU %.0f%%, blocked %.0f%%, queued %.0f%%",
			 cpu, blocked, queued);
		advice = "look at the individual samples and slowest_calls";
	}

	fprintf(out, "{\"timestamp\":%lld,\"event\":\"diagnosis\",\"pid\":%d,\"bottleneck\":\"%s\""
		",\"evidence\":\"%s\",\"suggestion\":\"%s\",\"thread_time_s\":%.3f"
		",\"cpu_percent\":%.1f,\"blocked_percent\":%.1f,\"runnable_percent\":%.1f",
		(long long)time(NULL), t->pid, kind, why, advice, total / 1e9, cpu, blocked, queued);
	if (top_ns)
		fprintf(out, ",\"top_syscall\":\"%s\",\"top_syscall_percent\":%.1f", top, share);
	/* Estimare optimistă: presupune că un fsync pe lot costă cât unul pe mesaj. */
	if (!strcmp(kind, "disk_sync") && s->msgs && t->prev_sc[top_nr].count >= s->msgs / 2)
		fprintf(out, ",\"max_speedup_batch10\":%.1f", 100 / (100 - share * 0.9));
	fprintf(out, ",\"messages\":%llu,\"e2e_p99_us\":%.1f,\"messages_stale\":%llu}\n",
		(unsigned long long)s->msgs,
		estimate_us(s->e2e_log2, .99, MAX_MSG_AGE_NS, NULL),
		(unsigned long long)s->msgs_stale);
	logmsg(1, "observer: PID %d: %s: %s. Try: %s.\n", t->pid, kind, why, advice);
}

/* ---- Latența pe simbol bursier ---- */

struct symbol_row {
	struct symbol_key key;
	struct symbol_val v;
};

static int cmp_symbol(const void *a, const void *b)
{
	const struct symbol_row *x = a, *y = b;
	double mx = (double)x->v.total_ns / x->v.count, my = (double)y->v.total_ns / y->v.count;

	return mx != my ? (mx < my ? 1 : -1) : strncmp(x->key.name, y->key.name, SYMBOL_LEN);
}

/* Citim simbolurile unui proces și, la final, le ștergem din hartă. */
static void print_symbols(pid_t pid)
{
	static struct symbol_row rows[MAX_SYMBOLS];
	int fd = bpf_map__fd(skel->maps.symbols), n = 0;
	struct symbol_key key, next, *prev = NULL;

	if (!opt.symbols)
		return;
	while (n < MAX_SYMBOLS && !bpf_map_get_next_key(fd, prev, &next)) {
		key = next;
		prev = &key;
		if (key.tgid != (__u32)pid || bpf_map_lookup_elem(fd, &key, &rows[n].v) ||
		    !rows[n].v.count)
			continue;
		rows[n++].key = key;
	}
	if (!n)
		return;
	qsort(rows, n, sizeof(*rows), cmp_symbol);
	fprintf(out, "{\"timestamp\":%lld,\"event\":\"symbol_latency\",\"pid\":%d,\"symbols\":%d,\"slowest\":[",
		(long long)time(NULL), pid, n);
	for (int i = 0; i < n && i < opt.top_n; i++) {
		char name[COMM_LEN] = {}, clean[COMM_LEN];

		memcpy(name, rows[i].key.name, SYMBOL_LEN);
		json_comm(clean, name);
		fprintf(out, "%s{\"symbol\":\"%s\",\"updates\":%llu,\"mean_us\":%.3f,\"max_us\":%.3f"
			",\"stale\":%llu}", i ? "," : "", clean, rows[i].v.count,
			rows[i].v.total_ns / 1e3 / rows[i].v.count, rows[i].v.max_ns / 1e3,
			rows[i].v.stale);
	}
	fprintf(out, "]}\n");
	for (int i = 0; i < n; i++)
		bpf_map_delete_elem(fd, &rows[i].key);
}

/* ---- Costul fiecărei sonde ---- */

struct probe_row {
	const char *name;
	__u64 runs, ns;
};

static int cmp_probe(const void *a, const void *b)
{
	const struct probe_row *x = a, *y = b;

	return x->ns != y->ns ? (x->ns < y->ns ? 1 : -1) : strcmp(x->name, y->name);
}

/* Kernelul cronometrează corpul fiecărui program. Intrarea în sondă nu este inclusă. */
static void print_probe_cost(void)
{
	struct probe_row rows[32];
	struct bpf_program *prog;
	__u64 total = 0;
	int n = 0;

	bpf_object__for_each_program(prog, skel->obj) {
		struct bpf_prog_info info = {};
		__u32 len = sizeof(info);
		int fd = bpf_program__fd(prog);

		if (n == (int)(sizeof(rows) / sizeof(*rows)))
			break;
		if (fd < 0 || bpf_prog_get_info_by_fd(fd, &info, &len) || !info.run_cnt)
			continue;
		rows[n++] = (struct probe_row){ bpf_program__name(prog), info.run_cnt, info.run_time_ns };
		total += info.run_time_ns;
	}
	qsort(rows, n, sizeof(*rows), cmp_probe);
	fprintf(out, "{\"timestamp\":%lld,\"event\":\"probe_cost\",\"total_ms\":%.3f,\"probes\":[",
		(long long)time(NULL), total / 1e6);
	for (int i = 0; i < n; i++)
		fprintf(out, "%s{\"name\":\"%s\",\"runs\":%llu,\"total_ms\":%.3f,\"avg_ns\":%.0f}",
			i ? "," : "", rows[i].name, rows[i].runs, rows[i].ns / 1e6,
			(double)rows[i].ns / rows[i].runs);
	fprintf(out, "]}\n");
}

/* ---- Cronologie interactivă, în formatul Chrome Trace citit de ui.perfetto.dev ---- */

static FILE *trace_file;
static bool trace_started;

static void trace_entry(void)
{
	fputs(trace_started ? ",\n" : "[\n", trace_file);
	trace_started = true;
}

/* Fiecare fir are două benzi: starea lui și apelurile. Se suprapun în timp,
 * iar formatul cere ca segmentele de pe aceeași bandă să fie imbricate. */
static void trace_slice(__u32 tgid, __u32 tid, bool syscalls, const char *name,
			__u64 ts, __u64 dur)
{
	trace_entry();
	fprintf(trace_file, "{\"ph\":\"X\",\"pid\":%u,\"tid\":%llu,\"ts\":%.3f,\"dur\":%.3f,\"name\":\"%s\"",
		tgid, tid * 2ULL + syscalls, ts / 1e3, dur / 1e3, name);
}

static void trace_track(__u32 tgid, __u32 tid)
{
	for (int i = 0; i < 2; i++) {
		trace_entry();
		fprintf(trace_file, "{\"ph\":\"M\",\"pid\":%u,\"tid\":%llu,\"name\":\"thread_name\""
			",\"args\":{\"name\":\"%s %u\"}}", tgid, tid * 2ULL + i,
			i ? "syscalls" : "state", tid);
	}
}

static int on_trace(void *ctx, void *data, size_t size)
{
	static const char *const states[] = { [TR_CPU] = "running", [TR_BLOCKED] = "blocked",
					      [TR_RUNNABLE] = "waiting for CPU" };
	const struct trace_rec *r = data;
	char name[COMM_LEN] = {}, clean[COMM_LEN], buf[32];
	static __u32 seen[4096];

	(void)ctx;
	if (size < sizeof(*r) || !trace_file)
		return 0;
	/* Numim benzile la prima apariție. O coliziune doar repetă numele. */
	if (seen[r->tid % 4096] != r->tid) {
		seen[r->tid % 4096] = r->tid;
		trace_track(r->tgid, r->tid);
	}
	switch (r->type) {
	case TR_CPU:
		trace_slice(r->tgid, r->tid, false, states[r->type], r->ts, r->dur);
		fprintf(trace_file, ",\"args\":{\"cpu\":%u}}", r->nr);
		break;
	case TR_BLOCKED:
	case TR_RUNNABLE:
		trace_slice(r->tgid, r->tid, false, states[r->type], r->ts, r->dur);
		fputc('}', trace_file);
		break;
	case TR_SYSCALL:
		trace_slice(r->tgid, r->tid, true, sc_name(r->nr, buf, sizeof(buf)), r->ts, r->dur);
		fprintf(trace_file, ",\"args\":{\"ret\":%lld}}", r->ret);
		break;
	case TR_MESSAGE:
		/* Mesajele se suprapun la coadă, deci arătăm latența ca grafic, nu ca segmente. */
		memcpy(name, r->name, SYMBOL_LEN);
		json_comm(clean, name);
		trace_entry();
		fprintf(trace_file, "{\"ph\":\"C\",\"pid\":%u,\"ts\":%.3f,\"name\":\"message latency (us)\""
			",\"args\":{\"us\":%.3f}}", r->tgid, (r->ts + r->dur) / 1e3, r->dur / 1e3);
		trace_entry();
		fprintf(trace_file, "{\"ph\":\"i\",\"s\":\"t\",\"pid\":%u,\"tid\":%llu,\"ts\":%.3f"
			",\"name\":\"%s\",\"args\":{\"price\":%lld,\"latency_us\":%.3f}}", r->tgid,
			r->tid * 2ULL + 1, (r->ts + r->dur) / 1e3, clean, r->ret, r->dur / 1e3);
		break;
	}
	return 0;
}

/* Segmentele deschise la oprire nu au trecut prin buffer. Fără ele, un fir blocat
 * definitiv ar lipsi tocmai din perioada interesantă. */
static void finish_trace(__u64 now, __u32 nthreads)
{
	char name[32];

	for (__u32 i = 0; i < nthreads; i++) {
		const struct tstate *t = &thread_vals[i];
		__u64 from = t->on_cpu ? t->on_ts :
			     t->off_kind == OFF_RUNNABLE ? t->runnable_ts : t->off_ts;

		if (!find_target(t->tgid))
			continue;
		if (from && from < now) {
			trace_slice(t->tgid, thread_keys[i], false, thread_state(t), from, now - from);
			fputc('}', trace_file);
		}
		if (call_in_progress(t, thread_keys[i], now)) {
			trace_slice(t->tgid, thread_keys[i], true,
				    sc_name(t->sc_nr, name, sizeof(name)), t->sc_start, now - t->sc_start);
			fputs(",\"args\":{\"unfinished\":true}}", trace_file);
		}
	}
	fputs(trace_started ? "\n]\n" : "[]\n", trace_file);
	if (skel->bss->trace_dropped)
		logmsg(0, "observer: the timeline misses %llu segments (buffer full)\n",
		       skel->bss->trace_dropped);
}
