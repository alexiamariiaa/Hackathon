/* Agregări în user space. Funcțiile de aici folosesc scheletul și ieșirea din main.c. */
static struct slow_pair *slow_cpu;
static __u64 sample_epoch;
static bool memory_active, disk_active;
static double late_ms;
static bool partial;

/* Inserăm numai primele N valori, inclusiv apelurile cu durate egale. */
static void print_slowest(pid_t pid)
{
	struct slow_call best[SLOW_N] = {};
	int n = opt.top_n < SLOW_N ? opt.top_n : SLOW_N;
	char name[32];

	fprintf(out, ",\"slowest_calls\":[");
	if (n && !bpf_map_lookup_elem(bpf_map__fd(skel->maps.slowest), &pid, slow_cpu)) {
		for (int c = 0; c < ncpus; c++) {
			struct slow_list *list = &slow_cpu[c].slot[sample_epoch & 1];

			if (list->epoch != sample_epoch)
				continue;
			for (int i = 0; i < SLOW_N; i++) {
				struct slow_call v = list->calls[i];

				for (int j = 0; j < n && v.ns; j++) {
					if (v.ns > best[j].ns) {
						struct slow_call old = best[j];

						best[j] = v;
						v = old;
					}
				}
			}
		}
	} else if (n && errno != ENOENT) {
		read_errors++;
	}
	for (int i = 0; i < n && best[i].ns; i++)
		fprintf(out, "%s{\"syscall\":\"%s\",\"tid\":%u,\"duration_us\":%.3f,\"ret\":%lld}",
			i ? "," : "", sc_name(best[i].nr, name, sizeof(name)),
			best[i].tid, best[i].ns / 1e3, best[i].ret);
	fprintf(out, "]");
}

/* Copia anterioară rămâne locală. Nu resetăm un contor pe care kernelul îl modifică. */
static struct {
	struct resource_key key;
	struct io_total prev;
} io_cache[4096];

static const char *kind_name(__u32 mode)
{
	switch (mode) {
	case 0140000: return "socket";
	case 0010000: return "pipe";
	case 0100000: return "file";
	case 0020000: return "char";
	case 0060000: return "block";
	default: return "unknown";
	}
}

static void print_resources(pid_t pid)
{
	int fd = bpf_map__fd(skel->maps.resources);
	struct resource_key k, next, *prev = NULL;
	bool first = true;

	fprintf(out, ",\"io_by_resource\":[");
	while (!bpf_map_get_next_key(fd, prev, &next)) {
		struct io_total v, *p;
		unsigned int i;

		k = next;
		prev = &k;
		if (k.tgid != (__u32)pid)
			continue;
		if (bpf_map_lookup_elem(fd, &k, &v)) {
			read_errors++;
			continue;
		}
		/* Căutăm cheia în tot vectorul io_cache ca să găsim valoarea ei anterioară.
		 * Nu ne oprim la primul slot gol (tgid == 0), pentru că dacă alt PID a ieșit
		 * și și-a golit slotul 0, cheia PID-ului curent ar putea fi mai departe (ex. slotul 1).
		 * Reținem primul slot gol în `slot` doar ca rezervă, în caz că cheia e chiar nouă. */
		int slot = -1;

		for (i = 0; i < 4096; i++) {
			if (!io_cache[i].key.tgid) {
				/* Am găsit un loc liber; îl ținem minte doar dacă nu am găsit deja altul. */
				if (slot < 0)
					slot = (int)i;
			} else if (!memcmp(&k, &io_cache[i].key, sizeof(k))) {
				/* Am găsit exact cheia căutată -> ne oprim imediat și folosim slotul ei! */
				slot = (int)i;
				break;
			}
		}
		if (slot < 0) {
			/* Cache-ul de 4096 intrări e complet plin. */
			read_errors++;
			continue;
		}
		/* Salvăm cheia în slot (dacă e nouă, prev este deja 0) și luăm pointer la totalul anterior. */
		io_cache[slot].key = k;
		p = &io_cache[slot].prev;
		if (!memcmp(&v, p, sizeof(v)))
			continue;
		fprintf(out, "%s{\"type\":\"%s\",\"fd\":%u,\"dev\":%u,\"inode\":%llu,"
			"\"read_operations\":%llu,\"write_operations\":%llu,"
			"\"read_bytes\":%llu,\"write_bytes\":%llu,\"sync_operations\":%llu,\"errors\":%llu}",
			first ? "" : ",", kind_name(k.kind), k.fd, k.dev, k.ino,
			v.reads - p->reads, v.writes - p->writes, v.read_bytes - p->read_bytes,
			v.write_bytes - p->write_bytes, v.syncs - p->syncs, v.errors - p->errors);
		first = false;
		*p = v;
	}
	fprintf(out, "]");
}

static void release_resources(pid_t pid)
{
	int fd = bpf_map__fd(skel->maps.resources);
	struct resource_key del[256];
	int n;

	/* 1. Golim din cache-ul local (user-space) toate intrările care aparțineau acestui PID. */
	for (int i = 0; i < 4096; i++) {
		if (io_cache[i].key.tgid == (__u32)pid)
			memset(&io_cache[i], 0, sizeof(io_cache[i]));
	}
	/* 2. Parcurgem direct harta BPF `resources` din kernel și ștergem în loturi de câte 256
	 * toate cheile acestui PID (inclusiv dacă procesul a murit înainte să fie citit în io_cache).
	 * Adunăm cheile într-un vector înainte să le ștergem ca să nu stricăm iteratorul hărții. */
	do {
		struct resource_key k, next, *prev = NULL;

		n = 0;
		while (n < 256 && !bpf_map_get_next_key(fd, prev, &next)) {
			k = next;
			prev = &k;
			if (k.tgid == (__u32)pid)
				del[n++] = k;
		}
		for (int i = 0; i < n; i++)
			bpf_map_delete_elem(fd, &del[i]);
	} while (n == 256);
	/* 3. Ștergem și lista cu cele mai lente apeluri ale acestui PID. */
	bpf_map_delete_elem(bpf_map__fd(skel->maps.slowest), &pid);
}

/* Indexăm după PID-uri, deoarece poziția unei ținte se poate schimba la final de interval. */
static struct {
	__u32 from, to;
	struct edge stats;
} edges[4096];
static int edge_count;

static void add_wake(const struct event *ev)
{
	int i;

	for (i = 0; i < edge_count; i++)
		if (edges[i].from == ev->parent_tgid && edges[i].to == ev->tgid)
			break;
	if (i == 4096) {
		read_errors++;
		return;
	}
	if (i == edge_count) {
		edge_count++;
		edges[i].from = ev->parent_tgid;
		edges[i].to = ev->tgid;
		memset(&edges[i].stats, 0, sizeof(struct edge));
	}
	struct edge *s = &edges[i].stats;
	int b = ev->dur_ns ? 63 - __builtin_clzll(ev->dur_ns) : 0;

	s->count++;
	s->total_ns += ev->dur_ns;
	s->migrated += ev->migrations;
	s->hist[b < LOG2_BUCKETS ? b : LOG2_BUCKETS - 1]++;
}

static void print_wakes(pid_t pid)
{
	bool first = true;

	fprintf(out, ",\"wake_edges\":[");
	for (int i = 0; i < edge_count; i++) {
		struct edge *s = &edges[i].stats;

		if (edges[i].to != (__u32)pid)
			continue;
		fprintf(out, "%s{\"from\":%u,\"to\":%u,\"count\":%llu,\"migrations\":%llu,"
			"\"mean_us\":%.3f", first ? "" : ",", edges[i].from, edges[i].to,
			s->count, s->migrated, s->total_ns / 1e3 / s->count);
		print_pcts("delay_us", s->hist);
		print_hist_us("hist_us", s->hist);
		fprintf(out, "}");
		first = false;
	}
	fprintf(out, "]");
}

/* Emit unul singur pe dispozitiv, chiar dacă urmăresc mai multe PID-uri. */
static void print_disks(double seconds)
{
	static struct disk_key keys[128];
	static struct disk_total last[128];
	static int used;
	struct disk_key k, next, *prev = NULL;
	int fd = bpf_map__fd(skel->maps.disks);

	while (!bpf_map_get_next_key(fd, prev, &next)) {
		struct disk_total v;
		__u64 h[LOG2_BUCKETS];
		int i;

		k = next;
		prev = &k;
		if (bpf_map_lookup_elem(fd, &k, &v)) {
			read_errors++;
			continue;
		}
		for (i = 0; i < used; i++)
			if (keys[i].major == k.major && keys[i].minor == k.minor)
				break;
		if (i == 128)
			break;
		if (i == used)
			keys[used++] = k;
		for (int j = 0; j < LOG2_BUCKETS; j++)
			h[j] = v.hist[j] - last[i].hist[j];
		if (!memcmp(&v, &last[i], sizeof(v)))
			continue;
		fprintf(out, "{\"event\":\"block_io\",\"scope\":\"device\",\"timestamp\":%lld,"
			"\"device\":\"%u:%u\",\"interval_s\":%.6f,\"block_io_requests\":%llu,"
			"\"reissues\":%llu,\"errors\":%llu", (long long)time(NULL),
			k.major, k.minor, seconds, hist_total(h), v.reissues - last[i].reissues,
			v.errors - last[i].errors);
		print_hist_us("block_io_latency_histogram_us", h);
		print_pcts("latency_us", h);
		fprintf(out, "}\n");
		last[i] = v;
	}
}

static void print_details(const struct target *t, const struct ext_stats *d)
{
	print_slowest(t->pid);
	print_resources(t->pid);
	print_wakes(t->pid);
	fprintf(out, ",\"message_stages\":{"
		"\"map_runnable_us\":%.3f,\"map_blocked_us\":%.3f",
		d->map_runq_ns / 1e3, d->map_blocked_ns / 1e3);
	print_pcts("publish_to_recv_us", d->published_recv);
	print_pcts("recv_to_map_us", d->recv_to_map);
	print_pcts("map_set_us", d->map_time);
	print_pcts("map_to_sync_start_us", d->after_map);
	print_pcts("sync_us", d->sync_time);
	print_pcts("publish_to_sync_us", d->publish_sync);
	fprintf(out, "},\"partial\":%s,\"observer_health\":{"
		"\"ringbuf_dropped_total\":%llu,\"map_failures_total\":%llu,"
		"\"follow_failures_total\":%llu,\"stop_failures_total\":%llu,"
		"\"read_errors_total\":%llu,\"trace_dropped_total\":%llu,\"sampling_delay_ms\":%.3f,"
		"\"memory_active\":%s,\"disk_active\":%s,\"map_probe\":%s,\"return_probe\":%s}",
		partial ? "true" : "false", skel->bss->dropped, skel->bss->map_failures,
		skel->bss->follow_failures, skel->bss->stop_failures, read_errors,
		skel->bss->trace_dropped, late_ms,
		memory_active ? "true" : "false", disk_active ? "true" : "false",
		t->uprobe ? "true" : "false", t->retprobe ? "true" : "false");
}
