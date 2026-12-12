/* User-space aggregations. Helpers here share the BPF skeleton and output stream from main.c. */
static struct slow_pair *slow_cpu;
static __u64 sample_epoch;
static bool memory_active, disk_active;
static double late_ms;
static bool partial;

/* Keep only the top N slowest calls across all CPUs (including ties). */
static void print_slowest(pid_t pid)
{
	struct slow_call best[SLOW_N] = {};
	int n = !slow_cpu ? 0 : (opt.top_n < SLOW_N ? opt.top_n : SLOW_N);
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

/* Keep the previous snapshot locally; never reset a counter the kernel is mutating.
 * Twice the map size leaves room for keys the kernel evicted since the last walk. */
static struct {
	struct resource_key key;
	struct io_total prev;
	bool seen;
} io_cache[2 * MAX_RESOURCES];
static unsigned int io_used;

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

/* Find the cached snapshot for a key, or start one from zero. Entries stay contiguous. */
static struct io_total *io_snapshot(const struct resource_key *k)
{
	unsigned int i;

	for (i = 0; i < io_used; i++)
		if (!memcmp(k, &io_cache[i].key, sizeof(*k)))
			break;
	if (i == ARRAY_SIZE(io_cache))
		return NULL;
	if (i == io_used) {
		io_cache[i].key = *k;
		io_cache[i].prev = (struct io_total){};
		io_used++;
	}
	io_cache[i].seen = true;
	return &io_cache[i].prev;
}

/* Drop this PID's snapshots, optionally keeping the ones found by the last walk. */
static void io_prune(pid_t pid, bool keep_seen)
{
	for (unsigned int i = 0; i < io_used; ) {
		if (io_cache[i].key.tgid != (__u32)pid) {
			i++;
		} else if (keep_seen && io_cache[i].seen) {
			io_cache[i++].seen = false;
		} else {
			/* Swap in the last live entry and examine this slot again. */
			io_cache[i] = io_cache[--io_used];
		}
	}
}

/* A key evicted under pressure restarts from zero when the resource is used again. */
static bool io_restarted(const struct io_total *v, const struct io_total *p)
{
	return v->reads < p->reads || v->writes < p->writes ||
	       v->read_bytes < p->read_bytes || v->write_bytes < p->write_bytes ||
	       v->syncs < p->syncs || v->errors < p->errors;
}

static void print_resources(pid_t pid)
{
	int fd = bpf_map__fd(skel->maps.resources);
	struct resource_key k, next, *prev = NULL;
	bool first = true;

	fprintf(out, ",\"io_by_resource\":[");
	/* An eviction during the walk can restart it, so bound the number of steps. */
	for (unsigned int n = 0; n < ARRAY_SIZE(io_cache) &&
	     !bpf_map_get_next_key(fd, prev, &next); n++) {
		struct io_total v, *p;

		k = next;
		prev = &k;
		if (k.tgid != (__u32)pid)
			continue;
		if (bpf_map_lookup_elem(fd, &k, &v)) {
			if (errno != ENOENT)
				read_errors++;
			continue;
		}
		p = io_snapshot(&k);
		if (!p) {
			read_errors++;
			continue;
		}
		if (io_restarted(&v, p))
			*p = (struct io_total){};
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
	io_prune(pid, true);
	fprintf(out, "]");
}

static void release_resources(pid_t pid)
{
	int fd = bpf_map__fd(skel->maps.resources);
	struct resource_key del[256];
	unsigned int n;

	io_prune(pid, false);
	/* Collect keys before deleting them to avoid restarting the kernel map walk. */
	do {
		struct resource_key k, next, *prev = NULL;

		n = 0;
		while (n < ARRAY_SIZE(del) && !bpf_map_get_next_key(fd, prev, &next)) {
			k = next;
			prev = &k;
			if (k.tgid == (__u32)pid)
				del[n++] = k;
		}
		for (unsigned int i = 0; i < n; i++) {
			if (bpf_map_delete_elem(fd, &del[i]) && errno != ENOENT) {
				read_errors++;
				return;
			}
		}
	} while (n == ARRAY_SIZE(del));
	bpf_map_delete_elem(bpf_map__fd(skel->maps.slowest), &pid);
}

/* Index wake edges by PID pair because target array indices can shift on compaction. */
static struct {
	__u32 from, to;
	struct edge stats;
} edges[4096];
static unsigned int edge_count;

static void add_wake(const struct event *ev)
{
	unsigned int i;

	for (i = 0; i < edge_count; i++)
		if (edges[i].from == ev->parent_tgid && edges[i].to == ev->tgid)
			break;
	if (i == ARRAY_SIZE(edges)) {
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
	for (unsigned int i = 0; i < edge_count; i++) {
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

/* Emit one record per block device per interval, even when watching multiple PIDs. */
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
