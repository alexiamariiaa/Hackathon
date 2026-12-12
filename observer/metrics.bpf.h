/* Extensii incluse după funcțiile comune ale programului BPF. */
const volatile bool basic_only, collect_details;
__u64 epoch, dropped, map_failures, stop_failures, trace_dropped;

/* Extensii pornite doar la cerere. Fiind constante la încărcare, verificatorul
 * elimină complet ramurile oprite, deci ele nu costă nimic. */
const volatile bool track_symbols, tracing;
/* Alertă când apelul depășește de atâtea ori durata obișnuită. Zero dezactivează. */
const volatile __u32 adaptive_ratio;
/* Vârsta de la care un preț este considerat expirat. Zero dezactivează. */
const volatile __u64 stale_ns;

#define HASH_MAP(name, key_t, value_t, limit, type_id) \
struct {                                              \
	__uint(type, type_id);                        \
	__uint(max_entries, limit);                   \
	__type(key, key_t);                           \
	__type(value, value_t);                       \
} name SEC(".maps")

HASH_MAP(slowest, __u32, struct slow_pair, MAX_TARGETS, BPF_MAP_TYPE_PERCPU_HASH);
HASH_MAP(resources, struct resource_key, struct io_total, 4096, BPF_MAP_TYPE_HASH);
HASH_MAP(inflight, __u64, struct disk_start, 16384, BPF_MAP_TYPE_HASH);
HASH_MAP(disks, struct disk_key, struct disk_total, 128, BPF_MAP_TYPE_HASH);
HASH_MAP(symbols, struct symbol_key, struct symbol_val, MAX_SYMBOLS, BPF_MAP_TYPE_HASH);

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, TRACE_BUFFER);
} trace_events SEC(".maps");

static const struct slow_pair empty_pair;
static const struct disk_total empty_disk;

static __always_inline void count_failure(void)
{
	__sync_fetch_and_add(&map_failures, 1);
}

/* Trimitem un segment încheiat [from, to). Trezim cititorul abia când s-a strâns un
 * sfert de buffer, altfel observerul ar rula după fiecare eveniment. */
static __always_inline void trace(__u32 type, __u32 tgid, __u32 tid, __u32 nr,
				  __u64 from, __u64 to, __s64 ret, const char *name)
{
	struct trace_rec *r;

	if (!tracing || !from || to < from)
		return;
	r = bpf_ringbuf_reserve(&trace_events, sizeof(*r), 0);
	if (!r) {
		__sync_fetch_and_add(&trace_dropped, 1);
		return;
	}
	r->type = type;
	r->tgid = tgid;
	r->tid = tid;
	r->nr = nr;
	r->ts = from;
	r->dur = to - from;
	r->ret = ret;
	if (name)
		__builtin_memcpy(r->name, name, SYMBOL_LEN);
	else
		__builtin_memset(r->name, 0, SYMBOL_LEN);
	bpf_ringbuf_submit(r, bpf_ringbuf_query(&trace_events, BPF_RB_AVAIL_DATA) >= TRACE_BUFFER / 4 ?
			      BPF_RB_FORCE_WAKEUP : BPF_RB_NO_WAKEUP);
}

/* Latența fiecărui simbol bursier. Maximul poate rata o actualizare simultană
 * din alt fir. Numărul și suma sunt atomice. */
static __always_inline void record_symbol(const struct symbol_key *key, __u64 age)
{
	struct symbol_val *v = bpf_map_lookup_elem(&symbols, key);

	if (!v) {
		struct symbol_val zero = {};

		bpf_map_update_elem(&symbols, key, &zero, BPF_NOEXIST);
		v = bpf_map_lookup_elem(&symbols, key);
		if (!v) {
			count_failure();
			return;
		}
	}
	__sync_fetch_and_add(&v->count, 1);
	__sync_fetch_and_add(&v->total_ns, age);
	if (stale_ns && age > stale_ns)
		__sync_fetch_and_add(&v->stale, 1);
	if (age > v->max_ns)
		v->max_ns = age;
}

/* Comparăm cu durata obișnuită dinaintea apelului curent, apoi o actualizăm.
 * Returnează durata obișnuită dacă apelul este neobișnuit de lent, altfel zero. */
static __always_inline __u64 check_unusual(struct sc_val *v, __u64 duration)
{
	__u64 usual = v->usual_ns;
	bool slow = v->count >= ADAPT_MIN_CALLS && duration >= ADAPT_MIN_NS &&
		    duration > usual * adaptive_ratio;

	v->usual_ns = v->count ? usual - usual / 16 + duration / 16 : duration;
	return slow ? usual : 0;
}

/* Două liste pe CPU permit citirea intervalului încheiat fără a-l șterge pe cel curent. */
static __noinline void record_slow(__u32 pid, __u32 tid, __u32 nr, __u64 ns, long ret)
{
	struct slow_pair *pair = bpf_map_lookup_elem(&slowest, &pid);
	__u64 gen = epoch;
	int k = 0;

	if (!pair) {
		bpf_map_update_elem(&slowest, &pid, &empty_pair, BPF_NOEXIST);
		pair = bpf_map_lookup_elem(&slowest, &pid);
		if (!pair) {
			count_failure();
			return;
		}
	}
	struct slow_list *list = &pair->slot[gen & 1];

	if (list->epoch != gen) {
		__builtin_memset(list, 0, sizeof(*list));
		list->epoch = gen;
	}
	/* Înlocuim doar minimul local. Topul global se formează în user space. */
#pragma unroll
	for (int i = 1; i < SLOW_N; i++)
		if (list->calls[i].ns < list->calls[k].ns)
			k = i;
	if (k < SLOW_N && ns > list->calls[k].ns)
		list->calls[k] = (struct slow_call){ns, nr, tid, ret};
}

/* Capturăm resursa la intrare, înainte ca alt fir să poată refolosi descriptorul. */
static __always_inline void identify_fd(struct tstate *t, __u32 fd)
{
	struct task_struct *task = (void *)bpf_get_current_task();
	struct fdtable *table = BPF_CORE_READ(task, files, fdt);
	struct file **files, *file = NULL;
	struct inode *inode;

	t->resource = (struct resource_key){ .tgid = t->tgid, .fd = fd };
	if (!table || fd >= BPF_CORE_READ(table, max_fds))
		return;
	files = BPF_CORE_READ(table, fd);
	if (!files || bpf_probe_read_kernel(&file, sizeof(file), files + fd) || !file)
		return;
	inode = BPF_CORE_READ(file, f_inode);
	t->resource.ino = BPF_CORE_READ(inode, i_ino);
	t->resource.dev = BPF_CORE_READ(inode, i_sb, s_dev);
	t->resource.kind = BPF_CORE_READ(inode, i_mode) & 0170000;
}

static __noinline void record_io(struct tstate *t, __u8 cls, long ret)
{
	struct io_total *v = bpf_map_lookup_elem(&resources, &t->resource);
	struct io_total zero = {};

	if (!v) {
		bpf_map_update_elem(&resources, &t->resource, &zero, BPF_NOEXIST);
		v = bpf_map_lookup_elem(&resources, &t->resource);
		if (!v) {
			count_failure();
			return;
		}
	}
	if (ret < 0) {
		__sync_fetch_and_add(&v->errors, 1);
	} else if (cls == SC_SYNC) {
		__sync_fetch_and_add(&v->syncs, 1);
	} else if (cls == SC_READ || cls == SC_RECV || cls == SC_READ_MSGS) {
		__sync_fetch_and_add(&v->reads, 1);
		if (cls != SC_READ_MSGS)
			__sync_fetch_and_add(&v->read_bytes, ret);
	} else {
		__sync_fetch_and_add(&v->writes, 1);
		if (cls != SC_WRITE_MSGS)
			__sync_fetch_and_add(&v->write_bytes, ret);
	}
}

/* Un fsync final suplimentar nu trebuie atribuit din nou ultimului mesaj. */
static __always_inline void record_stage(struct tstate *t, struct ext_stats *e,
					__u8 cls, long ret, __u64 duration)
{
	__u64 now = t->sc_start + duration;

	if (cls == SC_RECV && ret > 0)
		t->received = now;
	if (cls != SC_SYNC || !t->mapped)
		return;
	if (!ret && t->sc_start >= t->mapped && now >= t->published) {
		hist_add(e->after_map, t->sc_start - t->mapped);
		hist_add(e->sync_time, duration);
		hist_add(e->publish_sync, now - t->published);
	}
	t->mapped = 0;
}

/* Cererile de disc sunt globale. Finalizarea poate veni pe alt CPU, din alt proces. */
SEC("tp_btf/block_rq_issue")
int BPF_PROG(on_issue, struct request *rq)
{
	__u64 key = (__u64)rq;
	struct gendisk *disk = BPF_CORE_READ(rq, q, disk);
	struct disk_key dev = { BPF_CORE_READ(disk, major), BPF_CORE_READ(disk, first_minor) };
	struct disk_total *v = bpf_map_lookup_elem(&disks, &dev);
	struct disk_start st = { bpf_ktime_get_ns(), dev.major, dev.minor };

	if (!v) {
		bpf_map_update_elem(&disks, &dev, &empty_disk, BPF_NOEXIST);
		v = bpf_map_lookup_elem(&disks, &dev);
		if (!v) {
			count_failure();
			return 0;
		}
	}
	/* Verificăm dacă cererea de disc (adresa struct request *) este deja în harta inflight. */
	struct disk_start *old = bpf_map_lookup_elem(&inflight, &key);

	if (old) {
		/* Dacă intrarea veche e mai veche de 300s, probabil o cerere anterioară a fost
		 * anulată fără block_rq_complete și kernelul a refolosit adresa în memorie: o suprascriem. */
		if (st.ts > old->ts && st.ts - old->ts > MAX_MSG_AGE_NS)
			bpf_map_update_elem(&inflight, &key, &st, BPF_ANY);
		else
			/* Altfel e o reemitere reală (reissue): păstrăm ora primei trimiteri și incrementăm contorul. */
			__sync_fetch_and_add(&v->reissues, 1);
	} else if (bpf_map_update_elem(&inflight, &key, &st, BPF_NOEXIST)) {
		/* Harta inflight e plină -> contorizăm eroarea în observer_health. */
		count_failure();
	}
	return 0;
}

SEC("tp_btf/block_rq_complete")
int BPF_PROG(on_complete, struct request *rq, blk_status_t status, unsigned int bytes)
{
	__u64 key = (__u64)rq;
	struct disk_start *st = bpf_map_lookup_elem(&inflight, &key);
	struct disk_total *v;
	__u64 now = bpf_ktime_get_ns();

	/* La o finalizare parțială cererea încă există. */
	if (!st || bytes < BPF_CORE_READ(rq, __data_len))
		return 0;
	struct disk_key dev = { st->major, st->minor };

	v = bpf_map_lookup_elem(&disks, &dev);
	if (v && now >= st->ts) {
		__u32 b = log2_bucket(now - st->ts);

		if (b < LOG2_BUCKETS)
			__sync_fetch_and_add(&v->hist[b], 1);
		if (status)
			__sync_fetch_and_add(&v->errors, 1);
	}
	bpf_map_delete_elem(&inflight, &key);
	return 0;
}
