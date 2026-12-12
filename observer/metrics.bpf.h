/* Extensions included after the common helper functions of observer.bpf.c. */
const volatile bool basic_only, collect_details, collect_slowest;
__u64 epoch, dropped, map_failures, stop_failures;

#define HASH_MAP(name, key_t, value_t, limit, type_id) \
struct {                                              \
	__uint(type, type_id);                        \
	__uint(max_entries, limit);                   \
	__type(key, key_t);                           \
	__type(value, value_t);                       \
} name SEC(".maps")

HASH_MAP(slowest, __u32, struct slow_pair, MAX_TARGETS, BPF_MAP_TYPE_PERCPU_HASH);
/* Closed descriptors are not reported, so a long-lived target reclaims cold keys. */
HASH_MAP(resources, struct resource_key, struct io_total, MAX_RESOURCES, BPF_MAP_TYPE_LRU_HASH);
/* An aborted request may never complete. Reclaim cold keys under pressure. */
HASH_MAP(inflight, __u64, struct disk_start, 16384, BPF_MAP_TYPE_LRU_HASH);
HASH_MAP(disks, struct disk_key, struct disk_total, 128, BPF_MAP_TYPE_HASH);

static const struct slow_pair empty_pair;
static const struct disk_total empty_disk;

static __always_inline void count_failure(void)
{
	__sync_fetch_and_add(&map_failures, 1);
}

/* Two alternating lists per CPU let user space read the finished interval
 * without clearing or racing with the currently active interval. */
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
	/* Replace only the local minimum; the global top-N is merged in user space. */
#pragma unroll
	for (int i = 1; i < SLOW_N; i++)
		if (list->calls[i].ns < list->calls[k].ns)
			k = i;
	if (k < SLOW_N && ns > list->calls[k].ns)
		list->calls[k] = (struct slow_call){ns, nr, tid, ret};
}

/* Capture resource identity (dev, inode, mode) on syscall entry, before another
 * thread can close and reuse the same file descriptor number. */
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

/* Track per-message pipeline stages (recv -> map_set -> fsync).
 * Clear t->mapped after the first sync so an extra trailing fsync is not double-counted. */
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

/* Block requests are device-wide; completion can run on another CPU or process context. */
SEC("tp_btf/block_rq_issue")
int BPF_PROG(on_issue, struct request *rq)
{
	__u64 key = (__u64)rq;
	struct gendisk *disk = BPF_CORE_READ(rq, q, disk);

	/* Passthrough queues have no disk to attribute the request to. */
	if (!disk)
		return 0;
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
	/* Check whether this request pointer is already present in the inflight map. */
	struct disk_start *old = bpf_map_lookup_elem(&inflight, &key);

	/* Keep the first issue time for retries. A different device or a very
	 * old timestamp suggests address reuse after an aborted request. */
	if (old && old->major == dev.major && old->minor == dev.minor &&
	    st.ts >= old->ts && st.ts - old->ts <= MAX_MSG_AGE_NS) {
		__sync_fetch_and_add(&v->reissues, 1);
	} else if (bpf_map_update_elem(&inflight, &key, &st, BPF_ANY)) {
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

	if (!st)
		return 0;
	struct disk_key dev = { st->major, st->minor };

	v = bpf_map_lookup_elem(&disks, &dev);
	if (v && status)
		__sync_fetch_and_add(&v->errors, 1);
	/* On a partial completion the request is still in flight; wait for the final chunk. */
	if (bytes < BPF_CORE_READ(rq, __data_len))
		return 0;
	if (v && now >= st->ts) {
		__u32 b = log2_bucket(now - st->ts);

		if (b < LOG2_BUCKETS)
			__sync_fetch_and_add(&v->hist[b], 1);
	}
	bpf_map_delete_elem(&inflight, &key);
	return 0;
}
