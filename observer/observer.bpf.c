#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>
#include "observer.h"

#define NSEC_PER_USEC 1000ULL
#define NSEC_PER_MSEC 1000000ULL
#define NSEC_PER_SEC 1000000000ULL

/* Firul poate rula din nou fără să aștepte o trezire. */
#define TASK_RUNNING_STATE 0
/* Ultima ieșire de pe CPU a unui fir terminat. */
#define TASK_DEAD_STATE 0x80

char LICENSE[] SEC("license") = "Dual BSD/GPL";

/* Țintele active se găsesc în harta targets. */
const volatile __u32 target_tgid;
/* Pragul în ns. Zero dezactivează alertele. */
const volatile __u64 alert_ns;
const volatile __u32 return_nr = ~0U;
/* Urmărim și procesele copil dacă s-a cerut opțiunea -f. */
const volatile bool follow_children;
/* Sondele de planificare (sched_switch) sunt active?
 * Când rulăm cu --basic, sched_switch e oprit, deci trebuie să știm asta ca să
 * curățăm manual harta threads când iese un thread (altfel ar rămâne date orfane). */
const volatile bool sched_active = true;
/* Oprire temporară la exec, numai la cererea utilizatorului. */
const volatile bool stop_on_exec;
const volatile __u32 page_size = 4096;

/* Copii pierduți la umplerea hărții sau a bufferului. */
__u64 follow_failures;

#define SIGSTOP_NR 19

/* Cheia combină PID și TID, deci firele nu se suprascriu. */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 16384);
	__type(key, __u64);   /* pid_tgid */
	__type(value, __u64); /* Momentul intrării în ns. */
} syscall_start SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct syscall_stats);
} stats SEC(".maps");

/* Hărți pentru funcțiile suplimentare. */

/* PID-urile urmărite vin din argumente sau din fork. */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, MAX_TARGETS);
	__type(key, __u32);
	__type(value, __u8);
} targets SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_HASH);
	__uint(max_entries, MAX_TARGETS);
	__type(key, __u32); /* tgid */
	__type(value, struct ext_stats);
} ext SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 8192);
	__type(key, struct sc_key);
	__type(value, struct sc_val);
} per_syscall SEC(".maps");

/* Tipul fiecărui apel se stabilește în user space. */
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, MAX_SYSCALL_NR);
	__type(key, __u32);
	__type(value, __u8);
} sc_class SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 16384);
	__type(key, __u32); /* tid */
	__type(value, struct tstate);
} threads SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, MAX_TARGETS);
	__type(key, __u32); /* tgid */
	__type(value, struct rss_val);
} rss SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 256 * 1024);
} events SEC(".maps");

static const struct ext_stats zero_ext;
static const struct tstate zero_tstate;

static __always_inline bool is_target_tgid(__u32 tgid)
{
	return bpf_map_lookup_elem(&targets, &tgid) != NULL;
}

static __always_inline bool is_target(__u64 pid_tgid)
{
	return is_target_tgid(pid_tgid >> 32);
}

static __always_inline struct syscall_stats *this_cpu_stats(void)
{
	__u32 zero = 0;

	return bpf_map_lookup_elem(&stats, &zero);
}

/* Fiecare limită aparține clasei următoare. Comparațiile sunt în nanosecunde. */
static __always_inline __u32 duration_bucket(__u64 ns)
{
	if (ns < 10 * NSEC_PER_USEC)
		return 0;
	if (ns < 100 * NSEC_PER_USEC)
		return 1;
	if (ns < NSEC_PER_MSEC)
		return 2;
	if (ns < 10 * NSEC_PER_MSEC)
		return 3;
	return SYSCALL_HIST_BUCKETS - 1;
}

/* Funcții auxiliare pentru histograme și fire. */

/* Găsim bitul superior prin înjumătățiri succesive, fără operații în virgulă mobilă. */
static __always_inline __u32 log2_bucket(__u64 v)
{
	__u32 r = 0;

	if (v >> 32) { v >>= 32; r += 32; }
	if (v >> 16) { v >>= 16; r += 16; }
	if (v >> 8) { v >>= 8; r += 8; }
	if (v >> 4) { v >>= 4; r += 4; }
	if (v >> 2) { v >>= 2; r += 2; }
	if (v >> 1) { r += 1; }
	return r < LOG2_BUCKETS ? r : LOG2_BUCKETS - 1;
}

static __always_inline void hist_add(__u64 *hist, __u64 ns)
{
	__u32 b = log2_bucket(ns);

	if (b < LOG2_BUCKETS)
		hist[b]++;
}

#include "metrics.bpf.h"

static __always_inline struct ext_stats *get_ext(__u32 tgid)
{
	struct ext_stats *e = bpf_map_lookup_elem(&ext, &tgid);

	if (e)
		return e;
	bpf_map_update_elem(&ext, &tgid, &zero_ext, BPF_NOEXIST);
	e = bpf_map_lookup_elem(&ext, &tgid);
	if (!e)
		count_failure();
	return e;
}

/* La prima apariție a firului inițializăm doar intervalul cunoscut. */
static __always_inline struct tstate *get_tstate(__u32 tid, __u32 tgid,
						 bool running, __u64 now)
{
	struct tstate *t = bpf_map_lookup_elem(&threads, &tid);

	if (t)
		return t;
	bpf_map_update_elem(&threads, &tid, &zero_tstate, BPF_NOEXIST);
	t = bpf_map_lookup_elem(&threads, &tid);
	if (!t) {
		count_failure();
		return NULL;
	}
	t->tgid = tgid;
	if (running) {
		t->on_cpu = 1;
		t->on_ts = now;
	} else {
		t->off_ts = now; /* Prima observație este în afara CPU. */
	}
	return t;
}

/* Intrarea și ieșirea din apelurile de sistem. */

SEC("tracepoint/raw_syscalls/sys_enter")
int on_sys_enter(struct trace_event_raw_sys_enter *ctx)
{
	__u64 pid_tgid = bpf_get_current_pid_tgid();
	struct syscall_stats *s;
	struct ext_stats *e;
	struct tstate *t;
	__u64 ts;

	if (!is_target(pid_tgid))
		return 0;

	ts = bpf_ktime_get_ns();
	if (bpf_map_update_elem(&syscall_start, &pid_tgid, &ts, BPF_ANY)) {
		s = this_cpu_stats();
		if (s)
			s->start_failures++;
		if (basic_only)
			return 0;
		e = get_ext(pid_tgid >> 32);
		if (e)
			e->sc_start_failures++;
	}

	/* Dacă suntem în modul simplu (--basic) sau fără sched_switch, nu mai avem
	 * nevoie să creăm/actualizăm starea firului în harta threads. */
	if (basic_only || !sched_active)
		return 0;
	/* Salvăm valorile de la intrare pentru a explica durata apelului. */
	t = get_tstate((__u32)pid_tgid, pid_tgid >> 32, true, ts);
	if (t) {
		t->sc_start = ts;
		t->sc_nr = (__u32)ctx->id;
		if (collect_details) {
			__u32 nr = t->sc_nr;
			__u8 *cls = bpf_map_lookup_elem(&sc_class, &nr);

			if (cls && *cls)
				identify_fd(t, ctx->args[0]);
		}
		t->snap_blocked_ns = t->blocked_ns;
		t->snap_runq_ns = t->runq_ns;
		t->snap_preemptions = t->preemptions;
		t->snap_migrations = t->migrations;
		t->snap_faults = t->faults;
		t->snap_voluntary = t->voluntary;
	}
	return 0;
}

static __always_inline void account_syscall_ext(__u64 pid_tgid, __u32 nr,
						long ret, __u64 duration,
						bool matched)
{
	__u32 tgid = pid_tgid >> 32, tid = (__u32)pid_tgid;
	struct sc_key key;
	__u64 usual = 0;
	bool slow;
	struct ext_stats *e = get_ext(tgid);
	struct sc_val *v;
	struct tstate *t;
	struct event *ev;
	__u8 *cls;

	if (!e)
		return;
	if (!matched) {
		e->sc_unmatched++;
		return;
	}

	e->sc_hist[duration_bucket(duration)]++;
	hist_add(e->sc_log2, duration);
	if (ret < 0)
		e->sc_errors++;

	/* Dacă nu colectăm detaliile (ex. --profile sched), ne oprim aici. */
	if (!collect_details)
		return;
	/* Limităm numărul syscall-ului la MAX_SYSCALL_NR - 1 ("other") ÎNAINTE să
	 * construim cheia pentru harta per_syscall și înainte de record_slow().
	 * Altfel, dacă vine un nr >= 512 (sau -1), s-ar salva sub o cheie prea mare
	 * pe care main.c ar ignora-o la citire și nu ar șterge-o niciodată la cleanup. */
	if (nr >= MAX_SYSCALL_NR)
		nr = MAX_SYSCALL_NR - 1; /* alte numere, în afara tabelului */
	/* Construim cheia {PID, nr_syscall} abia acum, cu nr garantat în [0, 511]. */
	key.tgid = tgid;
	key.nr = nr;
	/* Verificăm dacă acest apel intră în topul celor mai lente apeluri din interval. */
	record_slow(tgid, tid, nr, duration, ret);
	/* Statistici cumulative pentru fiecare tip de apel. */
	v = bpf_map_lookup_elem(&per_syscall, &key);
	if (!v) {
		struct sc_val zero = {};

		bpf_map_update_elem(&per_syscall, &key, &zero, BPF_NOEXIST);
		v = bpf_map_lookup_elem(&per_syscall, &key);
	}
	if (!v)
		count_failure();
	if (v) {
		if (adaptive_ratio)
			usual = check_unusual(v, duration);
		__sync_fetch_and_add(&v->count, 1);
		__sync_fetch_and_add(&v->total_ns, duration);
		if (ret < 0)
			__sync_fetch_and_add(&v->errors, 1);
	}

	/* Contăm octeții returnați efectiv de operațiile reușite. */
	cls = bpf_map_lookup_elem(&sc_class, &nr);
	if (cls && *cls != SC_OTHER) {
		t = bpf_map_lookup_elem(&threads, &tid);
		if (t) {
			record_io(t, *cls, ret);
			record_stage(t, e, *cls, ret, duration);
		}
		if (ret < 0) {
			e->io_errors++;
		} else if (*cls == SC_READ || *cls == SC_RECV) {
			e->read_ops++;
			e->read_bytes += ret;
		} else if (*cls == SC_WRITE) {
			e->write_ops++;
			e->write_bytes += ret;
		} else if (*cls == SC_READ_MSGS) {
			e->read_ops++;
		} else if (*cls == SC_WRITE_MSGS) {
			e->write_ops++;
		} else {
			e->sync_ops++;
		}
		hist_add(e->io_log2, duration);
	}

	/* Alertele conțin doar diferențele apărute în apelul curent. */
	slow = alert_ns && duration >= alert_ns;
	if (!slow && !usual)
		return;
	t = bpf_map_lookup_elem(&threads, &tid);
	ev = bpf_ringbuf_reserve(&events, sizeof(*ev), 0);
	if (!ev) {
		__sync_fetch_and_add(&dropped, 1);
		return;
	}
	__builtin_memset(ev, 0, sizeof(*ev));
	ev->type = EV_SLOW_SYSCALL;
	ev->tgid = tgid;
	ev->tid = tid;
	ev->sc_nr = nr;
	ev->ts = bpf_ktime_get_ns();
	ev->ret = ret;
	ev->dur_ns = duration;
	ev->adaptive = !slow;
	ev->usual_ns = usual;
	if (t) {
		ev->blocked_ns = t->blocked_ns - t->snap_blocked_ns;
		ev->runq_ns = t->runq_ns - t->snap_runq_ns;
		ev->preemptions = t->preemptions - t->snap_preemptions;
		ev->migrations = t->migrations - t->snap_migrations;
		ev->faults = t->faults - t->snap_faults;
		ev->voluntary = t->voluntary - t->snap_voluntary;
		if (ev->preemptions)
			__builtin_memcpy(ev->culprit, t->culprit, COMM_LEN);
	}
	bpf_get_current_comm(ev->comm, sizeof(ev->comm));
	bpf_ringbuf_submit(ev, 0);
}

/* Pe x86 (Linux 6.11+), când se termină un uretprobe, kernelul trece printr-un
 * syscall intern numit uretprobe care iese cu id == -1.
 * Funcția asta verifică dacă ieșirea curentă e doar o astfel de trambulină,
 * ca să o numărăm separat (probe_returns) și să nu umflăm fals syscall_count. */
static __always_inline bool is_probe_return(__u64 pid_tgid, long id)
{
	__u32 tid = (__u32)pid_tgid;
	struct tstate *t;
	struct ext_stats *e;

	/* Dacă suntem în --basic, sau id e normal (>=0), sau arhitectura n-are uretprobe, nu e trambulină. */
	if (basic_only || id >= 0 || return_nr == ~0U)
		return false;
	/* Căutăm firul curent și verificăm dacă ultimul syscall în care intrase era chiar uretprobe. */
	t = bpf_map_lookup_elem(&threads, &tid);
	if (!t || t->sc_nr != return_nr)
		return false;
	/* Resetăm sc_nr ca să nu potrivim din greșeală aceeași intrare de două ori. */
	t->sc_nr = ~0U;
	/* Incrementăm contorul separat de retururi de sondă pentru acest PID. */
	e = get_ext(pid_tgid >> 32);
	if (e)
		e->probe_returns++;
	return true;
}

SEC("tracepoint/raw_syscalls/sys_exit")
int on_sys_exit(struct trace_event_raw_sys_exit *ctx)
{
	__u64 pid_tgid = bpf_get_current_pid_tgid();
	struct syscall_stats *s;
	__u64 *start, now, duration;

	if (!is_target(pid_tgid))
		return 0;

	s = this_cpu_stats();
	if (!s)
		return 0;

	/* Căutăm în Hash Map ora la care firul a intrat în syscall (salvată la sys_enter). */
	start = bpf_map_lookup_elem(&syscall_start, &pid_tgid);
	if (!start) {
		/* Chiar dacă nu găsim ora de start (ex. map plin), verificăm întâi să nu fie
		 * doar returul unui uretprobe, ca să nu creștem fals unmatched_exits. */
		if (is_probe_return(pid_tgid, ctx->id))
			return 0;
		/* Apelul putea fi deja în curs la atașare. */
		s->unmatched_exits++;
		if (basic_only)
			return 0;
		account_syscall_ext(pid_tgid, (__u32)ctx->id, ctx->ret, 0,
				    false);
		return 0;
	}

	/* Calculăm durata = acum - ora_de_intrare și ștergem post-it-ul din syscall_start. */
	now = bpf_ktime_get_ns();
	duration = now > *start ? now - *start : 0;
	bpf_map_delete_elem(&syscall_start, &pid_tgid);

	/* Dacă era doar trambulina de uretprobe, ne oprim aici fără să o contorizăm ca syscall normal. */
	if (is_probe_return(pid_tgid, ctx->id))
		return 0;
	s->duration_hist[duration_bucket(duration)]++;
	if (ctx->ret < 0)
		s->errors++;

	if (basic_only)
		return 0;
	trace(TR_SYSCALL, pid_tgid >> 32, (__u32)pid_tgid, (__u32)ctx->id,
	      now - duration, now, ctx->ret, NULL);
	account_syscall_ext(pid_tgid, (__u32)ctx->id, ctx->ret, duration,
			    true);
	return 0;
}

/* Crearea și terminarea firelor și proceselor. */

/* Rezervarea trebuie urmată de submit sau discard. */
static __always_inline struct event *reserve_event(__u32 type, __u32 tgid,
						   __u32 tid)
{
	struct event *ev = bpf_ringbuf_reserve(&events, sizeof(*ev), 0);

	if (!ev) {
		__sync_fetch_and_add(&dropped, 1);
		return NULL;
	}
	__builtin_memset(ev, 0, sizeof(*ev));
	ev->type = type;
	ev->tgid = tgid;
	ev->tid = tid;
	ev->ts = bpf_ktime_get_ns();
	bpf_get_current_comm(ev->comm, sizeof(ev->comm));
	return ev;
}

static __always_inline void emit_lifecycle(__u32 type, __u32 tgid, __u32 tid)
{
	struct event *ev = reserve_event(type, tgid, tid);

	if (ev)
		bpf_ringbuf_submit(ev, 0);
}

/* Închidem felia de CPU și mutăm originea la momentul curent. */
static __always_inline void commit_cpu(struct ext_stats *e, struct tstate *t,
				       __u32 tid, __u64 now)
{
	if (t->on_cpu && now > t->on_ts) {
		e->cpu_ns += now - t->on_ts;
		trace(TR_CPU, t->tgid, tid, bpf_get_smp_processor_id(), t->on_ts,
		      now, 0, NULL);
	}
	t->on_ts = now;
}

SEC("tracepoint/sched/sched_process_exit")
int on_thread_exit(void *ctx)
{
	/* Aici firul curent este chiar cel care se termină. */
	struct task_struct *task = (struct task_struct *)bpf_get_current_task();
	__u64 pid_tgid = bpf_get_current_pid_tgid();
	__u32 tgid = pid_tgid >> 32, tid = (__u32)pid_tgid;
	struct ext_stats *e;
	struct tstate *t;

	bpf_map_delete_elem(&syscall_start, &pid_tgid);

	if (basic_only) {
		if (is_target(pid_tgid) && BPF_CORE_READ(task, signal, live.counter) == 0)
			bpf_map_delete_elem(&targets, &tgid);
		return 0;
	}
	t = bpf_map_lookup_elem(&threads, &tid);
	e = t ? bpf_map_lookup_elem(&ext, &tgid) : NULL;
	if (e)
		commit_cpu(e, t, tid, bpf_ktime_get_ns());

	if (!is_target(pid_tgid)) {
		/* Alt fir a eliminat deja procesul din hartă. */
		if (t)
			bpf_map_delete_elem(&threads, &tid);
		return 0;
	}

	emit_lifecycle(EV_THREAD_EXIT, tgid, tid);
	/* Dacă sched_switch nu rulează (ex. -b -f), curățăm imediat firul din threads. */
	if (!sched_active && t)
		bpf_map_delete_elem(&threads, &tid);
	/* Ultimul fir poate fi diferit de cel principal. Eliberăm PID-ul abia acum. */
	if (BPF_CORE_READ(task, signal, live.counter) == 0) {
		bpf_map_delete_elem(&targets, &tgid);
		bpf_map_delete_elem(&threads, &tid);
	}
	return 0;
}

SEC("tp_btf/sched_process_fork")
int BPF_PROG(on_fork, struct task_struct *parent, struct task_struct *child)
{
	__u32 ptgid = parent->tgid, ctgid = child->tgid, ctid = child->pid;
	struct event *ev;
	__u8 one = 1;

	if (!is_target_tgid(ptgid))
		return 0;

	if (ctgid == ptgid) {
		emit_lifecycle(EV_THREAD_START, ctgid, ctid);
	} else if (follow_children) {
		/* Înregistrăm copilul numai dacă îi putem anunța existența. */
		ev = reserve_event(EV_PROCESS_START, ctgid, ctid);
		if (!ev) {
			__sync_fetch_and_add(&follow_failures, 1);
			return 0;
		}
		ev->parent_tgid = ptgid;
		if (bpf_map_update_elem(&targets, &ctgid, &one, BPF_ANY)) {
			__sync_fetch_and_add(&follow_failures, 1);
			bpf_ringbuf_discard(ev, 0);
			return 0;
		}
		bpf_ringbuf_submit(ev, 0);
	}
	return 0;
}

SEC("tp_btf/sched_process_exec")
int BPF_PROG(on_exec, struct task_struct *p, pid_t old_pid,
	     struct linux_binprm *bprm)
{
	__u32 tgid = p->tgid, old_tid = old_pid;
	__u64 old_key = ((__u64)tgid << 32) | old_tid;
	struct event *ev;

	if (!is_target_tgid(tgid))
		return 0;

	/* După exec, valorile RSS ale vechii imagini nu mai sunt valabile. */
	bpf_map_delete_elem(&rss, &tgid);
	/* Firul care face exec preia identificatorul firului principal. */
	if (old_tid != p->pid) {
		bpf_map_delete_elem(&threads, &old_tid);
		bpf_map_delete_elem(&syscall_start, &old_key);
	}

	ev = reserve_event(EV_EXEC, tgid, p->pid);
	if (!ev)
		return 0; /* Fără eveniment de reluare nu oprim procesul. */
	/* Semnalul precedă publicarea evenimentului de exec. */
	if (stop_on_exec) {
		ev->stopped = bpf_send_signal(SIGSTOP_NR) == 0;
		if (!ev->stopped)
			__sync_fetch_and_add(&stop_failures, 1);
	}
	bpf_ringbuf_submit(ev, 0);
	return 0;
}

/* Timp pe CPU, timp blocat și așteptare în coada de rulare. */

SEC("tp_btf/sched_switch")
int BPF_PROG(on_switch, bool preempt, struct task_struct *prev,
	     struct task_struct *next, unsigned int prev_state)
{
	__u32 ptgid = prev->tgid, ptid = prev->pid;
	__u32 ntgid = next->tgid, ntid = next->pid;
	__u64 now = bpf_ktime_get_ns();
	struct ext_stats *e;
	struct tstate *t;

	if (ptid && is_target_tgid(ptgid)) {
		e = get_ext(ptgid);
		t = get_tstate(ptid, ptgid, true, now);
		if (e && t) {
			commit_cpu(e, t, ptid, now);
			t->on_cpu = 0;
			t->off_ts = now;
			if (preempt || prev_state == TASK_RUNNING_STATE) {
				/* Un fir preemptat poate avea deja starea schimbată înainte de blocare. */
				e->involuntary_switches++;
				t->preemptions++;
				t->off_kind = OFF_RUNNABLE;
				t->runnable_ts = now;
				t->woken = 0;
				BPF_CORE_READ_STR_INTO(&t->culprit, next, comm);
			} else {
				e->voluntary_switches++;
				t->voluntary++;
				t->off_kind = OFF_BLOCKED;
			}
		}
	}
	/* Ultima comutare eliberează starea firului. */
	if (ptid && (prev_state & TASK_DEAD_STATE))
		bpf_map_delete_elem(&threads, &ptid);

	if (ntid && is_target_tgid(ntgid)) {
		e = get_ext(ntgid);
		t = get_tstate(ntid, ntgid, false, now);
		if (e && t) {
			/* Histograma primește așteptarea întreagă la revenirea pe CPU. */
			if (t->off_kind == OFF_RUNNABLE && now > t->runnable_ts) {
				__u64 d = now - t->runnable_ts;

				if (t->woken)
					trace(TR_BLOCKED, ntgid, ntid, 0, t->off_ts,
					      t->runnable_ts, 0, NULL);
				trace(TR_RUNNABLE, ntgid, ntid, 0, t->runnable_ts, now,
				      0, NULL);
				e->runq_ns += d;
				/* Actualizare atomică: starea firului poate fi citită/scrisă de pe alt CPU la trezire/migrare. */
				__sync_fetch_and_add(&t->runq_ns, d);
				hist_add(e->runq_log2, d);
				if (t->woken)
					hist_add(e->wakeup_log2, d);
				/* Muchia se încheie când firul trezit primește CPU. */
				if (t->woken && t->waker) {
					struct event *ev = reserve_event(EV_WAKE, ntgid, ntid);

					if (ev) {
						ev->parent_tgid = t->waker;
						ev->dur_ns = d;
						ev->migrations = t->migrations - t->wake_migrations;
						bpf_ringbuf_submit(ev, 0);
					}
				}
			} else if (t->off_kind == OFF_BLOCKED &&
				   now > t->off_ts) {
				/* Fără trezirea intermediară estimăm întregul timp ca blocat. */
				trace(TR_BLOCKED, ntgid, ntid, 0, t->off_ts, now, 0, NULL);
				e->off_blocked_ns += now - t->off_ts;
				__sync_fetch_and_add(&t->blocked_ns, now - t->off_ts);
			}
			if (t->off_kind != OFF_NONE && now > t->off_ts)
				hist_add(e->off_log2, now - t->off_ts);
			t->off_kind = OFF_NONE;
			t->on_cpu = 1;
			t->on_ts = now;
		}
	}
	return 0;
}

static __always_inline void on_wakeup_common(struct task_struct *p, bool new)
{
	__u32 tgid = p->tgid, tid = p->pid;
	__u64 now = bpf_ktime_get_ns();
	__u32 waker = bpf_get_current_pid_tgid() >> 32;
	struct ext_stats *e;
	struct tstate *t;

	if (!is_target_tgid(tgid))
		return;
	e = get_ext(tgid);
	t = get_tstate(tid, tgid, false, now);
	if (!e || !t || t->on_cpu)
		return;

	/* Trezirea separă partea blocată de timpul petrecut în coada de rulare. */
	if (new) {
		t->off_ts = now;
	} else if (t->off_kind == OFF_BLOCKED && now > t->off_ts) {
		e->off_blocked_ns += now - t->off_ts;
		/* Trezirea rulează frecvent pe CPU-ul altui proces, deci incrementăm atomic. */
		__sync_fetch_and_add(&t->blocked_ns, now - t->off_ts);
	} else if (t->off_kind == OFF_RUNNABLE) {
		return; /* Evităm resetarea unei așteptări deja începute. */
	}
	t->off_kind = OFF_RUNNABLE;
	t->runnable_ts = now;
	t->woken = 1;
	t->waker = 0;
	if (waker != tgid && is_target_tgid(waker)) {
		t->waker = waker;
		t->wake_migrations = t->migrations;
		e->cross_wakeups++;
	}
}

SEC("tp_btf/sched_wakeup")
int BPF_PROG(on_wakeup, struct task_struct *p)
{
	on_wakeup_common(p, false);
	return 0;
}

SEC("tp_btf/sched_wakeup_new")
int BPF_PROG(on_wakeup_new, struct task_struct *p)
{
	on_wakeup_common(p, true);
	return 0;
}

SEC("tp_btf/sched_migrate_task")
int BPF_PROG(on_migrate, struct task_struct *p, int dest_cpu)
{
	__u32 tgid = p->tgid, tid = p->pid;
	struct ext_stats *e;
	struct tstate *t;

	if (!is_target_tgid(tgid))
		return 0;
	e = get_ext(tgid);
	if (e)
		e->migrations++;
	t = bpf_map_lookup_elem(&threads, &tid);
	if (t)
		/* Migrarea poate fi declanșată de pe alt CPU, deci incrementăm atomic. */
		__sync_fetch_and_add(&t->migrations, 1);
	return 0;
}

/* Defecte de pagină și memorie rezidentă. */

SEC("fentry/handle_mm_fault")
int BPF_PROG(on_fault_enter, struct vm_area_struct *vma, unsigned long address)
{
	__u64 pid_tgid = bpf_get_current_pid_tgid();
	struct tstate *t;
	__u64 now;

	if (!is_target(pid_tgid))
		return 0;
	now = bpf_ktime_get_ns();
	t = get_tstate((__u32)pid_tgid, pid_tgid >> 32, true, now);
	/* La reîncercare păstrăm începutul primului acces. */
	if (t && (!t->fault_start || t->fault_addr != address)) {
		t->fault_start = now;
		t->fault_addr = address;
	}
	return 0;
}

SEC("fexit/handle_mm_fault")
int BPF_PROG(on_fault_exit, struct vm_area_struct *vma, unsigned long address,
	     unsigned int flags, struct pt_regs *regs, vm_fault_t ret)
{
	__u64 pid_tgid = bpf_get_current_pid_tgid();
	__u32 tid = (__u32)pid_tgid;
	struct ext_stats *e;
	struct tstate *t;
	__u64 now;

	if (!is_target(pid_tgid))
		return 0;
	/* Un defect de pagină reluat se numără o singură dată, la final. */
	if (ret & VM_FAULT_RETRY)
		return 0;
	e = get_ext(pid_tgid >> 32);
	if (!e)
		return 0;
	e->faults++;
	if ((ret & VM_FAULT_MAJOR) || (flags & FAULT_FLAG_TRIED))
		e->major_faults++;
	t = bpf_map_lookup_elem(&threads, &tid);
	if (t) {
		t->faults++;
		now = bpf_ktime_get_ns();
		if (t->fault_start && now > t->fault_start)
			hist_add(e->fault_log2, now - t->fault_start);
		t->fault_start = 0;
	}
	return 0;
}

/* Valorile globale RSS pot omite temporar actualizările locale ale unui CPU. */
static __always_inline void seed_rss(struct rss_val *r)
{
	struct task_struct *task = (struct task_struct *)bpf_get_current_task();
	struct mm_struct *mm = BPF_CORE_READ(task, mm);
	struct percpu_counter *c;
	__s64 pages;
	int i;

	__builtin_memset(r, 0, sizeof(*r));
	if (!mm)
		return;
	c = __builtin_preserve_access_index(&mm->rss_stat[0]);
	for (i = 0; i < RSS_MEMBERS; i++) {
		pages = BPF_CORE_READ(c + i, count);
		r->member[i] = pages > 0 ? pages * page_size : 0;
	}
}

SEC("tracepoint/kmem/rss_stat")
int on_rss_stat(struct trace_event_raw_rss_stat *ctx)
{
	__u32 tgid = bpf_get_current_pid_tgid() >> 32;
	struct rss_val *r, seed;
	int m = ctx->member;

	/* Acceptăm doar memoria procesului curent. */
	if (!ctx->curr || !is_target_tgid(tgid))
		return 0;
	if (m < 0 || m >= RSS_MEMBERS)
		return 0;
	r = bpf_map_lookup_elem(&rss, &tgid);
	if (!r) {
		seed_rss(&seed);
		bpf_map_update_elem(&rss, &tgid, &seed, BPF_NOEXIST);
		r = bpf_map_lookup_elem(&rss, &tgid);
		if (!r)
			return 0;
	}
	r->member[m] = ctx->size;
	__sync_fetch_and_or(&r->seen, 1ULL << m);
	return 0;
}

/* Latența unui mesaj, de la publicare până la procesare. */

/* În funcția map_set(map, symbol, price), pointerul symbol arată direct în interiorul
 * structurii PacketData. Avem două variante de structură în workload-uri:
 *   1) SHM / UNIX (layout normal):  [timestamp (16B)] [price (4B)] [symbol (7B)]
 *      => față de symbol, price este la -4 octeți și timestamp la -20 octeți.
 *   2) TCP (layout #pragma pack(1)): [symbol (7B)] [price (4B)] [timestamp (16B)]
 *      => față de symbol, price este la +7 octeți și timestamp la +11 octeți. */
#define LAYOUT_NATURAL_OFFSET (-20)
#define LAYOUT_NATURAL_PRICE_OFFSET (-4)
#define LAYOUT_PACKED_OFFSET 11
#define LAYOUT_PACKED_PRICE_OFFSET 7

/* Citește 4 octeți din memoria user-space a consumer-ului la adresa p și verifică
 * dacă valoarea de acolo coincide cu prețul primit în argumentul 3 al lui map_set(). */
static __always_inline bool match_price(const char *p, __u32 price)
{
	__u32 val = 0;

	return bpf_probe_read_user(&val, sizeof(val), p) == 0 && val == price;
}

/* Citește struct timespec {sec, nsec} de la adresa p din user-space și verifică
 * dacă este un timestamp monotonic valid din ultimele MAX_MSG_AGE_NS (300s). */
static __always_inline __u64 read_sent_ts(const char *p, __u64 now)
{
	struct { __s64 sec, nsec; } ts;
	__u64 sent;

	/* Dacă memoria de la p nu poate fi citită (adresă invalidă), întoarcem 0. */
	if (bpf_probe_read_user(&ts, sizeof(ts), p))
		return 0;
	/* Verificăm ca secundele și nanosecundele să fie în limite plauzibile. */
	if (ts.sec <= 0 || (__u64)ts.sec > now / NSEC_PER_SEC || ts.nsec < 0 || ts.nsec >= (__s64)NSEC_PER_SEC)
		return 0;
	/* Convertim {sec, nsec} în nanosecunde totale și verificăm să nu fie din viitor sau prea vechi. */
	sent = (__u64)ts.sec * NSEC_PER_SEC + (__u64)ts.nsec;
	if (sent > now || now - sent > MAX_MSG_AGE_NS)
		return 0;
	return sent;
}

SEC("uprobe")
int BPF_UPROBE(on_map_set, void *map, const char *symbol, unsigned int price)
{
	__u64 pid_tgid = bpf_get_current_pid_tgid();
	struct ext_stats *e;
	__u64 sent = 0, now;

	if (!is_target(pid_tgid))
		return 0;
	e = get_ext(pid_tgid >> 32);
	if (!e)
		return 0;
	now = bpf_ktime_get_ns();
	/* Identificăm mai întâi layout-ul sigur verificând unde se află valoarea price.
	 * Astfel evităm riscul ca la TCP (packed) adresa symbol - 20 să nimerească din întâmplare
	 * peste alt struct timespec de pe stivă (cum e rec_timestamp din io-intensive). */
	if (match_price(symbol + LAYOUT_NATURAL_PRICE_OFFSET, price))
		sent = read_sent_ts(symbol + LAYOUT_NATURAL_OFFSET, now);
	if (!sent && match_price(symbol + LAYOUT_PACKED_PRICE_OFFSET, price))
		sent = read_sent_ts(symbol + LAYOUT_PACKED_OFFSET, now);
	if (!sent) {
		/* Nu am găsit un timestamp valid în niciunul dintre cele două layout-uri. */
		e->msgs_invalid++;
		return 0;
	}
	e->msgs++;
	hist_add(e->e2e_log2, now - sent);
	if (stale_ns && now - sent > stale_ns)
		e->msgs_stale++;
	if (track_symbols || tracing) {
		struct symbol_key key = { .tgid = pid_tgid >> 32 };

		bpf_probe_read_user_str(key.name, sizeof(key.name), symbol);
		if (track_symbols)
			record_symbol(&key, now - sent);
		trace(TR_MESSAGE, key.tgid, (__u32)pid_tgid, 0, sent, now, price,
		      key.name);
	}
	struct tstate *t = get_tstate((__u32)pid_tgid, pid_tgid >> 32, true, now);

	if (t) {
		/* Doar socketurile au un moment recv observabil. */
		if (t->received >= sent && t->received <= now) {
			hist_add(e->published_recv, t->received - sent);
			hist_add(e->recv_to_map, now - t->received);
		}
		t->received = 0;
		t->mapped = 0;
		t->published = sent;
		t->map_start = now;
		t->map_runq = t->runq_ns;
		t->map_blocked = t->blocked_ns;
	}
	return 0;
}

/* Returul map_set încheie procesarea în memorie a mesajului. */
SEC("uretprobe")
int BPF_URETPROBE(on_map_return, int result)
{
	__u64 id = bpf_get_current_pid_tgid(), now = bpf_ktime_get_ns();
	__u32 tid = id;
	struct tstate *t = bpf_map_lookup_elem(&threads, &tid);
	struct ext_stats *e;

	if (!t || !t->map_start || !is_target(id))
		return 0;
	e = get_ext(id >> 32);
	if (e && result >= 0 && now >= t->map_start) {
		hist_add(e->map_time, now - t->map_start);
		t->mapped = now;
		e->map_runq_ns += t->runq_ns - t->map_runq;
		e->map_blocked_ns += t->blocked_ns - t->map_blocked;
	}
	t->map_start = 0;
	return 0;
}
