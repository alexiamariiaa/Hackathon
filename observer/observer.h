/* Tipuri comune pentru eBPF și aplicația C. */
#ifndef OBSERVER_H
#define OBSERVER_H

/* <10us, <100us, <1ms, <10ms, >=10ms */
#define SYSCALL_HIST_BUCKETS 5
#define MAX_MSG_AGE_NS 300000000000ULL

struct syscall_stats {
	/* Apeluri încheiate, grupate după durată. */
	__u64 duration_hist[SYSCALL_HIST_BUCKETS];
	/* Rezultate negative. */
	__u64 errors;
	/* Ieșiri fără intrare observată. */
	__u64 unmatched_exits;
	/* Intrări pentru care salvarea timpului a eșuat. */
	__u64 start_failures;
};

/* ------------------------------------------------------------------ */
/* Metrici suplimentare per proces. */
/* ------------------------------------------------------------------ */

/* Clasa b acoperă de regulă [2^b, 2^(b+1)) nanosecunde. */
#define LOG2_BUCKETS 40

/* Ultima poziție este rezervată numerelor necunoscute. */
#define MAX_SYSCALL_NR 512

/* Limita de procese observate simultan. */
#define MAX_TARGETS 256

#define COMM_LEN 16

/* Tipul operației determină interpretarea valorii de retur. */
enum sc_class {
	SC_OTHER = 0,
	SC_READ = 1,  /* Returul reprezintă octeții citiți. */
	SC_WRITE = 2, /* Returul reprezintă octeții scriși. */
	SC_SYNC = 3,  /* fsync, fdatasync */
	SC_READ_MSGS = 4,  /* recvmmsg întoarce numărul mesajelor. */
	SC_WRITE_MSGS = 5, /* sendmmsg întoarce numărul mesajelor. */
	SC_RECV = 6, /* Ultima citire de socket marchează recepția mesajului. */
};

/* Fiecare CPU are o copie cumulativă. Diferențele se calculează în main.c. */
struct ext_stats {
	/* Aceleași câmpuri de bază pentru fiecare PID. */
	__u64 sc_hist[SYSCALL_HIST_BUCKETS];
	__u64 sc_errors;
	__u64 sc_unmatched;
	__u64 sc_start_failures, probe_returns;
	__u64 sc_log2[LOG2_BUCKETS];

	/* Transferuri și sincronizări văzute la ieșirea din syscall. */
	__u64 read_bytes;
	__u64 write_bytes;
	__u64 read_ops;
	__u64 write_ops;
	__u64 sync_ops;
	__u64 io_errors;
	__u64 io_log2[LOG2_BUCKETS];

	/* Planificare. */
	__u64 cpu_ns;		/* Feliile de CPU deja încheiate. */
	__u64 voluntary_switches;   /* Firul s-a blocat. */
	__u64 involuntary_switches; /* Firul era încă pregătit. */
	__u64 migrations;
	__u64 runq_ns;		/* Gata de rulare, în așteptarea unui CPU. */
	__u64 runq_log2[LOG2_BUCKETS];
	__u64 off_blocked_ns;	/* În așteptarea unui eveniment. */
	__u64 off_log2[LOG2_BUCKETS];	/* Perioade complete în afara CPU. */
	__u64 wakeup_log2[LOG2_BUCKETS];/* De la trezire până la rulare. */
	__u64 cross_wakeups;	/* Treziri produse de alte procese urmărite. */

	/* Memorie. */
	__u64 faults;
	__u64 major_faults;
	__u64 fault_log2[LOG2_BUCKETS];

	/* Latența mesajelor măsurată cu uprobe. */
	__u64 msgs;
	__u64 msgs_invalid;
	__u64 msgs_stale;	/* Prețuri aplicate după pragul --stale-us. */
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
	__u64 usual_ns;	/* Durata obișnuită: medie mobilă, cu ponderea 1/16 pentru apelul nou. */
};

/* Pragul adaptiv cere un minim de apeluri și ignoră duratele neglijabile. */
#define ADAPT_MIN_CALLS 32
#define ADAPT_MIN_NS 50000ULL

/* Latența pe simbol bursier. Simbolul are cel mult 6 caractere și terminatorul. */
#define SYMBOL_LEN 8
#define MAX_SYMBOLS 4096
struct symbol_key {
	__u32 tgid;
	char name[SYMBOL_LEN];
};

struct symbol_val {
	__u64 count, total_ns, max_ns, stale;
};

/* Segmente pentru cronologia interactivă (--trace). */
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
	__u32 nr; /* Numărul apelului sau CPU-ul, după tip. */
	__u64 ts, dur;
	__s64 ret;
	char name[SYMBOL_LEN];
};

/* Păstrăm cele mai lente apeluri pe fiecare CPU, apoi unim listele. */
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

/* Un descriptor se poate refolosi pentru alt fișier. Identitatea vine din inode. */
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

/* Starea se păstrează separat pentru fiecare fir. */
struct tstate {
	__u32 tgid;
	__u8 on_cpu;
	__u8 off_kind; /* OFF_* */
	__u8 woken;    /* A intrat în coadă după o trezire. */
	__u8 pad;
	__u64 on_ts;	   /* Ultima intrare pe CPU. */
	__u64 off_ts;	   /* Ultima ieșire de pe CPU. */
	__u64 runnable_ts; /* Momentul intrării în coadă. */

	/* Contoare cumulative ale firului curent. */
	__u64 blocked_ns;
	__u64 runq_ns;
	__u32 preemptions;
	__u32 migrations;
	__u32 faults;
	__u32 voluntary;
	char culprit[COMM_LEN]; /* Numele firului programat după ultima preempție. */

	/* Valorile inițiale ale apelului curent. */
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

/* Contoare RSS în octeți pentru fișiere, memorie anonimă, swap și SHM. */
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

/* Evenimente trimise prin ring buffer. */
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
	__u32 stopped; /* Proces oprit efectiv de sondă la exec. */
	__u32 adaptive; /* Alertă dată de pragul adaptiv, nu de cel fix. */
	__u32 pad;
	__u64 usual_ns;
	char comm[COMM_LEN];
	char culprit[COMM_LEN];
};

#endif /* OBSERVER_H */
