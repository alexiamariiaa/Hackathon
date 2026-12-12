# eBPF Market Data Observer: raport

Observerul se atașează la un proces după PID și scrie în fiecare secundă o linie JSON cu ce face procesul din punctul de vedere al kernelului. Partea obligatorie (TODO 1-6) dă statistica de syscall-uri cerută. Bonusul adaugă scheduling, memorie, I/O, alerte cu cauza explicată și latența end-to-end a fiecărui update de piață, citită direct din consumer cu un uprobe, fără nicio modificare a workload-urilor.

**Rezultatele actuale** sunt în [tabelul de verificare](results/verified/summary.md). [Raportul bonus](BONUS.md) explică noile sonde, testele și limitele lor. Secțiunile 3–5 de mai jos analizează capturile istorice din `results/*.json` și `results/experiments/`. Am recalculat mediile CPU și estimările de latență, păstrând capturile originale.

Mediu: VM Ubuntu 26.04, kernel 7.0.0-38-generic, 2 vCPU, libbpf 1.6.3, clang 21.

## Cuprins

1. [Partea obligatorie: TODO 1-6](#1-partea-obligatorie-todo-1-6)
2. [Modificări în run.sh](#2-modificări-în-runsh)
3. [Rezultate](#3-rezultate)
4. [Răspunsuri la întrebări](#4-răspunsuri-la-întrebări)
5. [Bonus](#5-bonus)
6. [Limitări cunoscute](#6-limitări-cunoscute)

## 1. Partea obligatorie: TODO 1-6

| TODO | Fișier | Implementare |
|---|---|---|
| 1 | `observer.bpf.c` | `duration_bucket()` compară durata în ns cu pragurile 10 us, 100 us, 1 ms, 10 ms și întoarce bucket-ul 0..4. |
| 2 | `observer.bpf.c` | Pe `sys_enter`, pentru thread-urile procesului țintă, salvează `bpf_ktime_get_ns()` în `syscall_start` cu cheia `pid_tgid`. Dacă update-ul eșuează (map plin), crește `start_failures`. |
| 3 | `observer.bpf.c` | Pe `sys_exit` caută timestamp-ul de intrare. Dacă lipsește (syscall început înainte de atașare), crește `unmatched_exits`. Altfel calculează durata, șterge intrarea, incrementează bucket-ul și `errors` dacă `ret < 0`. |
| 4 | `observer.bpf.c` | Pe `sched_process_exit` (rulează în contextul thread-ului care iese) șterge intrarea thread-ului din `syscall_start`, ca să nu rămână intrări orfane. |
| 5 | `main.c` | `stats_sub()` scade câmp cu câmp, simetric cu `stats_add()`. Cu el se calculează delta pe interval din totalurile cumulative. |
| 6 | `main.c` | `read_totals()` citește cheia 0 din `PERCPU_ARRAY` cu `bpf_map__lookup_elem()` într-un buffer cu o intrare per CPU posibil și le adună. |

Statisticile sunt per-CPU, deci programele BPF incrementează fără atomice: pe un CPU nu rulează două programe în același timp pe aceeași intrare. User space-ul adună valorile tuturor CPU-urilor.

Cu un singur PID și `--basic`, harta `stats` alimentează direct TODO 5 și 6. În modul extins, citim câmpurile obligatorii și histograma logaritmică din aceeași hartă per proces, `ext`. Astfel evităm decalajul dintre două citiri. Exemplu pentru câmpurile obligatorii

```json
{"timestamp":1797065893,"pid":30480,"syscall_count":142,"syscall_errors":2,"unmatched_exits":0,"start_failures":0,"syscall_duration_histogram":[132,7,2,1,0]}
```

`observer --basic PID` scrie doar câmpurile obligatorii.

## 2. Modificări în run.sh

Workload-urile nu au fost modificate. `run.sh` avea însă o problemă de măsurare: market-data trimite doar 100 de update-uri, iar consumerul termina în câteva milisecunde, înainte ca observerul (pornit cu `sudo`, care încarcă și verifică programele BPF) să se atașeze. Prima rulare a dat pentru toate variantele market-data un singur sample cu `syscall_count: 0`.

Soluția: procesul observat e pornit printr-un wrapper care își trimite `SIGSTOP` și apoi face `exec` (PID-ul rămâne același). `run.sh` așteaptă ca observerul să scrie `Watching PID`, adică programele sunt atașate, și abia apoi trimite `SIGCONT`. Așa fiecare proces e observat de la primul syscall.

Alte adăugiri, toate opționale, comportamentul implicit e cel din enunț:

* `TIMEOUT=<sec>` oprește workload-ul după un timp. E necesar pentru `cpu-intensive/shm`, vezi secțiunea 4.2.
* `OBSERVER_ARGS` transmite opțiuni observerului. `run_all.sh` folosește `-a 10000`, adică alerte pentru syscall-uri de peste 10 ms.
* `CPU_PRODUCER`, `CPU_CONSUMER` fac pinning cu `taskset`, folosit în experimente.
* `RESULT_SUFFIX` scrie în alt fișier de rezultate.

## 3. Rezultate

Valorile sunt însumate pe proces. CPU mediu se calculează împărțind timpul CPU cumulativ la durata totală a intervalelor. De exemplu, pentru CPU UNIX, 7,465 s din 14,807 s dau 50,4%. Media simplă a procentelor ar da 71%, deoarece intervalele au durate inegale. În capturile istorice, coloana de top însumează doar aparițiile în primele cinci poziții.

| rulare | syscalls | <10us | <100us | <1ms | <10ms | >=10ms | CPU % mediu | context switches (involuntare) | runnable ms | blocked ms | top syscalls |
|---|---|---|---|---|---|---|---|---|---|---|---|
| market-data shm consumer | 43 | 34 | 7 | 1 | 1 | 0 | 0 | 4 (2) | 1.0 | 12 | mmap 9, mprotect 3, munmap 2 |
| market-data unix consumer | 142 | 132 | 7 | 2 | 1 | 0 | 1 | 9 (6) | 0.5 | 8 | recvfrom 101, mmap 8 |
| market-data net consumer | 142 | 132 | 8 | 1 | 1 | 0 | 1 | 6 (4) | 1.6 | 11 | recvfrom 101, mmap 8 |
| market-data shm producer | 48 | 39 | 8 | 0 | 1 | 0 | 0 | 4 (2) | 0.3 | 0 | mmap 9, openat 4 |
| market-data unix producer | 152 | 135 | 15 | 0 | 1 | 1 | 1 | 107 (105) | 1.6 | 513 | sendto 100, mmap 8 |
| market-data net producer | 151 | 97 | 50 | 2 | 1 | 1 | 1 | 104 (101) | 2.2 | 511 | sendto 100, mmap 8 |
| cpu-intensive shm consumer | 35 | 26 | 8 | 0 | 1 | 0 | 92 | 278 (277) | 1779 | 991 | mmap 9, rt_sigaction 3 |
| cpu-intensive unix consumer | 51 | 30 | 18 | 1 | 1 | 1 | 50 | 46 (43) | 33 | 7301 | readv 10, mmap 8 |
| cpu-intensive net consumer | 10042 | 9610 | 398 | 15 | 17 | 2 | 83 | 180 (153) | 1084 | 28 | recvfrom 10001 |
| cpu-intensive shm producer | 36 | 25 | 10 | 0 | 1 | 0 | 78 | 61 (59) | 365 | 0 | mmap 9, mprotect 3 |
| cpu-intensive unix producer | 57 | 35 | 19 | 1 | 1 | 1 | 93 | 38 (35) | 10 | 515 | writev 10, mmap 8 |
| cpu-intensive net producer | 10046 | 9865 | 177 | 2 | 1 | 1 | 81 | 89 (86) | 150 | 512 | sendto 10000 |
| io-intensive shm consumer | 30747 | 1419 | 17620 | 1707 | 9908 | 93 | 22 | 14995 (1090) | 1174 | 55893 | futex 10636, write 10066, fsync 10001 |
| io-intensive unix consumer | 30110 | 5715 | 14290 | 103 | 9954 | 48 | 19 | 17377 (187) | 2095 | 48296 | write 10066, fsync 10001, recvfrom 10001 |
| io-intensive net consumer | 30112 | 8457 | 11593 | 60 | 9967 | 35 | 19 | 17437 (178) | 1430 | 47446 | write 10066, recvfrom 10003, fsync 10001 |
| io-intensive shm producer | 20771 | 10003 | 673 | 215 | 9799 | 81 | 1 | 10787 (60) | 1246 | 59852 | futex 20635, write 65 |
| io-intensive unix producer | 10140 | 9981 | 74 | 36 | 1 | 48 | 0 | 67 (17) | 33 | 58410 | sendto 10000 |
| io-intensive net producer | 10139 | 10095 | 42 | 0 | 1 | 1 | 1 | 8 (5) | 4 | 516 | sendto 10000 |

![syscalls](results/plots/syscalls.svg)

![histogram](results/plots/histogram.svg)

![offcpu](results/plots/offcpu.svg)

## 4. Răspunsuri la întrebări

### 4.1 Care mecanism IPC face cele mai multe syscall-uri? De ce?

Socket-urile (`unix-sock` și `net-sock`), iar `net-sock` e pe primul loc în ansamblu. Cauza: la socket fiecare mesaj trece prin kernel. Producerul face un `sendto` și consumerul un `recvfrom` pentru fiecare update, iar asta se vede direct în top syscalls: `sendto 100` și `recvfrom 101` la 100 de update-uri în market-data, plus un `recvfrom` care întoarce 0 la închidere.

* **market-data:** unix și net fac câte 142 de syscall-uri în consumer, iar shm doar 43. La shm toate cele 43 sunt de pornire (`mmap`, `mprotect`, `openat`...): datele propriu-zise nu trec deloc prin kernel.
* **cpu-intensive:** aici diferența e cea mai mare, 10042 de syscall-uri la net față de 51 la unix. Varianta unix trimite toate cele 10000 de valori cu `writev`/`readv` în loturi de până la 1024 de `iovec` (`IOV_BATCH_LIMIT`), deci 10 apeluri. Varianta net face câte un `send`/`recv` per valoare. Contează deci și cum folosește aplicația mecanismul, nu doar mecanismul: batching-ul reduce numărul de syscall-uri de 1000 de ori.
* **io-intensive:** toate variantele au aproximativ 3 syscall-uri per mesaj în consumer: `write` + `fsync` în log, plus transportul. La socket transportul e `recvfrom`. La shm e `futex`: consumerul face `fsync`, e lent, bufferul se umple și producerul doarme pe variabila de condiție. Consumerul trebuie apoi să-l trezească (`futex` wake), iar producerul face 20635 de `futex`. Aici shm ajunge să facă la fel de multe syscall-uri ca socket-urile, dar doar din cauza sincronizării, nu a datelor.

### 4.2 De ce se comportă diferit varianta shm față de cele cu socket?

La shm, datele se copiază prin memoria partajată mapată în ambele procese, fără niciun syscall. Kernelul intră în joc doar la sincronizare, și doar dacă e contention: `pthread_mutex` și `pthread_cond` sunt implementate cu futex, iar un lock fără contention se ia complet în user space (o instrucțiune atomică). De aici trei efecte vizibile în date:

1. **Numărul de syscall-uri nu depinde de volumul de date, ci de cât așteaptă procesele unul după altul.** market-data shm: 43 de syscall-uri, toate de pornire, pentru că producerul a pus toate cele 100 de update-uri în buffer (`BUFFER_LIMIT 100`) înainte să pornească consumerul. Consumerul nu a așteptat niciodată, deci nu a făcut niciun `futex`. io-intensive shm: consumerul e lent (`fsync`), bufferul se umple, și apar 10636 + 20635 de `futex`.
2. **Un consumer shm poate consuma CPU fără să facă syscall-uri.** În `cpu-intensive/shm` consumerul face polling: ia mutex-ul, verifică dacă e ceva nou, îl eliberează, totul în buclă. Observerul vede 92% CPU, 278 de comutări de context, dintre care 277 involuntare, dar doar 35 de syscall-uri în 34 de secunde. Doar statistica de syscall-uri ar spune că procesul nu face nimic. De aceea metricile de scheduling din bonus sunt necesare pentru shm.
3. **Sincronizarea e responsabilitatea aplicației și poate fi greșită.** În `cpu-intensive/shm` mutex-ul din memoria partajată e inițializat cu `pthread_mutex_init(&cb->mutex, NULL)`, fără `PTHREAD_PROCESS_SHARED`. glibc folosește atunci futex-uri private, care sunt identificate după spațiul de adrese al procesului, așa că un wake din consumer nu ajunge la producerul care doarme. La prima rulare producerul a rămas blocat peste 10 minute în `futex_wait` (`ps` arăta `futex_do_wait`), iar consumerul se învârtea la 100% CPU fără niciun syscall. Observerul a raportat exact asta: zero syscall-uri în consumer, iar o alertă `slow_syscall` pe producer cu verdictul `blocked in futex waiting for an event`. De aceea `run_all.sh` rulează această variantă cu `TIMEOUT=30`. Workload-ul nu a fost modificat.

La socket, kernelul face și transportul și sincronizarea: `recv` blochează când nu sunt date, `send` blochează când bufferul e plin. Fiecare mesaj costă cel puțin 2 syscall-uri, dar backpressure-ul e gestionat de kernel. Aici diferă și unix de net. În io-intensive, producerul unix stă blocat 58 s în `sendto` (47 de alerte `blocked in sendto`), pentru că bufferul socket-ului se umple și ține ritmul consumerului. Producerul net termină tot în sub o secundă: bufferele TCP pe loopback sunt mult mai mari, deci toate cele 10000 de mesaje intră în kernel deodată. Costul se vede în latența end-to-end (secțiunea 5.4): mesajele stau la coadă zeci de secunde.

### 4.3 Cum se schimbă histograma între cpu-intensive și io-intensive?

* **cpu-intensive:** puține syscall-uri, aproape toate scurte. Consumerii unix și shm fac 35-51 de syscall-uri în total, majoritatea sub 10 us. La net, 9610 din 10042 (96%) sunt sub 10 us. Timpul procesului se duce în user space (CPU 50–92%), nu în kernel. Syscall-urile lungi rare (bucket-ul de peste 10 ms) sunt așteptarea inițială după producer: la unix, un singur `readv` blocat aproximativ 7 s cât timp producerul calcula toate valorile (alertă `blocked in readv`).
* **io-intensive:** distribuție bimodală. Aproximativ o treime din syscall-uri (9908-9967 din 30k) sunt în bucket-ul 1-10 ms, iar 35-93 peste 10 ms: acelea sunt `fsync` (10001 apeluri, câte unul per mesaj, `SYNC_INTERVAL 1`). Restul sunt `write` în page cache și `recvfrom`, sub 100 us. CPU-ul scade la 19-22%, iar timpul blocat crește la 47-56 s: procesul doarme cât discul confirmă scrierea. Din cele 176 de alerte, 175 indică blocare. În [captura UNIX, linia 23](results/io-intensive-unix-consumer.json#L23), un `fsync` de 675,7 ms a inclus 668,8 ms de așteptare pentru CPU și doar 6,0 ms de blocare.

Pe scurt: la cpu-intensive histograma e concentrată în primul bucket și syscall-urile nu contează pentru performanță. La io-intensive apare un al doilea vârf în 1-10 ms, dat de `fsync`, care domină timpul total.

## 5. Bonus

Observerul extins rămâne un singur program C cu libbpf. Nu citește `/proc` pentru metrici: totul vine din eBPF. `/proc/PID/exe` e citit doar ca să afle calea executabilului pentru uprobe.

### 5.1 Opțiuni de linie de comandă

```
observer [options] PID [PID...]
  -i, --interval SEC   interval de eșantionare (implicit 1, acceptă fracții)
  -d, --duration SEC   oprește după SEC secunde
  -o, --output FILE    scrie JSON în FILE (implicit stdout)
  -l, --log FILE       log de diagnostic separat (implicit stderr)
  -a, --alert-us US    alertă cu cauza explicată pentru syscall-uri mai lente de US
  -f, --follow         urmărește și procesele copil (sched_process_fork)
  -t, --top N          câte syscall-uri în breakdown (implicit 5)
  --profile NAME       basic, sched, memory, app sau full
  --block              cereri de disc, grupate pe dispozitiv
  --stuck-ms MS        anunță un syscall care încă nu s-a terminat după MS (implicit 5000, 0 = oprit)
  --stale-us US        numără ca expirate mesajele mai vechi de US (implicit 1000, 0 = oprit)
  --adaptive N         alertă când un syscall durează de N ori mai mult decât de obicei (2-1000)
  --symbols            latența fiecărui simbol bursier, la final
  --probe-cost         timpul petrecut în fiecare program eBPF, la final
  --trace FILE         cronologie interactivă pentru ui.perfetto.dev
  -b, --basic          doar câmpurile cerute în enunț
  -L, --live           dashboard live în terminal (stderr)
  -U, --no-uprobe      fără uprobe-ul de latență end-to-end
  -s, --stop-on-exec   oprește ținta după exec() până se atașează uprobe-ul
  -v / -q              mai mult / deloc diagnostic
```

Cu mai multe PID-uri, ținta nu mai e o constantă `rodata`, ci un map `targets` (cel mult 256 de procese simultan), iar fiecare proces primește linia lui. Când îi iese ultimul thread, procesul e scos din map și locul se eliberează. Observerul se oprește singur după ultimul interval al ultimului proces țintă.

### 5.2 Metrici noi în fiecare sample

| câmp | sursă | ce înseamnă |
|---|---|---|
| `syscall_latency_us` {p50,p95,p99,p999} și `syscall_latency_histogram_us` | `sys_enter`/`sys_exit`, histogramă log2 cu 40 de bucket-uri | percentile estimate prin interpolare în clasă |
| `top_syscalls` | `sys_exit`, map `{tgid, nr}` | breakdown per syscall: count, errors, timp total și mediu; nume generate la build din `<sys/syscall.h>` |
| `read_bytes`, `write_bytes`, `*_operations`, `io_errors`, `io_latency_us` | `sys_exit` + map de clasificare `sc_class` | I/O prin read/recv/write/send (bytes din valoarea de retur), fsync numărat separat |
| `cpu_time_ms`, `cpu_percent` | `tp_btf/sched_switch` | timp pe CPU, plus felia curentă a thread-urilor care rulează în momentul eșantionării |
| `context_switches`, `voluntary_switches`, `involuntary_switches` | `sched_switch`, `prev_state` | involuntar = scos de pe CPU când era încă `TASK_RUNNING` (preempted) |
| `runnable_delay_ms`, `runnable_delay_histogram_us` | `sched_wakeup`, `sched_wakeup_new`, `sched_switch` | gata de rulare, dar fără CPU, după wakeup sau după preemption |
| `off_cpu_time_ms` = `off_cpu_blocked_ms` + `off_cpu_runnable_ms`, `off_cpu_histogram_us` | `sched_switch` + wakeup | timpul off-CPU, despărțit în blocked (așteaptă un eveniment) și runnable (așteaptă CPU) |
| `wakeup_latency_us` | wakeup -> switch-in | cât trece de la trezire (ex. date sosite pe IPC) până rulează efectiv |
| `cross_process_wakeups` | `sched_wakeup` | treziri venite de la alt proces observat (ex. producerul trezește consumerul) |
| `cpu_migrations` | `tp_btf/sched_migrate_task` | |
| `page_faults`, `minor_page_faults`, `major_page_faults`, `page_fault_latency_us` | `fentry`/`fexit` pe `handle_mm_fault` | aceleași reguli ca în kernel: un fault reluat (`VM_FAULT_RETRY`) se numără o singură dată; major = `VM_FAULT_MAJOR` sau fault reluat (`FAULT_FLAG_TRIED`) |
| `rss_bytes` | tracepoint `kmem/rss_stat` | file + anon + shmem; contoarele pornesc de la valoarea curentă din `mm->rss_stat`, apoi se actualizează la fiecare eveniment |
| `messages`, `messages_per_sec`, `messages_invalid`, `e2e_latency_us`, `e2e_latency_histogram_us` | uprobe pe `map_set()` din consumer | latența fiecărui update de piață, vezi 5.4 |

Evenimente individuale, ca linii separate cu `"event"`: `thread_start`, `thread_exit`, `process_start` (cu `-f`), `exec`, `slow_syscall`, `stuck_syscall`, iar la final `diagnosis`, `symbol_latency` și `probe_cost` (vezi 5.8). Sample-urile periodice au `"event":"sample"`.

### 5.3 Alerte cu cauza explicată (`-a US`)

Fiecare thread are în BPF contoare cumulative: timp blocat, timp runnable, preemptions, migrări, page faults, plus numele procesului care i-a luat CPU-ul la ultima preemption. La `sys_enter` se face un snapshot al lor. La `sys_exit`, dacă syscall-ul a durat peste prag, diferențele merg printr-un `BPF_MAP_TYPE_RINGBUF` în user space, care descompune durata în on-CPU, blocked și runnable și scrie un verdict.

Exemple reale din `results/`:

```json
{"event":"slow_syscall","pid":34383,"comm":"io-shm-consumer","syscall":"fsync","duration_us":12299.3,"blocked_us":10349.5,"runnable_us":11.7,"on_cpu_us":1938.1,"verdict":"blocked in fsync waiting for an event (I/O, lock or IPC peer)"}
{"event":"slow_syscall","syscall":"recvfrom","duration_us":997034.6,"verdict":"CPU contention: runnable but waiting for a CPU (0 preemption(s), last by kworker/1:2)"}
```

În al doilea exemplu, thread-ul a așteptat CPU timp de 980,9 ms din 997,0 ms. Numele `kworker/1:2` era rămas dintr-o preempție anterioară. Versiunea actuală omite numele când nu a existat o preempție în apel.

Printre alertele producătorilor se află 47 de apeluri `sendto` blocate la UNIX și 81 de apeluri `futex` blocate la SHM.

### 5.4 Latența end-to-end a update-urilor, fără modificarea workload-ului

`PacketData` conține deja timestamp-ul `CLOCK_MONOTONIC` pus de producer, iar consumatorul I/O calculează și el o latență înainte de map_set. Observerul atașează un uprobe pe `map_set(map, symbol, price)` din consumer: `symbol` e un pointer în pachetul primit, deci timestamp-ul e la un offset fix de el. Se citește cu `bpf_probe_read_user()` și se scade din `bpf_ktime_get_ns()`, care folosește același ceas. Există două layout-uri în cod: shm și unix au `timestamp` primul (offset -20), iar net folosește `#pragma pack(1)` cu `symbol` primul (offset +11). Programul îl încearcă pe primul și verifică dacă valoarea e un timestamp plauzibil (în ultimele 300 s), apoi îl încearcă pe al doilea.

Uprobe-ul trebuie atașat după `exec`, când executabilul e cel corect. Pentru asta, cu opțiunea `-s` (folosită de `run.sh`), pe `sched_process_exec` programul BPF oprește ținta cu `bpf_send_signal(SIGSTOP)` înainte de prima instrucțiune a noului program. User space-ul atașează uprobe-ul și trimite `SIGCONT`. În rulările noi verificăm separat numărul de mesaje valide și respinse.

| workload / IPC | mesaje | p50 | p99 |
|---|---|---|---|
| market-data shm | 100 | 805 ms | 1068 ms |
| market-data unix | 100 | 5.4 ms | 16.4 ms |
| market-data net | 100 | 6.2 ms | 16.5 ms |
| io-intensive shm | 10000 | 807 ms | 1071 ms |
| io-intensive unix | 10000 | 1.07 s | 2.14 s |
| io-intensive net | 9955 | 30 s | ≈59,4 s |

![e2e](results/plots/e2e_latency.svg)

Interpretare:

* Latența până la intrarea în `map_set` include transferul, timpul în coadă și lucrul consumatorului până în acel punct.
* În SHM, producătorul poate umple bufferul înainte de pornirea consumatorului. Scriptul introduce intenționat o pauză de 0,5 s.
* În captura TCP cu I/O, p99 cade în clasa 34,36–68,72 s, limitată la 60 s de filtrul vechi. Estimarea de 59,4 s presupune distribuție uniformă în partea admisă a clasei. Din captura veche nu se poate determina motivul exact pentru cele 45 de mesaje lipsă. Versiunea nouă acceptă 300 s și expune `messages_invalid`.

### 5.5 Experimente noi (`experiments.sh`)

Scenarii noi de test, fără modificarea binarelor: pinning cu `taskset`, plus un workload nou „cpu-hog” (bucle `while :; do :; done` fixate pe un CPU). `stress-ng` nu era instalat în VM, iar efectul e același.

Consumerul `unix` fixat pe CPU 1:

| scenariu | market-data: runnable ms | market-data: e2e p99 | cpu-intensive: CPU % | cpu-intensive: runnable ms |
|---|---|---|---|---|
| split (producer CPU 0, consumer CPU 1) | 0.7 | 16.4 ms | 42 | 85 |
| samecpu (amândoi pe CPU 1) | 2.2 | 16.4 ms | 44 | 856 |
| hogs (2 bucle pe CPU 1 lângă consumer) | 4900 | 1068 ms | 20 | 16576 |

![runq](results/plots/exp_runq.svg)

Cu două procese care consumă CPU pe același core, timpul runnable al consumerului cpu-intensive crește de aproape 200 de ori, de la 85 ms la 16.6 s, iar latența p99 a update-urilor crește de la 16 ms la 1 s. Alertele `slow_syscall` din scenariul hogs dau cauza corectă: `CPU contention`. În samecpu, producerul și consumerul nu se încurcă mult pentru că lucrează pe rând: producerul calculează, apoi consumerul.

### 5.6 Overhead-ul observerului față de strace

Workload de test: `dd if=/dev/zero of=/dev/null bs=1`, un syscall storm, cel mai rău caz pentru orice tracer de syscall-uri.

| | timp per syscall |
|---|---|
| fără observare | 481 ns |
| observer eBPF (toate probele) | 1601 ns |
| `strace -c` | 975925 ns |

![overhead](results/plots/overhead.svg)

În acest test cu `dd`, observarea a adăugat aproximativ 1,12 µs per apel nominal (+232,7%). Comparația cu `strace` folosește un lot mai mic și include costurile de pornire. Pentru aplicația de piață am măsurat separat costul fiecărui profil în [experimentul pe consumatorul UNIX](BONUS.md).

### 5.7 Grafice și dashboard

* `python3 scripts/plot.py results > results/summary.md` generează graficele istorice și tabelul centralizat. E doar Python standard, fără matplotlib.
* `observer --live PID` afișează în terminal un tabel actualizat la fiecare interval (CPU%, p50/p99, context switches, runnable, blocked, mesaje, e2e p99) și ultimele 5 alerte.

### 5.8 Concluzii automate și cronologie

Fiecare funcție răspunde unei întrebări la care contoarele nu răspundeau. Testele sunt în `scripts/check.py --live`.

| funcție | problema | cum se măsoară |
|---|---|---|
| `stuck_syscall` (mereu pornit) | un syscall apare în statistici abia la ieșire, deci producătorul blocat definitiv în `futex` (4.2) era invizibil | la fiecare interval căutăm apelurile care au încă intrare în `syscall_start` și depășesc `--stuck-ms`; fiecare apel se anunță o singură dată |
| `diagnosis` (mereu pornit) | sute de linii JSON, dar nicio concluzie | la final împărțim timpul firelor în CPU, blocat și coadă, apoi alegem limita dominantă după apelul care a consumat cel mai mult timp |
| `messages_stale` (mereu pornit) | un preț aplicat prea târziu nu mai e util | uprobe-ul compară vârsta mesajului cu `--stale-us` |
| `--symbols` | media ascunde simbolurile actualizate cel mai târziu | map `{tgid, simbol}` cu număr, sumă, maxim și mesaje expirate |
| `--adaptive N` | un prag fix nu se potrivește și pentru `recvfrom`, și pentru `fsync` | medie mobilă (pondere 1/16) per proces și tip de apel; alerta cere minimum 32 de apeluri anterioare și 50 µs |
| `--probe-cost` | overhead-ul total nu arată care sondă costă | `bpf_enable_stats(BPF_STATS_RUN_TIME)`, apoi `run_cnt` și `run_time_ns` pentru fiecare program |
| `--trace FILE` | ordinea evenimentelor se pierde în contoare | segmente trimise printr-un ring buffer separat de 4 MB, scrise în format Chrome Trace |

Câmpul `bottleneck` din diagnostic poate fi `stuck_syscall`, `cpu_contention` (peste 25% din timp la coadă), `disk_sync`, `input`, `output`, `lock`, `sleep`, `child`, `io`, `cpu` sau `mixed`.

Cronologia se deschide la [ui.perfetto.dev](https://ui.perfetto.dev) cu „Open trace file”. Fiecare fir are o bandă cu starea lui (rulează, blocat, așteaptă CPU) și una cu apelurile de sistem. Latența mesajelor apare ca grafic.

Funcțiile oprite sunt constante `rodata`, deci verificatorul elimină ramurile lor la încărcare.

## 6. Limitări cunoscute

* `diagnosis` folosește reguli simple. Arată unde s-a dus timpul, nu demonstrează cauza. `max_speedup_batch10` este o estimare optimistă: presupune că un `fsync` pentru 10 mesaje costă cât unul pentru un mesaj.
* `stuck_syscall` nu vede apelurile începute înainte de atașare. Un `accept` sau `recvfrom` care așteaptă normal apare și el, dacă depășește pragul.
* `--probe-cost` măsoară corpul programelor, nu și intrarea în sondă, care contează mai ales la uprobe. `on_switch` rulează la comutările întregii mașini. Cronometrarea adaugă ea însăși cost, deci nu o folosim la capturile finale.
* `--trace` scrie câte un segment pentru fiecare apel și comutare. La sute de mii de apeluri pe secundă fișierul devine foarte mare, iar segmentele pierdute sunt numărate în `trace_dropped_total`.
* `cpu-intensive/shm` poate rămâne blocat la nesfârșit din cauza mutex-ului fără `PTHREAD_PROCESS_SHARED` (4.2). Rezultatele lui acoperă 30 s, impuse de `TIMEOUT`.
* `rss_bytes` vine din tracepoint-ul `rss_stat`, deci se actualizează doar când kernelul schimbă contorul. Până la prima schimbare de după atașare valoarea e `null`. Valoarea de pornire ignoră partea per-CPU a contoarelor, deci poate fi ușor diferită până când kernelul raportează contorul respectiv.
* `cpu_time_ms` include felia curentă a thread-urilor care rulează (citită din map-ul `threads`), deci un proces care nu e scos niciodată de pe CPU tot apare corect.
* Lista `slowest_calls` reține cel mult opt apeluri individuale pe interval. `top_syscalls` ordonează tipurile după durata totală.
* Uprobe-ul de latență presupune layout-ul `PacketData` din workload-uri și funcția `map_set()` în binar. Dacă nu o găsește, câmpurile `messages` rămân 0, iar restul observerului merge normal.
* Oprirea la `exec` (`-s`) folosește `SIGSTOP`/`SIGCONT` și e dezactivată implicit, pentru că modifică procesul observat. Observerul retrimite `SIGCONT` timp de 500 ms după exec. La ieșire detașează întâi programul care oprește procesele, apoi procesează evenimentele rămase și reia țintele. Dacă observerul e omorât cu `SIGKILL` exact în acel interval, ținta trebuie reluată manual cu `kill -CONT`.
* Percentilele sunt estimări. Câmpul `p99_range_us` indică limitele clasei care conține p99. Ultima clasă de log2 este saturată.
* `recvmmsg` și `sendmmsg` întorc numărul de mesaje, nu de bytes: se numără ca operații, fără bytes.
* Fișierele istorice din `results/*.json` au fost generate înainte de corectarea numărării page fault-urilor și a timpului CPU la ieșirea thread-urilor, deci `page_faults` poate fi prea mare, iar `cpu_time_ms` din ultimul sample puțin prea mic. Rulați din nou `./run_all.sh` și `./experiments.sh` pentru valori actualizate.
