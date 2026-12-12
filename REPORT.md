# eBPF Market Data Observer: raport

Observerul se atașează la un proces după PID și scrie în fiecare secundă o linie JSON cu ce face procesul, văzut din kernel. Nu modifică workload-urile.

| Ce am aflat | Dovada |
|---|---|
| Socketurile fac cele mai multe syscall-uri, pentru că fiecare mesaj trece prin kernel | 10.042 la TCP față de 35 la SHM, în `cpu-intensive` |
| În `io-intensive` limita este discul, nu CPU-ul | 97% din timpul consumerului UNIX este în `fsync` |
| La TCP mesajele stau la coadă, nu în aplicație | 33 s în coadă, circa 0,1 ms de la recepție până la `map_set` |
| Un consumer SHM poate ocupa CPU-ul fără să pară activ | 71% CPU cu doar 35 de syscall-uri în 14 s |

**Mediu:** VM Ubuntu 26.04, kernel 7.0.0-38, 2 vCPU. Unde am măsurat pe alt calculator, scrie explicit.
**Date predate:** [`artifacts/`](artifacts/README.md). Niciun script nu scrie acolo; rulările noi ajung în `results/`.

**Cuprins:** [1. Cum funcționează](#1-cum-funcționează) · [2. TODO 1–6](#2-partea-obligatorie-todo-16) · [3. Rezultate](#3-rezultate) · [4. Răspunsuri](#4-răspunsuri-la-întrebări) · [5. Bonus](#5-bonus) · [6. Procesul de lucru](#6-procesul-de-lucru) · [7. LLM](#7-cum-am-folosit-un-llm) · [8. Rulare](#8-compilare-și-rulare) · [9. Limitări](#9-limitări-cunoscute)

## 1. Cum funcționează

```mermaid
flowchart LR
    W["Workload<br/>producer / consumer"] -->|"syscall, comutare,<br/>page fault, map_set"| S["Sonde eBPF<br/>observer.bpf.c"]
    S -->|"contoare cumulative"| M["Hărți BPF<br/>per-CPU"]
    S -->|"alerte, evenimente rare"| R["Ring buffer"]
    M -->|"o dată pe secundă:<br/>sumă, apoi diferență"| U["main.c"]
    R -->|"imediat"| U
    U --> J["JSON, câte o linie<br/>pe interval"]
```

**De ce pornim ținta oprită.** `market-data` se termină în câteva milisecunde, înainte ca observerul să se atașeze: prima rulare a raportat 0 syscall-uri. `run.sh` pornește procesul cu `SIGSTOP`, așteaptă mesajul `Watching PID`, apoi îi dă drumul.

## 2. Partea obligatorie: TODO 1–6

| TODO | Unde | Ce face |
|:-:|---|---|
| 1 | `duration_bucket()` | pune durata în una din cele 5 clase |
| 2 | `on_sys_enter()` | salvează ora intrării, cu cheia `pid_tgid`; la hartă plină crește `start_failures` |
| 3 | `on_sys_exit()` | durată = acum − ora intrării; actualizează clasa și `errors`; fără pereche crește `unmatched_exits` |
| 4 | `on_thread_exit()` | șterge intrarea firului care se termină |
| 5 | `stats_sub()` | diferența față de citirea precedentă |
| 6 | `read_totals()` | adună valorile tuturor CPU-urilor |

```json
{"timestamp":1797065893,"pid":30480,"syscall_count":142,"syscall_errors":2,"unmatched_exits":0,"start_failures":0,"syscall_duration_histogram":[132,7,2,1,0]}
```

`--basic` scrie doar aceste câmpuri și folosește exact lanțul de mai sus. În modul extins, aceleași câmpuri vin din harta `ext`, separat pentru fiecare proces.

## 3. Rezultate

![Apeluri de sistem pe mecanism](artifacts/charts/syscalls.svg)

![Durata apelurilor](artifacts/charts/durations.svg)

![Unde se duce timpul](artifacts/charts/time_split.svg)

<details>
<summary><b>Tabelul complet, 18 rulări</b></summary>

| Rulare | Apeluri | <10 µs | <100 µs | <1 ms | <10 ms | ≥10 ms | CPU % | Comutări (involuntare) | La coadă, ms | Blocat, ms |
|---|--:|--:|--:|--:|--:|--:|--:|--:|--:|--:|
| market-data shm consumer | 43 | 30 | 12 | 0 | 1 | 0 | 2 | 3 (2) | 0 | 17 |
| market-data unix consumer | 142 | 129 | 9 | 2 | 2 | 0 | 2 | 3 (1) | 1 | 14 |
| market-data net consumer | 142 | 129 | 10 | 3 | 0 | 0 | 2 | 5 (3) | 0 | 10 |
| market-data shm producer | 48 | 43 | 4 | 0 | 1 | 0 | 0 | 1 (0) | 0 | 0 |
| market-data unix producer | 152 | 119 | 31 | 0 | 1 | 1 | 1 | 43 (41) | 1 | 515 |
| market-data net producer | 151 | 63 | 84 | 1 | 2 | 1 | 1 | 79 (77) | 12 | 505 |
| cpu-intensive shm consumer | 35 | 30 | 4 | 0 | 0 | 1 | 71 | 68 (67) | 2245 | 0 |
| cpu-intensive unix consumer | 51 | 30 | 19 | 0 | 1 | 1 | 49 | 38 (37) | 45 | 7685 |
| cpu-intensive net consumer | 10042 | 9703 | 308 | 18 | 13 | 0 | 91 | 162 (135) | 79 | 27 |
| cpu-intensive shm producer | 36 | 28 | 7 | 0 | 1 | 0 | 94 | 76 (76) | 309 | 0 |
| cpu-intensive unix producer | 57 | 35 | 18 | 2 | 1 | 1 | 90 | 30 (27) | 222 | 522 |
| cpu-intensive net producer | 10046 | 9843 | 196 | 5 | 1 | 1 | 82 | 38 (37) | 275 | 518 |
| io-intensive shm consumer | 31314 | 2273 | 16981 | 2052 | 9850 | 158 | 22 | 17225 (2459) | 1693 | 51436 |
| io-intensive unix consumer | 30110 | 5131 | 14838 | 139 | 9834 | 168 | 19 | 17799 (355) | 1647 | 50022 |
| io-intensive net consumer | 30112 | 6885 | 13073 | 151 | 9814 | 189 | 19 | 17567 (319) | 1550 | 50510 |
| io-intensive shm producer | 20712 | 9989 | 612 | 224 | 9717 | 170 | 1 | 10784 (101) | 1296 | 63571 |
| io-intensive unix producer | 10140 | 9947 | 94 | 42 | 9 | 48 | 0 | 83 (33) | 45 | 64221 |
| io-intensive net producer | 10139 | 10092 | 38 | 7 | 1 | 1 | 4 | 4 (2) | 1 | 512 |

`cpu-intensive` SHM a fost limitat la 12 s, vezi 4.2. Mai multe coloane: [summary.md](artifacts/verified/summary.md).

</details>

## 4. Răspunsuri la întrebări

### 4.1 Care mecanism IPC face cele mai multe syscall-uri? De ce?

**Socketurile, în frunte cu TCP.** Fiecare mesaj cere un `sendto` și un `recvfrom`.

| Workload | Consumer SHM / UNIX / TCP | Explicația |
|---|--:|---|
| market-data | 43 / 142 / 142 | 100 de mesaje = 100 de `recvfrom` în plus; la SHM rămân doar apelurile de pornire |
| cpu-intensive | 35 / 51 / 10.042 | UNIX trimite 10.000 de valori în 10 loturi `writev`; TCP face un apel per valoare |
| io-intensive | 31.314 / 30.110 / 30.112 | circa 3 apeluri per mesaj: `write`, `fsync` și transportul |

Contează și cum e folosit mecanismul: gruparea în loturi reduce apelurile de transport de 1000 de ori. La `io-intensive`, SHM ajunge la nivelul socketurilor doar din cauza sincronizării (11.203 apeluri `futex` în consumer).

### 4.2 De ce se comportă diferit varianta SHM?

| | SHM | Socket |
|---|---|---|
| Datele trec prin kernel? | nu | da, la fiecare mesaj |
| Când apar syscall-uri? | doar când un proces îl așteaptă pe celălalt (`futex`) | mereu |
| Cine face sincronizarea? | aplicația | kernelul |
| Cum arată o așteptare? | `futex` blocat sau buclă activă, invizibilă în syscall-uri | `recv` / `send` blocat |

**Sincronizarea poate fi greșită.** În `cpu-intensive/shm`, mutexul din memoria partajată nu are `PTHREAD_PROCESS_SHARED`, deci trezirea trimisă de un proces nu ajunge la celălalt. La prima rulare, producerul a rămas blocat peste 10 minute în `futex`. De aceea varianta are timp limitat.

**UNIX și TCP diferă prin buffer.** La UNIX bufferul se umple și producerul este ținut pe loc: 47 de alerte `blocked in sendto`. La TCP toate cele 10.000 de mesaje încap în kernel, deci producerul termină într-o secundă, iar mesajele așteaptă la coadă:

![Vechimea mesajelor](artifacts/charts/queue.svg)

### 4.3 Cum se schimbă histograma între cpu-intensive și io-intensive?

| | cpu-intensive | io-intensive |
|---|---|---|
| Forma | un vârf, sub 10 µs (97% la TCP) | două vârfuri: sub 100 µs și 1–10 ms |
| Al doilea vârf | nu există | `fsync`, o dată per mesaj: 31–33% din apeluri |
| CPU în consumer | 49–91% | 19–22% |
| Ce limitează | calculul | discul: 94–97% din timp este în `fsync` |

Singurul apel lung la `cpu-intensive` UNIX este un `readv` de 7,7 s: consumerul așteaptă până când producerul calculează primul lot.

## 5. Bonus

| # | Extensie | Cum se măsoară | Pornire |
|:-:|---|---|---|
| 1 | Percentile p50–p99.9 | histogramă cu 40 de clase, puteri ale lui 2 | implicit |
| 2 | Statistici pe tip de syscall, cele mai lente 8 apeluri | hărți pe `{proces, syscall}`; liste pe CPU | implicit |
| 3 | CPU, blocat, la coadă, comutări, migrări | `sched_switch`, `sched_wakeup`, `sched_migrate_task` | implicit |
| 4 | Page fault-uri și RSS | `handle_mm_fault`, `rss_stat` | implicit |
| 5 | I/O pe fișier, socket, pipe | descriptor + inode, la intrarea în apel | implicit |
| 6 | Latența și etapele mesajelor | uprobe și uretprobe pe `map_set` | implicit |
| 7 | Prețuri expirate | vârsta mesajului peste `--stale-us` | implicit, 1 ms |
| 8 | Apeluri blocate | apeluri încă deschise peste `--stuck-ms` | implicit, 5 s |
| 9 | Diagnostic final | reguli peste totaluri | implicit |
| 10 | Alerte cu explicație | diferențe între începutul și sfârșitul apelului | `-a US`, `--adaptive N` |
| 11 | Latență pe simbol bursier | hartă pe `{proces, simbol}` | `--symbols` |
| 12 | Mai multe procese, copii, graful trezirilor | `sched_process_fork`, `sched_wakeup` | mai multe PID-uri, `-f` |
| 13 | Latența discului | `block_rq_issue` / `block_rq_complete` | `--block` |
| 14 | Costul fiecărei sonde | `bpf_enable_stats` | `--probe-cost` |
| 15 | Cronologie interactivă | segmente pentru [ui.perfetto.dev](https://ui.perfetto.dev) | `--trace FILE` |

<details>
<summary><b>Toate opțiunile</b></summary>

| Opțiune | Efect |
|---|---|
| `-i SEC`, `-d SEC` | intervalul (implicit 1) și durata totală |
| `-o FILE`, `-l FILE` | fișierul JSON și jurnalul de diagnostic |
| `-f`, `-t N` | urmărește copiii; câte tipuri de apeluri afișează |
| `--profile NAME` | `basic`, `sched`, `memory`, `app`, `full` |
| `-b`, `-U` | doar câmpurile obligatorii; fără uprobe |
| `-s` | oprește ținta după `exec` până se montează uprobe-ul |
| `-L`, `-v`, `-q` | tablou live; mai mult sau deloc diagnostic |

</details>

### 5.1 Latența mesajelor

Pachetul conține ora trimiterii. Uprobe-ul o citește pornind de la argumentul `symbol` și recunoaște formatul după poziția prețului.

```mermaid
sequenceDiagram
    participant P as Producer
    participant K as Kernel / memorie partajată
    participant C as Consumer
    P->>K: mesaj + ora trimiterii
    Note over K: așteaptă la coadă
    K->>C: recv
    C->>C: map_set (uprobe: latența)
    C->>K: write + fsync
    K->>C: confirmat pe disc
```

| Etapă, `io-intensive` | SHM | UNIX | TCP |
|---|--:|--:|--:|
| trimis → primit | nu are `recv` | 1,14 s | **33,3 s** |
| primit → `map_set` | – | 98 µs | 99 µs |
| `map_set` | 10 µs | 8 µs | 8 µs |
| `map_set` → `fsync` | 36 µs | 28 µs | 29 µs |
| `fsync` | 6,4 ms | 6,3 ms | 6,4 ms |

Media medianelor pe secundă, ponderată cu numărul de mesaje. **Aplicația procesează repede; mesajele așteaptă pentru că fiecare `fsync` ține 6 ms.**

| Latența până la `map_set` | SHM | UNIX | TCP |
|---|--:|--:|--:|
| market-data, p50 / p99 | 1,61 / 2,14 s | 6,6 / 16,5 ms | 7,4 / 16,6 ms |
| io-intensive, p50 / p99 | 0,81 / 1,62 s | 1,11 / 2,14 s | 32,4 / 68,0 s |

La `market-data` SHM, valoarea include pauza de 0,5 s din script și atașarea: producerul umple bufferul înainte să pornească consumerul.

### 5.2 Alerte cu explicație

La intrarea în apel salvăm contoarele firului, iar la ieșire le comparăm. Două `fsync` din aceeași rulare, cu cauze diferite:

| Durată | Blocat | La coadă | Pe CPU | Verdict |
|--:|--:|--:|--:|---|
| 10,4 ms | **9,3 ms** | 0,2 ms | 1,0 ms | `blocked in fsync waiting for an event` |
| 73,7 ms | 6,0 ms | **66,9 ms** | 0,7 ms | `CPU contention: runnable after wakeup` |

Seria verificată conține 740 de alerte peste 10 ms. `--adaptive N` înlocuiește pragul fix: alertează când apelul depășește de N ori media lui obișnuită.

### 5.3 Plasarea pe procesor

![Plasarea pe procesor](artifacts/charts/placement.svg)

Două bucle infinite pe același CPU măresc așteptarea la coadă de aproape 200 de ori, de la 85 ms la 16,6 s, iar latența p99 de la 16 ms la circa 1 s. Fără intruși, pe același CPU, așteptarea crește de 10 ori, dar rămâne sub o secundă, iar latența nu se schimbă. Datele: [experiments](artifacts/initial/experiments).

### 5.4 Concluzii automate

| Eveniment | Exemplu real, pe un calculator cu 12 CPU-uri |
|---|---|
| `diagnosis`, producer UNIX | `input`: 100% din timp în `accept`, deci așteaptă consumerul |
| `diagnosis`, consumer `cpu-intensive` | `cpu`: pe procesor 100% din timp |
| `symbol_latency` | cele mai lente: TSLA 275,8 µs, GOOGL 275,3 µs; diferențe mici, deci niciun simbol nu e defavorizat |
| `stuck_syscall` | testul cu un `read` blocat 1,2 s: o singură alertă, la depășirea pragului de 0,4 s |

`stuck_syscall` acoperă o lipsă reală: un syscall apare în statistici abia la ieșire, deci blocajul din 4.2 nu se vedea cât timp dura, iar noi l-am confirmat cu `ps`.

[Alte exemple, cu evenimentele complete](artifacts/bonus/insight-examples.json) · [o cronologie gata de deschis în Perfetto](artifacts/bonus/market-data-unix-consumer-trace.json)

### 5.5 Cronologie, treziri, disc și resurse

![Cronologia consumerului TCP](artifacts/verified/io-intensive-net-consumer-51173-timeline.svg)

![Graful trezirilor](artifacts/bonus/wakes-graph.svg)

| Măsurătoare, consumer TCP `io-intensive` | Valoare |
|---|--:|
| Octeți primiți pe socket | 270.000 = 10.000 × 27 |
| Cereri finalizate de disc, pe toată mașina | 50.456 |
| Cel mai lent `fsync` din primul interval | 9,75 ms |

### 5.6 Cât costă observarea

| `dd`, în VM | Timp pe syscall |
|---|--:|
| fără observer, 800.000 de apeluri | 481 ns |
| observer complet, 800.000 de apeluri | 1.601 ns |
| `strace -c`, 40.000 de apeluri | 975.925 ns |

![Costul extensiilor](artifacts/charts/extensions_cost.svg)

Aceeași configurație variază cu circa 30 ns între rulări, deci doar `--trace` se distinge clar. Valorile vin de pe alt calculator decât tabelul de mai sus.

![Costul pe profil](artifacts/charts/profiles.svg)

Saltul de la 8 la 30 ms include montarea uprobe-ului, făcută o singură dată, dar vizibilă la un program atât de scurt.

![Costul sondelor](artifacts/charts/probe_cost.svg)

## 6. Procesul de lucru

### 6.1 Decizii

| Întrebare | Alegere | Motiv |
|---|---|---|
| Apelul trece de pe un CPU pe altul? | cheie `pid_tgid` | urmează firul, nu CPU-ul |
| Cum numărăm ieftin? | contoare per-CPU | fără atomice; suma se face în user space |
| Percentile fără fiecare apel? | histogramă logaritmică | memorie fixă; precizia pierdută apare în `p99_range_us` |
| Ce trimitem individual? | doar alerte și evenimente rare | un eveniment per apel ar fi prea scump |
| Latență fără modificarea aplicației? | uprobe pe `map_set` | pachetul conține ora trimiterii |

### 6.2 Ce a mers prost

Am folosit programe mici cu rezultat cunoscut dinainte, nu doar workload-urile.

| Problemă | Înainte | După | Soluția |
|---|--:|--:|---|
| `market-data` se termina înaintea atașării | 0 apeluri | 142 | țintă pornită oprită |
| Ținta rămânea înghețată după `exec` | 10 din 10 rulări | 0 din 10 | `SIGCONT` repetat, oprire opțională |
| Page fault-uri duble (real: 8.192) | 16.388 | 8.196 | un fault reluat se numără o dată |
| Apeluri în plus la TCP, create de uretprobe | 242 | 142 | numărate separat, în `probe_returns` |
| Timp în afara CPU peste 100% din interval | 1604% | 201% | totalurile se citesc înaintea stării firelor; **nerezolvat complet** |
| `run.sh` urmărea procesul greșit | se oprea mereu | 11 din 11 combinații | `exec` în funcția de pornire |

### 6.3 Verificare

| Seria verificată | |
|---|--:|
| Capturi / eșantioane | 18 / 405 |
| Syscall-uri | 153.472 |
| Mesaje valide / respinse | 30.300 / 0 |
| Alerte = apeluri de cel puțin 10 ms | 740 = 740 |
| Intrări ratate sau ieșiri fără pereche | 0 |

`scripts/check.py` verifică automat aceste relații.

## 7. Cum am folosit un LLM

> **DE COMPLETAT înainte de predare:** paragrafele marcate mai jos trebuie scrise de noi. Restul descrie sesiunea de lucru a lui Ștefan.

Am folosit Claude Code (Claude Opus), care citește repo-ul, modifică fișiere și rulează comenzi.

| Etapă | Ce am cerut | Cine a scris codul |
|---|---|---|
| Înțelegere | explicații pentru exemplul `counter`, TODO-uri și fiecare câmp din `tstate` | – |
| Verificare | căutarea greșelilor în observerul existent; de aici vin majoritatea rândurilor din 6.2 | testele: LLM |
| Corecturi | repararea problemelor găsite | LLM |
| Alegerea extensiilor | cât costă, ce se poate scoate, ce idei nu sunt în enunț | – |
| Extensiile 7, 8, 9, 11, 14, 15 și `--adaptive` | implementare, teste, documentație | LLM |
| Raport | structură, grafice și text pe baza măsurătorilor | LLM |

**Cum am gândit.** Am cerut explicații pas cu pas, nu doar cod. După fiecare set de schimbări am cerut o verificare separată, iar înainte de extensii am întrebat cât costă.

> **DE COMPLETAT (Ștefan):** confirmă sau rescrie paragraful de mai sus, dedus din ordinea cererilor. Adaugă ce sugestii ai respins sau schimbat și ce parte din cod poți explica fără ajutor.

> **DE COMPLETAT (Alexia):** dacă și cum ai folosit un LLM pentru implementarea inițială, celelalte extensii și testele din VM.

| Unde a greșit LLM-ul | Ce a arătat realitatea |
|---|---|
| a estimat că `--trace` pierde evenimente la `dd` | nicio pierdere măsurată |
| a spus că două câmpuri din `tstate` sunt nefolosite | era valabil doar pentru versiunea veche |
| diagnosticul scris de el | neclar la programe de câteva milisecunde |
| extensiile au ajuns în repo înainte de testele cu `sudo` | testele au trecut, dar ordinea corectă era inversă |

## 8. Compilare și rulare

| Comandă | Ce face |
|---|---|
| `./run_all.sh` | compilează și rulează toate cele 18 combinații |
| `./run.sh market-data unix consumer` | compilează și rulează una singură |
| `./experiments.sh` | scenariile din 5.3 și comparația cu `strace` |
| `python3 -B scripts/check.py --matrix artifacts/verified` | verifică datele predate |
| `python3 -B scripts/check.py --live --output results/live` | teste de regresie, cer `sudo` |
| `python3 -B scripts/report_charts.py` | redesenează graficele raportului în `results/charts` |

`run.sh` acceptă variabilele `TIMEOUT`, `OBSERVER_ARGS`, `CPU_PRODUCER`, `CPU_CONSUMER` și `RESULT_SUFFIX`:

```bash
OBSERVER_ARGS="--symbols --trace results/io.trace" RESULT_SUFFIX=-demo TIMEOUT=60 ./run.sh io-intensive unix consumer
```

## 9. Limitări cunoscute

| Ce | Limita |
|---|---|
| Capturile predate | sunt făcute înaintea extensiilor 7–9, 11, 14 și 15, deci nu conțin câmpurile lor |
| Graful trezirilor | pierde majoritatea trezirilor între CPU-uri diferite: 1 din circa 50 pe 12 CPU-uri, toate pe același CPU. Testul `follow` pică din acest motiv pe un astfel de calculator |
| Percentile | estimări în interiorul clasei; `p99_range_us` dă limitele |
| `diagnosis` | reguli simple: arată unde s-a dus timpul, nu dovedește cauza; neclar la programe foarte scurte |
| `stuck_syscall` | nu vede apelurile începute înainte de atașare |
| Latența mesajelor | depinde de formatul `PacketData` și de funcția `map_set` |
| `rss_bytes` | `null` până la prima schimbare de după atașare |
| `-s` | dacă observerul primește `SIGKILL` exact în timpul opririi, ținta trebuie reluată cu `kill -CONT` |
| `--probe-cost` | nu include intrarea în sondă; cronometrarea adaugă ea însăși cost |
| `--trace` | fișier foarte mare la sute de mii de apeluri pe secundă |
| `--block` | numără cererile întregii mașini, nu doar ale țintei |
