# Observator eBPF pentru fluxuri de date de piață

Am urmărit separat producătorul și consumatorul pentru cele nouă combinații de aplicație și transport. [Tabelul complet](results/summary.md) și cele 18 fișiere JSON din [results](results/) provin din aceeași serie de rulări. [Raportul bonus](BONUS.md) detaliază testele, măsurarea simultană a celor două procese și costul fiecărui profil.

**Rezultatul principal** este că numărul de apeluri depinde atât de mecanismul IPC, cât și de modul în care aplicația grupează datele și sincronizează procesele. Pentru aceleași 10.000 de valori, consumatorul CPU face 10 apeluri `readv` pe UNIX și 10.001 apeluri `recvfrom` pe TCP. În aplicația I/O, toate cele trei variante fac 10.001 apeluri `fsync`.

## 1. Partea obligatorie

Observerul este scris în C cu libbpf. Programele eBPF colectează metricile în kernel. Calea `/proc/PID/exe` identifică executabilul pentru atașarea sondelor la `map_set`. Nu citim metrici din `/proc`.

| TODO | Implementare |
|---|---|
| 1 | `duration_bucket` în [observer.bpf.c](observer/observer.bpf.c) compară durata în nanosecunde cu pragurile de 10 µs, 100 µs, 1 ms și 10 ms. Egalitatea trece în clasa următoare. |
| 2 | La `sys_enter`, `save_start` salvează timpul monoton în `syscall_start` sub cheia formată din PID și TID. Contorul `start_failures` semnalează erorile de inserare. |
| 3 | La `sys_exit`, absența intrării crește `unmatched_exits`. Pentru o pereche validă ștergem cheia, incrementăm clasa duratei și numărăm rezultatele negative în `syscall_errors`. |
| 4 | `sched_process_exit` șterge cheia firului chiar dacă apelul nu se mai întoarce. La `exec` dintr-un fir secundar transferăm intrarea la noul TID. |
| 5 | `stats_sub` în [main.c](observer/main.c) scade fiecare contor al citirii precedente din totalul curent. Astfel evităm resetarea contoarelor pe care kernelul continuă să le actualizeze. |
| 6 | `read_totals` citește cheia 0 din `stats`, o hartă `PERCPU_ARRAY`, apoi adună valorile tuturor CPU-urilor posibile prin `stats_add`. |

Pentru un singur PID, `--basic` folosește direct harta `stats` și scrie exact șapte câmpuri. În modul extins, citim contoarele obligatorii și histograma logaritmică din aceeași hartă per proces, `ext`. Mai jos sunt câmpurile obligatorii din [captura UNIX de piață](results/market-data-unix-consumer.json).

```json
{"timestamp":1797076931,"pid":87162,"syscall_count":142,"syscall_errors":2,"unmatched_exits":0,"start_failures":0,"syscall_duration_histogram":[133,6,2,1,0]}
```

## 2. Metoda de măsurare

Am folosit VM-ul cursului cu Ubuntu 26.04.1, kernel 7.0.0-38-generic, BTF, 2 vCPU, clang 21.1.8 și libbpf 1.6.3. Am păstrat sursele tuturor aplicațiilor furnizate.

```bash
export PATH="$HOME/.local/bin:$PATH"
bazel build //...
./run_all.sh
python3 -B scripts/check.py --matrix results
./experiments.sh
python3 -B scripts/plot.py results > results/summary.md
```

Aplicația de piață poate termina cele 100 de actualizări înainte ca observerul să încarce sondele. [run.sh](run.sh) pornește ținta într-un shell care își trimite `SIGSTOP`. Prin `exec`, shell-ul și eventualul `taskset` păstrează PID-ul. Scriptul așteaptă mesajul `Watching PID` înainte de `SIGCONT`. Cu `-s`, sonda de la `exec` mai oprește o dată procesul pentru atașarea la noul executabil. Captura include apelul `execve`, inițializarea și eventualele apeluri ale shell-ului după reluare.

La observarea consumatorului, producătorul pornește cu cel puțin 0,5 s înaintea lui. La observarea producătorului, acesta așteaptă pornirea consumatorului. Cele două coloane de mai jos provin din execuții separate. Pentru măsurarea în aceeași execuție am folosit opțiunea `both` descrisă în [BONUS.md](BONUS.md).

## 3. Rezultate

[Validatorul](scripts/check.py) a verificat 564 de intervale, 152.778 de apeluri, 518 alerte la cel puțin 10 ms și 30.300 de mesaje valide. În fiecare fișier, suma claselor și suma pe tipuri de apel coincid cu numărul de apeluri. Nu au apărut intrări ratate, ieșiri fără pereche, mesaje respinse sau erori raportate în `observer_health`.

| Aplicație | IPC | Apeluri C | Apeluri P | CPU C (%) | CPU P (%) | Blocat C (ms) | Blocat P (ms) |
| --- | --- | --- | --- | --- | --- | --- | --- |
| market-data | shm | 43 | 48 | 1,4 | 0,5 | 13,2 | 1,7 |
| market-data | unix | 142 | 152 | 1,7 | 0,7 | 12,3 | 517,6 |
| market-data | net | 142 | 151 | 1,6 | 0,6 | 17,1 | 510,7 |
| cpu-intensive | shm | 43 | 43 | 98,0 | 97,2 | 3,3 | 0,1 |
| cpu-intensive | unix | 51 | 57 | 51,0 | 81,3 | 8.270,6 | 513,2 |
| cpu-intensive | net | 10.042 | 10.046 | 85,3 | 66,4 | 3,3 | 512,6 |
| io-intensive | shm | 30.716 | 20.601 | 24,1 | 0,7 | 54.139,5 | 66.929,0 |
| io-intensive | unix | 30.110 | 10.140 | 22,7 | 0,1 | 54.990,8 | 68.311,8 |
| io-intensive | net | 30.112 | 10.139 | 22,1 | 4,0 | 53.092,0 | 511,9 |

CPU mediu se calculează din timpul CPU cumulat și suma duratelor intervalelor. De exemplu, pentru consumatorul CPU pe UNIX, 9,174 s din 18,003 s dau 51,0%. La procesele foarte scurte, media include timpul rămas până la prima eșantionare.

**Varianta CPU pe SHM are de calculat de aproximativ 8 ori mai mult.** Ea folosește 50.000 de valori și 5.000 de secvențe Collatz pe valoare, față de 10.000 și 3.000 la socket. Comparăm deci numărul și tipul apelurilor, nu durata totală. Aceeași variantă se oprește uneori cu o eroare glibc, explicată la 4.2. [run_all.sh](run_all.sh) reia doar acest caz, iar capturile din tabel sunt rulări încheiate normal.

![Numărul de apeluri pentru fiecare consumator](results/plots/syscalls.svg)

## 4. Răspunsuri la întrebări

### 4.1 Care mecanism IPC face cele mai multe apeluri de sistem?

**Piață.** Cele două variante cu socket sunt la egalitate în consumator, cu 142 de apeluri fiecare, față de 43 la SHM. Și producătorii sunt foarte apropiați, cu 152 pe UNIX și 151 pe TCP. Fiecare producător pe socket a făcut 100 de apeluri `sendto`. Cei doi consumatori au făcut câte 101 apeluri `recvfrom`, inclusiv citirea de la închiderea conexiunii.

**CPU.** TCP are cele mai multe apeluri, 10.042 în consumator și 10.046 în producător. Varianta UNIX folosește `writev` și `readv` pentru loturi de până la 1.024 de valori. Un lot final mai mic duce totalul la zece apeluri de transfer în fiecare sens. Producătorul UNIX calculează toate valorile înainte de primul lot, astfel că primul `readv` petrece 8,270 s blocat. Pe SHM, fiecare proces face 43 de apeluri, aproape toate la pornire și la ieșire.

**I/O.** SHM are cele mai multe apeluri în această serie. Consumatorul SHM a executat 10.605 apeluri `futex`, iar producătorul 20.465. Pe socket, consumatorul adaugă aproximativ o recepție per mesaj la scriere și sincronizare. Pe SHM, costul suplimentar apare la coordonarea celor două procese.

### 4.2 De ce se comportă diferit memoria partajată?

Procesele accesează aceleași pagini mapate. În aplicația de piață, bufferul de 100 de elemente poate primi toate actualizările înainte să pornească cititorul. În captura consumatorului nu apare niciun `futex`. La I/O, fiecare `fsync` întârzie eliberarea următorului loc în buffer. Producătorul așteaptă pe variabila de condiție când bufferul se umple, iar consumatorul îl trezește.

În aplicația CPU, ambele procese SHM rămân pe procesor, cu 98,0% și 97,2% dintr-un CPU și aproape numai comutări involuntare (451 din 452 la consumator). [Consumatorul](cpu-intensive/shm/consumer.c) nu așteaptă pe o condiție, ci ia și eliberează mutexul până când apar date. Numărul mic de apeluri nu înseamnă deci un cost mic. Așteptarea s-a mutat din kernel în consum de CPU.

**Absența completă a apelurilor `futex` ascunde un defect al aplicației furnizate.** În [producătorul CPU pe SHM](cpu-intensive/shm/producer.c), `pthread_mutex_init(&cb->mutex, NULL)` creează un mutex privat procesului, deși el se află într-o zonă partajată. Pentru un mutex privat dintr-un proces cu un singur fir, glibc poate evita operațiile atomice, astfel că ambele procese pot intra în secțiunea critică. În două din cele nouă rulări duse până la capăt, unul dintre procese s-a oprit înainte de final. Când am păstrat mesajul de eroare, acesta a fost:

```text
Fatal glibc error: pthread_mutex_lock.c:88 (___pthread_mutex_lock): assertion failed: mutex->__data.__owner == 0
```

Corectura ar fi atributul `PTHREAD_PROCESS_SHARED`, ca în aplicația I/O. Am lăsat sursa neschimbată, conform cerinței.

La socket, coada din kernel permite producătorului și consumatorului să avanseze în ritmuri diferite. În aplicația I/O, producătorul UNIX a avut 47 de apeluri `sendto` de cel puțin 10 ms și 68,31 s de blocare cumulată. Pe TCP a avut doar 0,51 s, aproape totul în `accept`, pentru că toate cele 10.000 de mesaje au încăput în bufferele conexiunii. Producătorul TCP termină în circa o secundă, iar consumatorul mai lucrează 70 s. Coada acumulată se vede și în latența mesajelor de la secțiunea 5.

![Timp pe CPU, timp gata de rulare și timp blocat](results/plots/offcpu.svg)

### 4.3 Cum se schimbă histograma între calcul și I/O?

Pentru consumatorul CPU pe TCP, 9.862 din 10.042 de apeluri (98,2%) durează sub 10 µs. Unul singur depășește 10 ms. Acel `recvfrom` a durat 877,9 ms, din care 876,5 ms în așteptarea procesorului, nu a datelor. La UNIX, singurul apel din ultima clasă este `readv`-ul care așteaptă primul lot, blocat aproape toată durata. Histograma le pune în aceeași clasă, iar alertele arată cauze opuse. [Graficul CPU](results/plots/cpu_intensive_cpu.svg) arată și perioadele în care calculele continuă fără apeluri noi.

În schimb, fiecare consumator I/O scrie 10.000 de actualizări, sincronizează jurnalul după fiecare și mai face o sincronizare la sfârșit. Între 9.882 și 9.914 apeluri per consumator se află în clasa 1–10 ms. Toate cele 322 de alerte ale celor trei consumatori sunt pentru `fsync`. Consumatorii au petrecut între 53,1 și 55,0 s blocați. Gruparea apelurilor în jurul câtorva milisecunde reflectă așteptarea sincronizărilor.

![Distribuția duratelor pe cele cinci clase](results/plots/histogram.svg)

## 5. Metrici suplimentare și experimente

### 5.1 Latența mesajelor

Producătorul scrie timpul `CLOCK_MONOTONIC` în `PacketData`. La intrarea în `map_set`, uprobe-ul verifică prețul primit ca argument și citește timpul din pachet cu `bpf_probe_read_user`. Față de adresa simbolului, prețul și timpul se află la −4 și −20 octeți în structura naturală, respectiv +7 și +11 în cea împachetată. Respingem timpii din viitor sau mai vechi de 300 s. Diferența până la `bpf_ktime_get_ns()` include transferul, timpul în coadă și lucrul făcut de consumator până la intrarea în funcție.

| Aplicație | IPC | Mesaje | p50 estimat | p99 estimat |
| --- | --- | --- | --- | --- |
| market-data | shm | 100 | 1,611 s | 2,137 s |
| market-data | unix | 100 | 5,94 ms | 16,49 ms |
| market-data | net | 100 | 5,63 ms | 16,44 ms |
| io-intensive | shm | 10.000 | 808,05 ms | 1,084 s |
| io-intensive | unix | 10.000 | 1,296 s | 2,138 s |
| io-intensive | net | 10.000 | 35,301 s | 108,806 s |

Percentilele sunt estimate prin interpolare uniformă după însumarea histogramelor logaritmice. La SHM, mesajele de piață pot aștepta inclusiv pornirea consumatorului și atașarea sondelor. Pe TCP, aplicația I/O acumulează o coadă lungă. Pentru p99, clasa este 68,72–137,44 s. Estimarea din tabel depășește chiar durata rulării, deci intervalul este mai informativ decât ultima cifră a estimării.

![Latența dintre publicare și intrarea în map_set](results/plots/e2e_latency.svg)

### 5.2 Alerte individuale și planificare

La `sys_enter` salvăm contoarele firului dacă există un prag de alertă. La `sys_exit` trimitem prin ring buffer diferențele de timp blocat, timp gata de rulare, preempții, migrări și defecte de pagină. Verdictul indică componenta dominantă. Exemplul de mai jos conține câmpuri din [captura CPU pe UNIX](results/cpu-intensive-unix-consumer.json).

```json
{"pid":89583,"syscall":"readv","ret":4096,"duration_us":8269706.1,"blocked_us":8269633.0,"runnable_us":16.6,"on_cpu_us":56.5,"migrations":0}
```

Pentru această citire, doar 16,6 µs s-au scurs în așteptarea procesorului după trezire. Aproape toată durata de 8,270 s a fost petrecută în așteptarea datelor.

[experiments.sh](experiments.sh) fixează consumatorul UNIX pe CPU 1. În ultimul scenariu adaugă două bucle de calcul pe același CPU. Fiecare celulă provine dintr-o singură rulare a scenariului.

| Scenariu | Piață, așteptare CPU (ms) | Piață, p99 | Calcul, CPU (%) | Calcul, așteptare CPU (ms) |
| --- | --- | --- | --- | --- |
| Producător pe CPU 0 | 0,8 | 16,52 ms | 46,4 | 51,0 |
| Ambele procese pe CPU 1 | 2,6 | 16,57 ms | 49,5 | 87,2 |
| Producător pe CPU 0 și două bucle pe CPU 1 | 4.984,4 | 1,068 s | 20,7 | 18.674,9 |

Concurența pentru procesor se vede clar în ultimul rând. Consumatorul de calcul așteaptă 18,7 s la rând, deși are nevoie de aproape același timp CPU ca în celelalte scenarii (8,0 s față de 8,4 s). La aplicația de piață, p99 crește de la circa 16,5 ms la peste o secundă, fără ca programul sau mecanismul IPC să se schimbe. Plasarea ambelor procese pe același CPU contează puțin, pentru că producătorul UNIX calculează înainte de a trimite.

![Întârzierea până la planificarea pe CPU](results/plots/exp_runq.svg)

### 5.3 Costul observării

Am folosit `dd if=/dev/zero of=/dev/null bs=1` pentru a genera câte o citire și o scriere per octet. Raportăm mediana a trei rulări, împărțită la numărul nominal de apeluri. [Datele experimentului](results/experiments/overhead.json) includ și duratele brute mediane.

| Configurație | Apeluri nominale | Mediană (s) | ns/apel |
| --- | --- | --- | --- |
| Fără observare | 800.000 | 0,400 | 500 |
| Observer eBPF | 800.000 | 1,746 | 2.182 |
| `strace -c` | 40.000 | 21,875 | 546.875 |

În acest test, observerul complet a adăugat 1.682 ns per apel (336,5%). Este cazul cel mai nefavorabil, pentru că un apel de un octet nu face aproape nimic altceva. Cel mai activ proces din temă face circa 10.000 de apeluri într-o secundă, unde același cost ar însemna în jur de 17 ms. `strace -c` oprește procesul la fiecare apel și a avut un timp per apel de aproximativ 251 de ori mai mare decât observerul. Pentru el am folosit un lot mai mic, iar costul pornirii intră în timp. Valorile depind de încărcarea VM-ului. [Experimentul pe aplicația de piață](BONUS.md) separă opt configurații.

![Costul pe apel în testul dd](results/plots/overhead.svg)

### 5.4 Utilizare și limite

* `observer --basic PID` scrie cele șapte câmpuri obligatorii. `-i` stabilește intervalul, `-d` durata, `-o` ieșirea JSON și `-l` jurnalul. `-v` și `-q` controlează diagnosticele.
* `observer -f -a 10000 --live PID` urmărește descendenții, raportează apelurile de cel puțin 10 ms și afișează pe stderr un tabel cu CPU, întârzieri, mesaje și ultimele alerte. Se pot indica și mai multe PID-uri explicit, până la 256 simultan.
* `--profile` acceptă `basic`, `sched`, `memory`, `app` și `full`. `-U` dezactivează sondele pe funcția aplicației. `--block` măsoară dispozitivele întregului sistem. [BONUS.md](BONUS.md) explică etapele mesajelor, resursele, graful trezirilor, memoria și verificările de integritate.
* Oprirea la `exec` prin `-s` este opțională. Observerul retrimite `SIGCONT` timp de până la 500 ms și detașează sonda de oprire înainte de închidere. Dacă primește `SIGKILL` exact cât ținta este oprită, poate fi necesar `kill -CONT PID`.
* Hărțile sunt citite succesiv. Un eveniment de la granița intervalului poate apărea în citiri diferite. Comparăm totalurile pe întreaga execuție. Pentru perioadele de planificare deschise, citim întâi timpul deja acumulat și apoi starea firelor, astfel încât o perioadă încheiată între cele două citiri să nu fie adăugată de două ori.
