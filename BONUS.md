# Observatorul eBPF · verificare și extensii

Am pornit de la `main`, commitul `336f08a`. Am păstrat [capturile vechi](results/summary.md) pentru comparație și am rulat separat [cele 18 combinații](results/verified/summary.md). Sursele producătorilor și consumatorilor au rămas neschimbate.

## Rezultatele verificării

Cele 405 eșantioane conțin 153.472 de apeluri și 30.300 de mesaje valide. Cele 740 de alerte coincid cu numărul de apeluri de cel puțin 10 ms. În fiecare captură, suma pe tipuri coincide cu totalul apelurilor. Nu am găsit intrări ratate, ieșiri fără pereche sau intervale în care timpul off-CPU să depășească durata cu mai mult de 1 ms. Aceste teste verifică funcționarea pe datele temei și nu certifică securitatea pentru orice proces.

## Ce s-a reparat

| Probleme din prima evaluare | Stare după pull și testare |
|---|---|
| 01, 05, 10 · oprire și lifecycle | Commitul primit dezactivează oprirea implicită, rezervă evenimentul înaintea semnalului, eliberează țintele terminate și contabilizează ultima felie CPU. Un SIGKILL în timpul opririi cu `-s` rămâne un risc. |
| 02 · percentile | Commitul primit exportă respingerile și admite 300 s. Am limitat interpolarea la domeniul valid și am adăugat `p99_range_us`. Estimarea presupune distribuție uniformă în clasă. |
| 03, 04 · timp și CPU | Adunăm porțiunea încă deschisă din fiecare stare înainte de scăderea eșantionului precedent. Graficul folosește secundele reale. Media CPU folosește timpul cumulat. |
| 06, 15, 17 · oprire și erori | Așteptarea se termină la primul termen. Semnalele și durata pot produce un ultim eșantion `partial`. Erorile de citire și scriere sunt semnalate la ieșire. |
| 07, 08, 09 · consistență | Commitul primit numără eșecurile per proces. În modul extins, câmpurile de bază și histograma provin din aceeași citire. Modul simplu pe un PID folosește doar trei sonde și cele șapte câmpuri obligatorii. |
| 11, 12, 14 · RSS, loturi și opțiuni | Commitul primit inițializează RSS, validează argumentele și separă operațiile pe loturi. `rss_complete` indică dacă am observat actualizări pentru toate cele trei componente rezidente. |
| 13, 16 · top și resurse | Comparatorul întoarce zero la egalitate. Exportăm separat tipurile de apeluri, invocările individuale și operațiile pe resursă. |
| 18–20 · scripturi | Un JSON invalid produce eroare cu fișier și linie. Pornirea are termen limită. `run.sh` așteaptă închiderea observerului, iar `run_all.sh` propagă eșecurile. |

Am mai eliminat atribuirea unei preempții vechi unui apel nou, am verificat că jurnalul și ieșirea nu indică același fișier și am separat retururile introduse de instrumentare. În primul test TCP apăreau 242 de apeluri. După separare au rămas 142 de apeluri ale aplicației și 100 de retururi de sondă pe kernelul din VM.

## Ce măsoară cele opt extensii

### 1. Etapele procesării mesajelor

La intrarea în `map_set` citim momentul publicării din pachet. La retur măsurăm durata funcției. Pentru socketuri memorăm ultimul `recv` reușit. Pentru consumatorul I/O asociem prima sincronizare de după actualizare cu mesajul curent pe același fir.

În [captura TCP cu I/O](results/verified/io-intensive-net-consumer.json) apar câte 10.000 de observații pentru `publish_to_recv_us`, `recv_to_map_us`, `map_set_us`, `map_to_sync_start_us`, `sync_us` și `publish_to_sync_us`. Apelul final suplimentar de sincronizare explică totalul de 10.001 apeluri. În SHM nu există un punct `recv`, astfel că primele două distribuții rămân goale. Asocierea presupune procesare secvențială și o sincronizare per mesaj. Durata funcției include costul sondelor.

### 2. Calitatea măsurării

`observer_health` conține contoare cumulative globale pentru pierderi de evenimente, erori de hartă, copii neurmăriți, opriri nereușite și citiri eșuate. Indicatorii pentru memorie, disc și cele două sonde de aplicație arată ce a fost disponibil. În primul interval TCP cu I/O, `ringbuf_dropped_total` și `map_failures_total` sunt zero. `messages_invalid` este separat, per PID și interval.

### 3. Cele mai lente invocări

Pentru fiecare CPU, două liste alternează între intervalul activ și cel citit. În user space reunim listele și păstrăm maximum opt invocări, implicit cinci. Prima intrare din captura TCP cu I/O este un `fsync` de 9.752,338 µs. `top_syscalls` ordonează tipurile după durata totală, iar `syscall_counts` păstrează numerele complete. Mai multe hărți citite consecutiv pot surprinde un apel de o parte sau alta a graniței de interval.

### 4. Graful trezirilor

Memorăm PID-ul curent la trezire și încheiem așteptarea la intrarea pe CPU. Testul folosește două pipe-uri și procese înrudite. Cele două direcții au 24 și 26 de treziri finalizate. Numărăm migrările dintre trezire și programare. Procesul curent la trezire este un indiciu contextual, mai ales când evenimentul vine dintr-o întrerupere.

![Trezirile din testul cu două pipe-uri](results/bonus/wakes-graph.svg)

### 5. Cereri de disc

Opțiunea `--block` corelează `block_rq_issue` cu `block_rq_complete` prin identitatea cererii. Păstrăm prima emitere și așteptăm ultima finalizare parțială. În timpul consumatorului TCP cu I/O, dispozitivul 8:0 a finalizat 50.456 de cereri. Sunt incluse operațiile întregii mașini. Un `fsync` nu corespunde obligatoriu unei singure cereri.

### 6. I/O pe resurse

Combinăm PID-ul, descriptorul, tipul, dispozitivul și inode-ul de la intrare cu rezultatul de la ieșire. Socketul TCP a primit 270.000 de octeți pentru 10.000 de mesaje a câte 27 de octeți. În prima secundă, fișierul de jurnal de pe descriptorul 4 a avut 144 de scrieri și 143 de sincronizări. Pentru apelurile pe loturi, `sendmmsg` și `recvmmsg` contribuie doar cu operații.

### 7. Cronologia procesului

Fiecare bară are lățimea proporțională cu durata reală a intervalului. Panourile folosesc scări verticale independente. În captura TCP cu I/O, latența crește pe măsură ce consumatorul prelucrează coada. Treptele vizibile în p99 reflectă și clasele logaritmice.

![Cronologia consumatorului TCP](results/verified/io-intensive-net-consumer-51173-timeline.svg)

### 8. Costul pe profil

Am măsurat de cinci ori fiecare configurație pentru același consumator UNIX de 100 de mesaje. Ordinea profilurilor este amestecată la fiecare repetare. Timpul monoton începe la eliberarea consumatorului și se oprește la semnalizarea PID-ului prin pidfd. Încărcarea observerului este în afara măsurătorii. Oprirea la exec și atașarea sondelor sunt incluse la ultimele trei profiluri.

| Configurație | Mediană în ms |
|---|---:|
| Fără observare | 7,712 |
| Apeluri de bază | 5,970 |
| Cu planificare | 7,105 |
| Cu memorie | 6,776 |
| Cu I/O și top, fără uprobe | 7,766 |
| Cu sonde de aplicație | 30,484 |
| Cu alerte la 100 µs | 32,635 |
| Cu alerte și disc | 37,290 |

[Toate cele 40 de măsurători](results/bonus/profiles.json) arată variații mari în VM. Timpii sub martor nu demonstrează o accelerare. În testul scurt, oprirea la exec și măsurarea mesajelor au un cost vizibil. Rezultatele nu izolează costul unei singure instrucțiuni sau al unei singure sonde.

## Extensii adăugate după capturi

Apeluri blocate, diagnostic final, prețuri expirate, latență pe simbol, prag adaptiv, costul fiecărei sonde și cronologie interactivă. Sunt descrise în [raport, secțiunea 5.8](REPORT.md#58-concluzii-automate-și-cronologie). Capturile din `results/` sunt mai vechi și nu conțin aceste câmpuri.

```bash
OBSERVER_ARGS="--symbols --adaptive 20 --trace /tmp/io.trace" RESULT_SUFFIX=-demo TIMEOUT=60 ./run.sh io-intensive unix consumer
```

## Reproducere în VM

```bash
export PATH="$HOME/.local/bin:$PATH"
bazel build //...
python3 -B scripts/check.py --live --output /tmp/observer-live
python3 -B scripts/check.py --matrix results/verified
python3 -B scripts/timeline.py results/bonus/wakes.json results/verified/io-intensive-net-consumer.json
python3 -B scripts/plot.py results/verified >results/verified/summary.md
python3 -B scripts/overhead.py --trials 5
```

Pentru un test separat, comanda `OBSERVER_ARGS="--block -a 10000" RESULT_SUFFIX=-demo TIMEOUT=130 ./run.sh io-intensive net consumer` păstrează captura istorică. Rulările CPU cu memorie partajată au fost limitate la 12 s în setul nou. Ambele au atins limita, deci descriu porțiuni de execuție. O parte din capturi preced adăugarea câmpului explicativ `p99_range_us`. Datele brute au fost păstrate așa cum au fost emise.
