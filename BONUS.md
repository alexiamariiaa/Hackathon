# Observatorul eBPF · verificare și extensii

Toate fișierele din [results](results/summary.md) provin de la aceeași versiune a observerului. Versiunile mai vechi ale capturilor se găsesc în istoricul Git. Sursele producătorilor și consumatorilor au rămas neschimbate.

## Cum am verificat datele

Cele 18 capturi au 564 de intervale, 152.778 de apeluri și 30.300 de mesaje valide. [check.py](scripts/check.py) compară totaluri citite din hărți diferite. Suma pe tipuri trebuie să coincidă cu numărul apelurilor, iar cele 518 alerte cu apelurile de cel puțin 10 ms. Verifică și numărul exact de mesaje, etapele lor, operațiile I/O și contoarele de erori.

Opțiunea `--live` pornește zece scenarii controlate:

| Scenariu | Ce verifică |
|---|---|
| `basic` | Exact cele șapte câmpuri cerute |
| `follow` | Două procese, treziri în ambele sensuri și 50 de octeți citiți prin pipe |
| `duration`, `signal` | Un ultim interval parțial la expirarea duratei sau la `SIGTERM` |
| `threads_basic`, `threads_full` | Niciun eveniment în modul simplu, trei porniri și patru opriri de fire în cel complet |
| `exec_basic`, `exec_full` | `exec` chemat dintr-un fir secundar, care preia TID-ul firului principal |
| `io_reuse` | Copilul se termină primul, iar I/O-ul părintelui nu se numără de două ori |
| `io_churn` | 6.000 de pipe-uri noi nu umplu harta resurselor |

Înaintea lor verifică respingerea argumentelor invalide, a unui proces zombie și a unui jurnal care ar suprascrie captura. Toate au trecut și cu AddressSanitizer și UndefinedBehaviorSanitizer în user space. O verificare anterioară cu Valgrind a găsit 599 de alocări și 599 de eliberări.

## Probleme găsite și reparate

| Problemă | Efect | Soluție |
|---|---|---|
| Starea firului era publicată înaintea timpului asociat | O citire între cele două scrieri putea adăuga timp CPU inexistent | Scriem întâi timpul, apoi starea, cu o barieră de compilator între ele |
| Starea firelor era citită înaintea totalurilor | Un interval deschis putea fi adunat de două ori | Citim întâi totalurile. O cursă amână doar o parte din timp până la următorul interval |
| `exec` dintr-un fir secundar schimbă TID-ul | `execve` rămânea fără pereche, iar cheia veche ocupa harta | Mutăm timpul de start și starea pe noul TID |
| `kill(pid, 0)` acceptă procese zombie și PID-uri reutilizate | Observerul putea aștepta la nesfârșit sau putea trimite `SIGCONT` altui proces | Folosim pidfd pentru existență și semnale |
| Ieșirea era golită înainte de validarea jurnalului | O cale greșită ștergea o captură existentă | Deschidem și comparăm ambele fișiere înainte de trunchiere |
| Harta resurselor păstra descriptorii închiși | Un proces cu multe fișiere umplea cele 4.096 de poziții | Hartă LRU și reluarea corectă a contoarelor după evacuare |
| Cererile de disc abandonate rămâneau în hartă | Pierdere de spațiu și latențe false | Hartă LRU și limită de vechime pentru o cerere reemisă |
| `run.sh` reținea PID-ul unui shell intermediar | Ținta reală putea rămâne oprită | Shell-ul este înlocuit prin `exec` |

## Ce măsoară extensiile

### 1. Etapele procesării mesajelor

La intrarea în `map_set` citim momentul publicării din pachet. La retur măsurăm durata funcției. Pentru socketuri memorăm ultimul `recv` reușit. Pentru consumatorul I/O asociem prima sincronizare de după actualizare cu mesajul curent de pe același fir.

În [captura TCP cu I/O](results/io-intensive-net-consumer.json) apar câte 10.000 de observații pentru `publish_to_recv_us`, `recv_to_map_us`, `map_set_us`, `map_to_sync_start_us`, `sync_us` și `publish_to_sync_us`. Apelul final suplimentar explică totalul de 10.001 sincronizări. La SHM nu există un punct `recv`, astfel că primele două distribuții rămân goale. Asocierea presupune procesare secvențială și o sincronizare per mesaj. Durata funcției include costul sondelor.

Pe kernelul din VM, fiecare retur de uprobe trece printr-un apel de sistem intern. Îl numărăm separat în `probe_returns`. Altfel, consumatorul de piață pe TCP ar părea să facă 242 de apeluri în loc de 142.

### 2. Calitatea măsurării

`observer_health` conține contoare globale cumulative pentru evenimente pierdute, erori de hartă, copii neurmăriți, opriri nereușite și citiri eșuate. Toate sunt zero în capturile publicate. Indicatorii pentru memorie, disc și cele două sonde de aplicație arată ce a fost disponibil. `messages_invalid` este separat, per PID și interval.

### 3. Cele mai lente invocări

Pentru fiecare CPU, două liste alternează între intervalul activ și cel citit. În user space reunim listele și păstrăm maximum opt invocări, implicit cinci. Prima intrare din captura TCP cu I/O este un `fsync` de 24,5 ms. `top_syscalls` ordonează tipurile după durata totală, iar `syscall_counts` păstrează numerele complete.

### 4. Producătorul și consumatorul în aceeași execuție

Cu rolul `both`, [run.sh](run.sh) oprește ambele procese, atașează un singur observer și le reia. [Captura I/O pe UNIX](results/bonus/io-intensive-unix-both.json) conține 40.250 de apeluri și toate cele 10.000 de mesaje.

![Trezirile dintre producător și consumator](results/bonus/io-intensive-unix-both-graph.svg)

Graful are doar 11 treziri directe la 10.000 de mesaje. Consumatorul găsește aproape mereu date în coadă, iar producătorul este trezit rar, când se eliberează destul loc. Consumatorul este deci ținut pe loc de disc, nu de producător.

Memorăm PID-ul curent la trezire și încheiem muchia când procesul ajunge pe CPU. PID-ul este un indiciu contextual. Dacă trezirea vine dintr-o întrerupere, procesul curent poate fi doar cel întrerupt. [Testul cu două pipe-uri](results/bonus/wakes-graph.svg) oferă o referință controlată, cu 24 de treziri în fiecare sens.

### 5. Cereri de disc

Opțiunea `--block` corelează `block_rq_issue` cu `block_rq_complete` prin identitatea cererii. Păstrăm prima emitere și așteptăm ultima finalizare parțială. În timpul rulării comune de mai sus, dispozitivul 8:0 a finalizat 50.317 cereri fără erori. Numărul include operațiile întregii mașini, iar un `fsync` nu corespunde obligatoriu unei singure cereri.

### 6. I/O pe resurse

Combinăm PID-ul, descriptorul, tipul, dispozitivul și inode-ul de la intrare cu rezultatul de la ieșire. Pe TCP, socketul a primit 270.000 de octeți, adică 10.000 de mesaje a câte 27 de octeți. Fișierul de jurnal de pe descriptorul 4 a avut 10.000 de scrieri și 10.001 sincronizări. Pentru `sendmmsg` și `recvmmsg` numărăm doar operațiile.

Dacă un proces folosește mai mult de 4.096 de resurse într-un interval, cele evacuate pot pierde operațiile necitite încă. Totalurile per proces nu sunt afectate.

### 7. Cronologia procesului

Fiecare bară are lățimea proporțională cu durata reală a intervalului. Panourile folosesc scări verticale independente. Pe TCP, debitul și timpul blocat rămân aproape constante, în timp ce latența crește pe măsură ce consumatorul golește coada. Treptele din p99 reflectă clasele logaritmice.

![Cronologia consumatorului TCP](results/io-intensive-net-consumer-94462-timeline.svg)

### 8. Costul pe profil

Am măsurat de cinci ori fiecare configurație pentru același consumator UNIX de 100 de mesaje. Ordinea profilurilor este amestecată la fiecare repetare. Timpul începe la eliberarea consumatorului și se oprește la semnalizarea pidfd. Încărcarea observerului este în afara măsurătorii. Oprirea la `exec` și atașarea sondelor sunt incluse la ultimele trei profiluri.

| Configurație | Mediană (ms) | Minim–maxim (ms) |
|---|---:|---:|
| Fără observare | 8,5 | 6,4–14,5 |
| Apeluri de bază | 11,1 | 4,9–15,1 |
| Cu planificare | 8,4 | 6,8–12,0 |
| Cu memorie | 13,4 | 6,1–17,5 |
| Cu I/O și top, fără uprobe | 7,7 | 6,7–43,8 |
| Cu sonde de aplicație | 32,3 | 26,1–60,2 |
| Cu alerte la 100 µs | 39,1 | 28,6–41,7 |
| Cu alerte și disc | 39,4 | 30,6–55,9 |

[Cele 40 de măsurători](results/bonus/profiles.json) variază mult în VM. Primele cinci configurații se suprapun, deci nu putem ordona costurile lor, iar o mediană sub martor nu înseamnă o accelerare. Ultimele trei sunt clar mai lente. Diferența de aproximativ 25–30 ms include oprirea la `exec` și atașarea sondelor, pe care acest test scurt nu le poate separa de costul per mesaj. Costul per apel este măsurat separat în [raport](REPORT.md).

## Reproducere în VM

```bash
export PATH="$HOME/.local/bin:$PATH"
bazel build //...
./run_all.sh
./experiments.sh
python3 -B scripts/check.py --matrix results
python3 -B scripts/check.py --live
OBSERVER_ARGS="--block -a 10000" ./run.sh io-intensive unix both
mv results/io-intensive-unix-both.json results/bonus/
python3 -B scripts/overhead.py --trials 5
python3 -B scripts/plot.py results >results/summary.md
python3 -B scripts/timeline.py results/bonus/wakes.json results/bonus/io-intensive-unix-both.json results/io-intensive-net-consumer.json
```

Numele cronologiilor conțin PID-ul, deci diferă la o nouă rulare. Aceste teste verifică funcționarea pe datele temei și nu garantează comportamentul pentru orice proces.
