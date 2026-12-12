| run | samples | syscalls | errors | <10us | <100us | <1ms | <10ms | >=10ms | CPU % | ctx sw (invol) | runq ms | blocked ms | faults | msgs | e2e p50/p99 us | top syscalls |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| market-data-shm-consumer | 1 | 43 | 2 | 29 | 12 | 2 | 0 | 0 | 1.4 | 1 (0) | 0.1 | 13.2 | 66 | 100 | 1610613/2136746 | mmap 9, mprotect 3, openat 3 |
| market-data-shm-producer | 1 | 48 | 2 | 39 | 8 | 0 | 1 | 0 | 0.5 | 2 (1) | 0.2 | 1.7 | 71 | 0 | - | mmap 9, openat 4, fstat 4 |
| market-data-unix-consumer | 1 | 142 | 2 | 133 | 6 | 2 | 1 | 0 | 1.7 | 2 (0) | 0.3 | 12.3 | 67 | 100 | 5942/16488 | recvfrom 101, mmap 8, mprotect 3 |
| market-data-unix-producer | 1 | 152 | 3 | 125 | 25 | 0 | 1 | 1 | 0.7 | 107 (105) | 2.8 | 517.6 | 68 | 0 | - | sendto 100, mmap 8, close 5 |
| market-data-net-consumer | 1 | 142 | 2 | 129 | 10 | 2 | 1 | 0 | 1.6 | 3 (1) | 0.6 | 17.1 | 66 | 100 | 5629/16442 | recvfrom 101, mmap 8, close 3 |
| market-data-net-producer | 1 | 151 | 2 | 122 | 27 | 0 | 1 | 1 | 0.6 | 6 (4) | 1.8 | 510.7 | 71 | 0 | - | sendto 100, mmap 8, close 5 |
| cpu-intensive-shm-consumer | 75 | 43 | 2 | 31 | 10 | 2 | 0 | 0 | 98.0 | 452 (451) | 946.3 | 3.3 | 69 | 0 | - | mmap 9, mprotect 3, openat 3 |
| cpu-intensive-shm-producer | 72 | 43 | 2 | 35 | 6 | 1 | 1 | 0 | 97.2 | 340 (339) | 1685.5 | 0.1 | 116 | 0 | - | mmap 9, mprotect 3, openat 3 |
| cpu-intensive-unix-consumer | 18 | 51 | 2 | 29 | 19 | 1 | 1 | 1 | 51.0 | 100 (98) | 107.6 | 8270.6 | 113 | 0 | - | readv 10, mmap 8, mprotect 3 |
| cpu-intensive-unix-producer | 10 | 57 | 3 | 32 | 21 | 1 | 2 | 1 | 81.3 | 14 (12) | 27.2 | 513.2 | 115 | 0 | - | writev 10, mmap 8, close 4 |
| cpu-intensive-net-consumer | 11 | 10042 | 2 | 9862 | 175 | 2 | 2 | 1 | 85.3 | 91 (88) | 996.7 | 3.3 | 65 | 0 | - | recvfrom 10001, mmap 8, mprotect 3 |
| cpu-intensive-net-producer | 13 | 10046 | 2 | 9606 | 437 | 1 | 1 | 1 | 66.4 | 22 (20) | 3220.9 | 512.6 | 67 | 0 | - | sendto 10000, mmap 8, close 4 |
| io-intensive-shm-consumer | 74 | 30716 | 2 | 1104 | 12700 | 6906 | 9902 | 104 | 24.1 | 14328 (1020) | 1482.8 | 54139.5 | 72 | 10000 | 808045/1084373 | futex 10605, write 10066, fsync 10001 |
| io-intensive-shm-producer | 70 | 20601 | 7 | 9987 | 383 | 336 | 9754 | 141 | 0.7 | 10631 (64) | 2114.4 | 66929.0 | 69 | 0 | - | futex 20465, write 66, read 26 |
| io-intensive-unix-consumer | 74 | 30110 | 2 | 1503 | 11128 | 7473 | 9882 | 124 | 22.7 | 14310 (221) | 1612.3 | 54990.8 | 70 | 10000 | 1295575/2138198 | write 10066, fsync 10001, recvfrom 10001 |
| io-intensive-unix-producer | 69 | 10140 | 3 | 9993 | 83 | 15 | 1 | 48 | 0.1 | 64 (15) | 30.2 | 68311.8 | 67 | 0 | - | sendto 10000, write 66, read 26 |
| io-intensive-net-consumer | 71 | 30112 | 2 | 5119 | 8089 | 6896 | 9914 | 94 | 22.1 | 14922 (229) | 1626.8 | 53092.0 | 72 | 10000 | 35300524/108805838 | write 10066, recvfrom 10003, fsync 10001 |
| io-intensive-net-producer | 1 | 10139 | 2 | 10081 | 55 | 1 | 1 | 1 | 4.0 | 7 (5) | 2.8 | 511.9 | 69 | 0 | - | sendto 10000, write 66, read 26 |
