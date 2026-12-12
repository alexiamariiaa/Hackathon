| run | samples | syscalls | errors | <10us | <100us | <1ms | <10ms | >=10ms | CPU % | ctx sw (invol) | runq ms | blocked ms | faults | msgs | e2e p50/p99 us | top syscalls |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| market-data-shm-consumer | 1 | 43 | 2 | 30 | 12 | 0 | 1 | 0 | 2 | 3 (2) | 0.5 | 17 | 67 | 100 | 1610613/2136746 | mmap 9, openat 3, mprotect 3 |
| market-data-shm-producer | 1 | 48 | 2 | 43 | 4 | 0 | 1 | 0 | 0 | 1 (0) | 0.1 | 0 | 71 | 0 | - | mmap 9, openat 4, fstat 4 |
| market-data-unix-consumer | 1 | 142 | 2 | 129 | 9 | 2 | 2 | 0 | 2 | 3 (1) | 0.6 | 14 | 65 | 100 | 6606/16523 | recvfrom 101, mmap 8, mprotect 3 |
| market-data-unix-producer | 1 | 152 | 3 | 119 | 31 | 0 | 1 | 1 | 1 | 43 (41) | 1.0 | 515 | 69 | 0 | - | sendto 100, mmap 8, close 5 |
| market-data-net-consumer | 1 | 142 | 2 | 129 | 10 | 3 | 0 | 0 | 2 | 5 (3) | 0.2 | 10 | 68 | 100 | 7421/16587 | recvfrom 101, mmap 8, close 3 |
| market-data-net-producer | 1 | 151 | 2 | 63 | 84 | 1 | 2 | 1 | 1 | 79 (77) | 11.8 | 505 | 70 | 0 | - | sendto 100, mmap 8, close 5 |
| cpu-intensive-shm-consumer | 14 | 35 | 1 | 30 | 4 | 0 | 0 | 1 | 71 | 68 (67) | 2245.3 | 0 | 59 | 0 | - | mmap 9, rt_sigaction 3, mprotect 3 |
| cpu-intensive-shm-producer | 14 | 36 | 1 | 28 | 7 | 0 | 1 | 0 | 94 | 76 (76) | 309.1 | 0 | 107 | 0 | - | mmap 9, mprotect 3, openat 3 |
| cpu-intensive-unix-consumer | 15 | 51 | 2 | 30 | 19 | 0 | 1 | 1 | 49 | 38 (37) | 44.9 | 7685 | 114 | 0 | - | readv 10, mmap 8, mprotect 3 |
| cpu-intensive-unix-producer | 8 | 57 | 3 | 35 | 18 | 2 | 1 | 1 | 90 | 30 (27) | 222.2 | 522 | 115 | 0 | - | writev 10, mmap 8, close 4 |
| cpu-intensive-net-consumer | 9 | 10042 | 2 | 9703 | 308 | 18 | 13 | 0 | 91 | 162 (135) | 78.6 | 27 | 68 | 0 | - | recvfrom 10001, mmap 8, mprotect 3 |
| cpu-intensive-net-producer | 9 | 10046 | 2 | 9843 | 196 | 5 | 1 | 1 | 82 | 38 (37) | 275.3 | 518 | 66 | 0 | - | sendto 10000, mmap 8, close 4 |
| io-intensive-shm-consumer | 69 | 31314 | 2 | 2273 | 16981 | 2052 | 9850 | 158 | 22 | 17225 (2459) | 1693.5 | 51436 | 71 | 10000 | 808294/1615928 | futex 11203, write 10066, fsync 10001 |
| io-intensive-shm-producer | 66 | 20712 | 9 | 9989 | 612 | 224 | 9717 | 170 | 1 | 10784 (101) | 1296.3 | 63571 | 72 | 0 | - | futex 20576, write 66, read 26 |
| io-intensive-unix-consumer | 64 | 30110 | 2 | 5131 | 14838 | 139 | 9834 | 168 | 19 | 17799 (355) | 1647.2 | 50022 | 71 | 10000 | 1113921/2139322 | write 10066, fsync 10001, recvfrom 10001 |
| io-intensive-unix-producer | 65 | 10140 | 3 | 9947 | 94 | 42 | 9 | 48 | 0 | 83 (33) | 45.2 | 64221 | 70 | 0 | - | sendto 10000, write 66, read 26 |
| io-intensive-net-consumer | 65 | 30112 | 2 | 6885 | 13073 | 151 | 9814 | 189 | 19 | 17567 (319) | 1550.0 | 50510 | 71 | 10000 | 32365819/67986860 | write 10066, recvfrom 10003, fsync 10001 |
| io-intensive-net-producer | 1 | 10139 | 2 | 10092 | 38 | 7 | 1 | 1 | 4 | 4 (2) | 0.8 | 512 | 70 | 0 | - | sendto 10000, write 66, read 26 |
