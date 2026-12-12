| run | samples | syscalls | errors | <10us | <100us | <1ms | <10ms | >=10ms | CPU % | ctx sw (invol) | runq ms | blocked ms | faults | msgs | e2e p50/p99 us | top syscalls |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| market-data-shm-consumer | 1 | 43 | 2 | 34 | 7 | 1 | 1 | 0 | 0 | 4 (2) | 1.0 | 12 | 67 | 100 | 805306/1068373 | mmap 9, mprotect 3, munmap 2 |
| market-data-shm-producer | 1 | 48 | 2 | 39 | 8 | 0 | 1 | 0 | 0 | 4 (2) | 0.3 | 0 | 73 | 0 | - | mmap 9, openat 4, brk 3 |
| market-data-unix-consumer | 1 | 142 | 2 | 132 | 7 | 2 | 1 | 0 | 1 | 9 (6) | 0.5 | 8 | 66 | 100 | 5422/16378 | recvfrom 101, mmap 8, mprotect 3 |
| market-data-unix-producer | 1 | 152 | 3 | 135 | 15 | 0 | 1 | 1 | 1 | 107 (105) | 1.6 | 513 | 73 | 0 | - | sendto 100, mmap 8, unlink 2 |
| market-data-net-consumer | 1 | 142 | 2 | 132 | 8 | 1 | 1 | 0 | 1 | 6 (4) | 1.6 | 11 | 66 | 100 | 6235/16507 | recvfrom 101, mmap 8, close 3 |
| market-data-net-producer | 1 | 151 | 2 | 97 | 50 | 2 | 1 | 1 | 1 | 104 (101) | 2.2 | 511 | 72 | 0 | - | sendto 100, mmap 8, close 5 |
| cpu-intensive-shm-consumer | 34 | 35 | 1 | 26 | 8 | 0 | 1 | 0 | 92 | 278 (277) | 1779.0 | 991 | 61 | 0 | - | mmap 9, rt_sigaction 3, mprotect 3 |
| cpu-intensive-shm-producer | 32 | 36 | 1 | 25 | 10 | 0 | 1 | 0 | 79 | 61 (59) | 365.0 | 0 | 109 | 0 | - | mmap 9, mprotect 3, openat 3 |
| cpu-intensive-unix-consumer | 7 | 51 | 2 | 30 | 18 | 1 | 1 | 1 | 71 | 46 (43) | 33.1 | 7301 | 113 | 0 | - | readv 10, mmap 8, mprotect 3 |
| cpu-intensive-unix-producer | 8 | 57 | 3 | 35 | 19 | 1 | 1 | 1 | 93 | 38 (35) | 10.4 | 515 | 116 | 0 | - | writev 10, mmap 8, mprotect 3 |
| cpu-intensive-net-consumer | 9 | 10042 | 2 | 9610 | 398 | 15 | 17 | 2 | 86 | 180 (153) | 1083.7 | 28 | 69 | 0 | - | recvfrom 10001, mmap 8, brk 2 |
| cpu-intensive-net-producer | 9 | 10046 | 2 | 9865 | 177 | 2 | 1 | 1 | 82 | 89 (86) | 150.3 | 512 | 66 | 0 | - | sendto 10000, mmap 8, mprotect 3 |
| io-intensive-shm-consumer | 74 | 30747 | 2 | 1419 | 17620 | 1707 | 9908 | 93 | 22 | 14995 (1090) | 1173.9 | 55893 | 75 | 10000 | 806737/1071205 | futex 10636, write 10066, fsync 10001 |
| io-intensive-shm-producer | 62 | 20771 | 17 | 10003 | 673 | 215 | 9799 | 81 | 1 | 10787 (60) | 1245.5 | 59852 | 73 | 0 | - | futex 20635, write 65, read 26 |
| io-intensive-unix-consumer | 63 | 30110 | 2 | 5715 | 14290 | 103 | 9954 | 48 | 19 | 17377 (187) | 2094.6 | 48296 | 74 | 10000 | 1073220/2140944 | write 10066, fsync 10001, recvfrom 10001 |
| io-intensive-unix-producer | 59 | 10140 | 3 | 9981 | 74 | 36 | 1 | 48 | 0 | 67 (17) | 33.3 | 58410 | 72 | 0 | - | sendto 10000, write 65, read 24 |
| io-intensive-net-consumer | 61 | 30112 | 2 | 8457 | 11593 | 60 | 9967 | 35 | 19 | 17437 (178) | 1429.7 | 47446 | 74 | 9955 | 30067762/67916540 | write 10066, recvfrom 10003, fsync 10001 |
| io-intensive-net-producer | 1 | 10139 | 2 | 10095 | 42 | 0 | 1 | 1 | 1 | 8 (5) | 3.6 | 516 | 74 | 0 | - | sendto 10000, write 66, read 26 |
