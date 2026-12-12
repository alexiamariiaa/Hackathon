/* Benchmark target for scripts/bonus_cost.py. Repeats one kind of operation and prints
 * its average duration, so the cost a probe adds is visible without any setup time. */
#define _GNU_SOURCE
#include <fcntl.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

#define PAGES 256

/* Same layout as the SHM and UNIX consumers, which the uprobe recognises. */
struct packet {
	struct timespec timestamp;
	unsigned int price;
	char symbol[7];
};

/* The observer attaches to this symbol by name. Static and unoptimized like the real
 * one: it must begin with "push %rbp", which the kernel emulates without a second trap. */
static __attribute__((noinline)) int map_set(void *map, const char *symbol, unsigned int price)
{
	__asm__ volatile("" : : "r"(map), "r"(symbol), "r"(price) : "memory");
	return 0;
}

static int ping[2], pong[2], zero_fd;
static char *pages;
static long page_size;

static void check(int failed, const char *what)
{
	if (failed) {
		perror(what);
		exit(EXIT_FAILURE);
	}
}

static void *echo(void *arg)
{
	char c;

	(void)arg;
	while (read(ping[0], &c, 1) == 1)
		if (write(pong[1], &c, 1) != 1)
			break;
	return NULL;
}

static void do_syscall(long i)
{
	(void)i;
	syscall(SYS_getppid);
}

static void do_io(long i)
{
	char c;

	(void)i;
	check(read(zero_fd, &c, 1) != 1, "read");
}

/* One round trip is four syscalls and two context switches when pinned to one CPU. */
static void do_switch(long i)
{
	char c = 0;

	(void)i;
	check(write(ping[1], &c, 1) != 1 || read(pong[0], &c, 1) != 1, "pipe");
}

static void do_fault(long i)
{
	/* Use runtime page_size so each iteration triggers a fault on 16K/64K ARM64 kernels too. */
	if (i % PAGES == 0)
		check(madvise(pages, (size_t)PAGES * page_size, MADV_DONTNEED), "madvise");
	pages[(i % PAGES) * page_size] = 1;
}

static void do_message(long i)
{
	struct packet p = { .price = i, .symbol = "AAA" };

	p.symbol[0] += i % 26;
	p.symbol[1] += i / 26 % 4;
	clock_gettime(CLOCK_MONOTONIC, &p.timestamp);
	map_set(NULL, p.symbol, p.price);
}

static const struct {
	const char *name;
	void (*run)(long i);
} modes[] = { { "syscall", do_syscall }, { "io", do_io }, { "switch", do_switch },
	      { "fault", do_fault }, { "message", do_message } };

int main(int argc, char **argv)
{
	void (*run)(long i) = NULL;
	struct timespec a, b;
	pthread_t thread;
	long count;

	if (argc != 3 || (count = atol(argv[2])) <= 0) {
		fprintf(stderr, "Usage: %s syscall|io|switch|fault|message COUNT\n", argv[0]);
		return EXIT_FAILURE;
	}
	for (size_t i = 0; i < sizeof(modes) / sizeof(modes[0]); i++)
		if (!strcmp(argv[1], modes[i].name))
			run = modes[i].run;
	if (!run) {
		fprintf(stderr, "Unknown operation: %s\n", argv[1]);
		return EXIT_FAILURE;
	}
	page_size = sysconf(_SC_PAGESIZE);
	check(page_size <= 0, "sysconf(_SC_PAGESIZE)");
	zero_fd = open("/dev/zero", O_RDONLY);
	check(zero_fd < 0, "/dev/zero");
	pages = mmap(NULL, (size_t)PAGES * page_size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	check(pages == MAP_FAILED || madvise(pages, (size_t)PAGES * page_size, MADV_NOHUGEPAGE), "mmap");
	check(pipe(ping) || pipe(pong), "pipe");
	check(pthread_create(&thread, NULL, echo, NULL), "pthread_create");

	/* The benchmark closes stdin once the observer is attached. */
	while (getchar() != EOF)
		;
	for (long i = 0; i < count / 10; i++)
		run(i); /* Warm up. */
	clock_gettime(CLOCK_MONOTONIC, &a);
	for (long i = 0; i < count; i++)
		run(i);
	clock_gettime(CLOCK_MONOTONIC, &b);
	printf("%.2f\n", ((b.tv_sec - a.tv_sec) * 1e9 + (b.tv_nsec - a.tv_nsec)) / count);
	close(ping[1]);
	pthread_join(thread, NULL);
	return EXIT_SUCCESS;
}
