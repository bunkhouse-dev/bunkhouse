/*
 * Lookups and enumerations from several threads while the table is replaced
 * again and again. Every answer must come wholly from one table: table A
 * marks each account with "A" in both its display name and its home, table
 * B with "B", and their groups differ in size. Built under ASan and TSan.
 */
#define _GNU_SOURCE
#include "gen.h"

/* TSan does not follow a thread's cancellation, so that check runs under
   ASan only. */
#if defined(__SANITIZE_THREAD__)
#define BH_TSAN 1
#elif defined(__has_feature)
#if __has_feature(thread_sanitizer)
#define BH_TSAN 1
#endif
#endif
#ifndef BH_TSAN
#define BH_TSAN 0
#endif

#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <libgen.h>
#include <nss.h>
#include <pthread.h>
#include <pwd.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

enum nss_status _nss_bunkhouse_getpwnam_r(const char *, struct passwd *, char *,
					  size_t, int *);
enum nss_status _nss_bunkhouse_getpwuid_r(uid_t, struct passwd *, char *,
					  size_t, int *);
enum nss_status _nss_bunkhouse_setpwent(int);
enum nss_status _nss_bunkhouse_getpwent_r(struct passwd *, char *, size_t,
					  int *);
enum nss_status _nss_bunkhouse_endpwent(void);
enum nss_status _nss_bunkhouse_getgrnam_r(const char *, struct group *, char *,
					  size_t, int *);
enum nss_status _nss_bunkhouse_setgrent(int);
enum nss_status _nss_bunkhouse_getgrent_r(struct group *, char *, size_t,
					  int *);
enum nss_status _nss_bunkhouse_endgrent(void);
enum nss_status _nss_bunkhouse_initgroups_dyn(const char *, gid_t, long int *,
					      long int *, gid_t **, long int,
					      int *);

enum { NA = 300, LOOKUP_THREADS = 4, ROUNDS = 400 };

static char names[NA][16];
static atomic_int stop, failures;
static atomic_long lookups, enumerations;
static char dir[4096];
static const char *table_path = BH_TEST_TABLE_PATH;

static void fail(const char *what)
{
	fprintf(stderr, "threads: %s\n", what);
	atomic_fetch_add(&failures, 1);
}

/* Table A: every account in "team"; table B: every other one. */
static unsigned char *make(char mark, size_t *len)
{
	static struct gen_account acc[NA];
	static char gecos[2][NA][16], home[2][NA][32];
	static const char *team[NA];
	int t = mark == 'A' ? 0 : 1;
	size_t k = 0;
	for (int i = 0; i < NA; i++) {
		snprintf(gecos[t][i], sizeof(gecos[t][i]), "%c %d", mark, i);
		snprintf(home[t][i], sizeof(home[t][i]), "/home/%c/%.15s", mark,
			 names[i]);
		acc[i] = (struct gen_account){names[i], 10000 + (uint32_t)i,
					      10000 + (uint32_t)i, gecos[t][i],
					      home[t][i], "/bin/sh", 1};
		if (mark == 'A' || i % 2 == 0)
			team[k++] = names[i];
	}
	struct gen_group grp[] = {{"team", 40001, team, k},
				  {mark == 'A' ? "only-a" : "only-b", 40002,
				   NULL, 0}};
	return gen_table(acc, NA, grp, 2, len);
}

static void install(const unsigned char *b, size_t n)
{
	char tmp[4200];
	snprintf(tmp, sizeof(tmp), "%s/.table.new", dir);
	unlink(tmp);
	int fd = open(tmp, O_WRONLY | O_CREAT | O_EXCL, 0644);
	if (fd < 0 || write(fd, b, n) != (ssize_t)n || fchmod(fd, 0644) ||
	    close(fd) || rename(tmp, table_path)) {
		perror("install");
		exit(2);
	}
}

static void *lookup_thread(void *arg)
{
	unsigned seed = (unsigned)(uintptr_t)arg;
	char buf[16384];
	struct passwd pw;
	struct group gr;
	int e;
	while (!atomic_load(&stop)) {
		int i = (int)(rand_r(&seed) % NA);
		if (_nss_bunkhouse_getpwnam_r(names[i], &pw, buf, sizeof(buf),
					      &e) != NSS_STATUS_SUCCESS)
			fail("getpwnam_r");
		else if (pw.pw_gecos[0] != pw.pw_dir[6])
			fail("an account mixes two tables");
		if (_nss_bunkhouse_getpwuid_r(10000 + (uid_t)i, &pw, buf,
					      sizeof(buf), &e) !=
			    NSS_STATUS_SUCCESS ||
		    strcmp(pw.pw_name, names[i]) != 0)
			fail("getpwuid_r");
		if (_nss_bunkhouse_getgrnam_r("team", &gr, buf, sizeof(buf),
					      &e) != NSS_STATUS_SUCCESS) {
			fail("getgrnam_r");
		} else {
			int n = 0;
			while (gr.gr_mem[n])
				n++;
			if (n != NA && n != (NA + 1) / 2)
				fail("a group mixes two tables");
		}
		long int start = 1, size = 1;
		gid_t *g = malloc(sizeof(gid_t));
		g[0] = 10000 + (gid_t)i;
		if (_nss_bunkhouse_initgroups_dyn(names[i], g[0], &start, &size,
						  &g, 0, &e) !=
		    NSS_STATUS_SUCCESS)
			fail("initgroups_dyn");
		else if (start > 2 || (start == 2 && g[1] != 40001) ||
			 (start == 1 && i % 2 == 0))
			fail("groups of an account");
		free(g);
		atomic_fetch_add(&lookups, 1);
	}
	return NULL;
}

static void *enum_thread(void *arg)
{
	(void)arg;
	char buf[16384];
	struct passwd pw;
	struct group gr;
	int e;
	while (!atomic_load(&stop)) {
		char mark = 0;
		int n = 0;
		if (_nss_bunkhouse_setpwent(0) != NSS_STATUS_SUCCESS)
			fail("setpwent");
		while (_nss_bunkhouse_getpwent_r(&pw, buf, sizeof(buf), &e) ==
		       NSS_STATUS_SUCCESS) {
			if (mark == 0)
				mark = pw.pw_gecos[0];
			if (pw.pw_gecos[0] != mark || pw.pw_dir[6] != mark)
				fail("an enumeration mixes two tables");
			n++;
		}
		_nss_bunkhouse_endpwent();
		if (n != NA)
			fail("an enumeration is incomplete");

		const char *other = NULL;
		int team = 0;
		_nss_bunkhouse_setgrent(0);
		while (_nss_bunkhouse_getgrent_r(&gr, buf, sizeof(buf), &e) ==
		       NSS_STATUS_SUCCESS) {
			if (strcmp(gr.gr_name, "team") == 0)
				while (gr.gr_mem[team])
					team++;
			else
				other = strcmp(gr.gr_name, "only-a") == 0 ? "a"
									  : "b";
		}
		_nss_bunkhouse_endgrent();
		if (!other || (other[0] == 'a') != (team == NA))
			fail("a group enumeration mixes two tables");
		atomic_fetch_add(&enumerations, 1);
	}
	return NULL;
}

/* A thread that is cancelled while it enumerates must leave no lock of the
   module held (review loginpath M13). open() and close() are cancellation
   points, and glibc's getpwent does not turn cancellation off around the
   module, so a cancel can land while the module holds its lock. The only
   other cancellation point of this loop is pthread_testcancel. */
#if !BH_TSAN
static void *cancel_target(void *arg)
{
	(void)arg;
	pthread_setcanceltype(PTHREAD_CANCEL_DEFERRED, NULL);
	for (;;) {
		_nss_bunkhouse_setpwent(0);
		_nss_bunkhouse_endpwent();
		pthread_testcancel();
	}
	return NULL;
}

/* Cancels enumerating threads, and then does what would hang on a lock a
   cancelled thread left held: a new enumeration, and a fork, whose handler
   takes both locks. A thread whose lock another left held hangs instead
   of being cancelled, as pthread_mutex_lock is no cancellation point. */
static void *cancel_rounds(void *arg)
{
	for (int i = 0; i < 50; i++) {
		pthread_t t;
		pthread_create(&t, NULL, cancel_target, NULL);
		usleep(200);
		pthread_cancel(t);
		pthread_join(t, NULL);
	}
	_nss_bunkhouse_setpwent(0);
	_nss_bunkhouse_endpwent();
	_nss_bunkhouse_setgrent(0);
	_nss_bunkhouse_endgrent();
	pid_t pid = fork();
	if (pid == 0)
		_exit(0);
	if (pid > 0)
		waitpid(pid, NULL, 0);
	return arg;
}

static void check_cancel(void)
{
	pthread_t t;
	pthread_create(&t, NULL, cancel_rounds, NULL);
	struct timespec until;
	clock_gettime(CLOCK_REALTIME, &until);
	until.tv_sec += 20;
	if (pthread_timedjoin_np(t, NULL, &until) != 0) {
		fprintf(stderr, "threads: a thread cancelled during an "
				"enumeration left the module's lock held\n");
		_exit(1);
	}
}
#endif

int main(void)
{
	if (geteuid() != 0) {
		fprintf(stderr, "threads: run as UID 0, in a throwaway container\n");
		return 2;
	}
	char path_copy[sizeof(dir)];
	snprintf(path_copy, sizeof(path_copy), "%s", table_path);
	snprintf(dir, sizeof(dir), "%s", dirname(path_copy));
	mkdir(dir, 0755);
	for (int i = 0; i < NA; i++)
		snprintf(names[i], sizeof(names[i]), "user%03d", i);
	size_t la, lb;
	unsigned char *a = make('A', &la), *b = make('B', &lb);
	install(a, la);

	pthread_t th[LOOKUP_THREADS + 1];
	for (int i = 0; i < LOOKUP_THREADS; i++)
		pthread_create(&th[i], NULL, lookup_thread,
			       (void *)(uintptr_t)(i + 1));
	pthread_create(&th[LOOKUP_THREADS], NULL, enum_thread, NULL);
	for (int r = 0; r < ROUNDS; r++) {
		install(r % 2 ? a : b, r % 2 ? la : lb);
		usleep(1000);
	}
	atomic_store(&stop, 1);
	for (int i = 0; i <= LOOKUP_THREADS; i++)
		pthread_join(th[i], NULL);
#if !BH_TSAN
	check_cancel();
#endif
	unlink(table_path);
	free(a);
	free(b);
	printf("threads: %d replacements, %ld lookup rounds, %ld enumerations, "
	       "%d failures\n",
	       ROUNDS, atomic_load(&lookups), atomic_load(&enumerations),
	       atomic_load(&failures));
	return atomic_load(&failures) ? 1 : 0;
}
