/*
 * bench: the cost of one lookup through the entry points, for tables of
 * growing size. Every lookup opens, checks and maps the table (C4, "One
 * lookup uses one file"), so the cost grows with the size of the file.
 */
#define _GNU_SOURCE
#include "gen.h"

#include <fcntl.h>
#include <grp.h>
#include <libgen.h>
#include <nss.h>
#include <pwd.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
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

static double now(void)
{
	struct timespec t;
	clock_gettime(CLOCK_MONOTONIC, &t);
	return (double)t.tv_sec + (double)t.tv_nsec / 1e9;
}

int main(void)
{
	const char *path = BH_TEST_TABLE_PATH;
	char copy[4096];
	snprintf(copy, sizeof(copy), "%s", path);
	mkdir(dirname(copy), 0755);
	static const size_t sizes[] = {1, 100, 1000, 3000, 10000, 30000, 100000};
	printf("%8s %10s %12s %12s %12s\n", "accounts", "bytes", "getpwnam us",
	       "getpwuid us", "enum us/ent");
	for (size_t s = 0; s < sizeof(sizes) / sizeof(sizes[0]); s++) {
		size_t na = sizes[s];
		struct gen_account *acc = calloc(na, sizeof(*acc));
		struct gen_group *grp = calloc(na + 1, sizeof(*grp));
		char (*names)[32] = calloc(na, 32), (*gecos)[32] = calloc(na, 32),
		     (*home)[32] = calloc(na, 32);
		const char **all = calloc(na, sizeof(*all));
		for (size_t i = 0; i < na; i++) {
			snprintf(names[i], 32, "user%06zu", i);
			snprintf(gecos[i], 32, "User Number %zu", i);
			snprintf(home[i], 32, "/home/user%06zu", i);
			acc[i] = (struct gen_account){names[i], 10000 + (uint32_t)i,
						      10000 + (uint32_t)i, gecos[i],
						      home[i], "/bin/bash", 1};
			grp[i] = (struct gen_group){names[i], 10000 + (uint32_t)i,
						    NULL, 0};
			all[i] = names[i];
		}
		grp[na] = (struct gen_group){"bunkhouse-people", 40000, all, na};
		size_t n;
		unsigned char *b = gen_table(acc, na, grp, na + 1, &n);
		int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
		if (fd < 0 || write(fd, b, n) != (ssize_t)n || close(fd)) {
			perror(path);
			return 2;
		}
		struct passwd pw;
		char buf[1024];
		int e;
		int reps = na >= 30000 ? 300 : 3000;
		double t0 = now();
		for (int i = 0; i < reps; i++)
			if (_nss_bunkhouse_getpwnam_r(names[(size_t)i * 7919 % na],
						      &pw, buf, sizeof(buf),
						      &e) != NSS_STATUS_SUCCESS)
				return 1;
		double t1 = now();
		for (int i = 0; i < reps; i++)
			if (_nss_bunkhouse_getpwuid_r(
				    10000 + (uid_t)((size_t)i * 7919 % na), &pw,
				    buf, sizeof(buf), &e) != NSS_STATUS_SUCCESS)
				return 1;
		double t2 = now();
		size_t entries = 0;
		_nss_bunkhouse_setpwent(0);
		while (_nss_bunkhouse_getpwent_r(&pw, buf, sizeof(buf), &e) ==
		       NSS_STATUS_SUCCESS)
			entries++;
		_nss_bunkhouse_endpwent();
		double t3 = now();
		printf("%8zu %10zu %12.1f %12.1f %12.3f\n", na, n,
		       (t1 - t0) / reps * 1e6, (t2 - t1) / reps * 1e6,
		       (t3 - t2) / (double)entries * 1e6);
		free(b);
		free(acc);
		free(grp);
		free(names);
		free(gecos);
		free(home);
		free(all);
	}
	unlink(path);
	return 0;
}
