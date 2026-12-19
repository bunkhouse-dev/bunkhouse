/*
 * nsstest: checks through the real C library, for tests/containers.sh.
 *
 *   nsstest small-pw NAME   every buffer size from 0 up gives ERANGE until
 *   nsstest small-gr NAME   the answer fits, then the same answer
 *   nsstest enumloop SECONDS COUNT_A COUNT_B
 *       enumerates accounts and groups again and again while another
 *       process replaces the table; every enumeration must give the managed
 *       entries of one table only, all of them, in order of name
 */
#define _GNU_SOURCE
#include <errno.h>
#include <grp.h>
#include <pwd.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static int fails;

static void fail(const char *what)
{
	fprintf(stderr, "nsstest: %s\n", what);
	fails++;
}

static int small_pw(const char *name)
{
	static char big[1 << 20];
	struct passwd ref, pw, *res;
	if (getpwnam_r(name, &ref, big, sizeof(big), &res) != 0 || !res) {
		fail("no answer with a large buffer");
		return 1;
	}
	for (size_t len = 0;; len++) {
		char *b = malloc(len ? len : 1);
		int e = getpwnam_r(name, &pw, b, len, &res);
		if (e == ERANGE) {
			free(b);
			continue;
		}
		if (e != 0 || res != &pw || strcmp(pw.pw_name, ref.pw_name) ||
		    strcmp(pw.pw_passwd, ref.pw_passwd) ||
		    strcmp(pw.pw_gecos, ref.pw_gecos) ||
		    strcmp(pw.pw_dir, ref.pw_dir) ||
		    strcmp(pw.pw_shell, ref.pw_shell) ||
		    pw.pw_uid != ref.pw_uid || pw.pw_gid != ref.pw_gid)
			fail("a different answer once the buffer fits");
		printf("small-pw %s: ERANGE below %zu bytes, then the answer\n",
		       name, len);
		free(b);
		return fails != 0;
	}
}

static int small_gr(const char *name)
{
	static char big[1 << 22];
	struct group ref, gr, *res;
	if (getgrnam_r(name, &ref, big, sizeof(big), &res) != 0 || !res) {
		fail("no answer with a large buffer");
		return 1;
	}
	for (size_t len = 0;; len++) {
		char *b = malloc(len ? len : 1);
		int e = getgrnam_r(name, &gr, b, len, &res);
		if (e == ERANGE) {
			free(b);
			continue;
		}
		size_t i = 0;
		if (e != 0 || res != &gr || strcmp(gr.gr_name, ref.gr_name) ||
		    gr.gr_gid != ref.gr_gid)
			fail("a different group once the buffer fits");
		else
			for (; ref.gr_mem[i] || gr.gr_mem[i]; i++)
				if (!ref.gr_mem[i] || !gr.gr_mem[i] ||
				    strcmp(ref.gr_mem[i], gr.gr_mem[i])) {
					fail("different members");
					break;
				}
		printf("small-gr %s: ERANGE below %zu bytes, then %zu member(s)\n",
		       name, len, i);
		free(b);
		return fails != 0;
	}
}

/* Managed entries are those with an ID from 10000 that are not the
   distributions' nobody/nogroup. */
static int managed(unsigned id)
{
	return id >= 10000 && id != 65534;
}

static int enumloop(double seconds, int count_a, int count_b)
{
	struct timespec t0, t;
	clock_gettime(CLOCK_MONOTONIC, &t0);
	long seen[2] = {0, 0}, rounds = 0;
	do {
		char first = 0, prev[256] = "";
		int n = 0;
		struct passwd *pw;
		setpwent();
		while ((pw = getpwent()) != NULL) {
			if (!managed(pw->pw_uid))
				continue;
			if (!first)
				first = pw->pw_name[0];
			if (pw->pw_name[0] != first)
				fail("an account enumeration mixes two tables");
			if (strcmp(prev, pw->pw_name) >= 0)
				fail("accounts out of order");
			snprintf(prev, sizeof(prev), "%s", pw->pw_name);
			n++;
		}
		endpwent();
		if (n != (first == 'a' ? count_a : count_b))
			fail("an account enumeration is incomplete");
		if (first == 'a' || first == 'b')
			seen[first - 'a']++;

		struct group *gr;
		char gfirst = 0;
		int gn = 0;
		setgrent();
		while ((gr = getgrent()) != NULL) {
			if (!managed(gr->gr_gid) || gr->gr_gid >= 40000)
				continue;
			if (!gfirst)
				gfirst = gr->gr_name[0];
			if (gr->gr_name[0] != gfirst)
				fail("a group enumeration mixes two tables");
			gn++;
		}
		endgrent();
		if (gn != (gfirst == 'a' ? count_a : count_b))
			fail("a group enumeration is incomplete");
		rounds++;
		clock_gettime(CLOCK_MONOTONIC, &t);
	} while ((double)(t.tv_sec - t0.tv_sec) +
			 (double)(t.tv_nsec - t0.tv_nsec) / 1e9 <
		 seconds && fails < 10);
	printf("enumloop: %ld rounds, %ld from table a, %ld from table b, "
	       "%d failures\n",
	       rounds, seen[0], seen[1], fails);
	if (seen[0] == 0 || seen[1] == 0)
		fail("the table was not replaced during the loop");
	return fails != 0;
}

int main(int argc, char **argv)
{
	if (argc == 3 && strcmp(argv[1], "small-pw") == 0)
		return small_pw(argv[2]);
	if (argc == 3 && strcmp(argv[1], "small-gr") == 0)
		return small_gr(argv[2]);
	if (argc == 5 && strcmp(argv[1], "enumloop") == 0)
		return enumloop(atof(argv[2]), atoi(argv[3]), atoi(argv[4]));
	fprintf(stderr, "usage: see the comment in nsstest.c\n");
	return 2;
}
