/*
 * Unit tests of the reader core and of the entry points, built with the
 * table path of a test build. Run as UID 0 (in a throwaway container): the
 * table must be owned by root.
 */
#define _GNU_SOURCE
#include "../src/table.h"
#include "gen.h"

#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <libgen.h>
#include <nss.h>
#include <pwd.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#ifndef BH_TEST_TABLE_PATH
#error "unit tests need a test build's table path"
#endif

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
enum nss_status _nss_bunkhouse_getgrgid_r(gid_t, struct group *, char *,
					  size_t, int *);
enum nss_status _nss_bunkhouse_setgrent(int);
enum nss_status _nss_bunkhouse_getgrent_r(struct group *, char *, size_t,
					  int *);
enum nss_status _nss_bunkhouse_endgrent(void);
enum nss_status _nss_bunkhouse_initgroups_dyn(const char *, gid_t, long int *,
					      long int *, gid_t **, long int,
					      int *);

static int failures, checks;
static const char *current;

#define CHECK(cond)                                                            \
	do {                                                                   \
		checks++;                                                      \
		if (!(cond)) {                                                 \
			fprintf(stderr, "FAIL %s: %s:%d: %s\n", current,       \
				__FILE__, __LINE__, #cond);                    \
			failures++;                                            \
		}                                                              \
	} while (0)

static char dir[4096];
static const char *table_path = BH_TEST_TABLE_PATH;

/* --- C4's worked example --- */

static const char example_hex[] =
	"42484e535354424c01000000d8000000"
	"64fe9b10010000000300000004000000"
	"000000003a2700003a27000006000000"
	"110000001d0000000100000000000000"
	"020000000000000027000000409c0000"
	"020000000100000038000000ab9c0000"
	"0300000001000000000000003a270000"
	"00000000000000000200000000000000"
	"01000000409c0000ab9c000000000000"
	"00000000736172616800536172616820"
	"4368656e002f686f6d652f7361726168"
	"002f62696e2f626173680062756e6b68"
	"6f7573652d70656f706c65006d6c2d72"
	"6573656172636800";

static unsigned char example[216];

static void parse_example(void)
{
	size_t n = 0;
	int half = -1;
	for (const char *p = example_hex; *p; p++) {
		int v;
		if (*p >= '0' && *p <= '9')
			v = *p - '0';
		else if (*p >= 'a' && *p <= 'f')
			v = *p - 'a' + 10;
		else
			continue;
		if (half < 0) {
			half = v;
		} else {
			if (n < sizeof(example))
				example[n] = (unsigned char)(half << 4 | v);
			n++;
			half = -1;
		}
	}
	if (n != sizeof(example) || half >= 0) {
		fprintf(stderr, "example has %zu bytes\n", n);
		exit(2);
	}
}

static const char *const people_members[] = {"sarah"};
static const struct gen_account ex_accounts[] = {
	{"sarah", 10042, 10042, "Sarah Chen", "/home/sarah", "/bin/bash", 1},
};
static const struct gen_group ex_groups[] = {
	{"sarah", 10042, NULL, 0},
	{"ml-research", 40107, people_members, 1},
	{"bunkhouse-people", 40000, people_members, 1},
};

/* --- Files --- */

static void write_file(const char *path, const unsigned char *b, size_t n,
		       mode_t mode)
{
	unlink(path);
	int fd = open(path, O_WRONLY | O_CREAT | O_EXCL, mode);
	if (fd < 0 || (n && write(fd, b, n) != (ssize_t)n) ||
	    fchmod(fd, mode) != 0 || close(fd) != 0) {
		perror(path);
		exit(2);
	}
}

/* Replaces the table whole, as C4 says the agent does. */
static void install(const unsigned char *b, size_t n)
{
	char tmp[4200];
	snprintf(tmp, sizeof(tmp), "%s/.table.new", dir);
	write_file(tmp, b, n, 0644);
	if (rename(tmp, table_path) != 0) {
		perror("rename");
		exit(2);
	}
}

static void remove_table(void)
{
	struct stat st;
	if (lstat(table_path, &st) == 0 && S_ISDIR(st.st_mode))
		rmdir(table_path);
	else
		unlink(table_path);
}

/* Opens the installed table and gives the fault. */
static enum bh_fault open_fault(void)
{
	struct bh_table t;
	enum bh_fault f = bh_table_open(&t, table_path);
	if (f == BH_FAULT_NONE)
		bh_table_close(&t);
	return f;
}

/* The status of a lookup by name through the entry point. */
static enum nss_status pwnam(const char *name)
{
	struct passwd pw;
	char buf[1024];
	int e = 0;
	return _nss_bunkhouse_getpwnam_r(name, &pw, buf, sizeof(buf), &e);
}

static enum nss_status pwuid(uid_t uid)
{
	struct passwd pw;
	char buf[1024];
	int e = 0;
	return _nss_bunkhouse_getpwuid_r(uid, &pw, buf, sizeof(buf), &e);
}

static enum nss_status grnam(const char *name)
{
	struct group gr;
	char buf[1024];
	int e = 0;
	return _nss_bunkhouse_getgrnam_r(name, &gr, buf, sizeof(buf), &e);
}

static enum nss_status grgid(gid_t gid)
{
	struct group gr;
	char buf[1024];
	int e = 0;
	return _nss_bunkhouse_getgrgid_r(gid, &gr, buf, sizeof(buf), &e);
}

static enum nss_status groups_of(const char *user, gid_t group)
{
	long int start = 1, size = 1;
	gid_t *g = malloc(sizeof(gid_t));
	g[0] = group;
	int e = 0;
	enum nss_status s = _nss_bunkhouse_initgroups_dyn(user, group, &start,
							  &size, &g, 0, &e);
	free(g);
	return s;
}

/* Every kind of lookup on the installed table is unavailable, with ENOENT. */
static void check_unavailable(void)
{
	struct passwd pw;
	struct group gr;
	char buf[1024];
	int e = 0;
	CHECK(_nss_bunkhouse_getpwnam_r("sarah", &pw, buf, sizeof(buf), &e) ==
	      NSS_STATUS_UNAVAIL);
	CHECK(e == ENOENT);
	CHECK(pwnam("nobody-here") == NSS_STATUS_UNAVAIL);
	CHECK(pwuid(10042) == NSS_STATUS_UNAVAIL);
	CHECK(grnam("sarah") == NSS_STATUS_UNAVAIL);
	CHECK(grgid(40000) == NSS_STATUS_UNAVAIL);
	CHECK(groups_of("sarah", 10042) == NSS_STATUS_UNAVAIL);
	CHECK(_nss_bunkhouse_setpwent(0) == NSS_STATUS_UNAVAIL);
	e = 0;
	CHECK(_nss_bunkhouse_getpwent_r(&pw, buf, sizeof(buf), &e) ==
	      NSS_STATUS_UNAVAIL);
	CHECK(e == ENOENT);
	_nss_bunkhouse_endpwent();
	CHECK(_nss_bunkhouse_setgrent(0) == NSS_STATUS_UNAVAIL);
	CHECK(_nss_bunkhouse_getgrent_r(&gr, buf, sizeof(buf), &e) ==
	      NSS_STATUS_UNAVAIL);
	_nss_bunkhouse_endgrent();
}

/* --- Tests --- */

static void test_example_bytes(void)
{
	current = "worked example, byte for byte";
	size_t n;
	unsigned char *b = gen_table(ex_accounts, 1, ex_groups, 3, &n);
	CHECK(n == 216);
	CHECK(n == 216 && memcmp(b, example, 216) == 0);
	CHECK(gen_crc32(example, 216) != 0);
	CHECK(bh_crc32(example, 216, 1) == 0x109bfe64u);
	char path[4200];
	snprintf(path, sizeof(path), "%s/example.table", dir);
	write_file(path, b, n, 0644);
	free(b);
}

static void test_example_core(void)
{
	current = "worked example, reader core";
	struct bh_table t;
	CHECK(bh_table_check(&t, example, sizeof(example)) == BH_FAULT_NONE);
	CHECK(t.accounts == 1 && t.groups == 3 && t.entries == 4);
	CHECK(t.pool_at == 0x94 && t.pool_size == 68);

	uint32_t rec = 99;
	CHECK(bh_account_by_name(&t, "sarah", &rec) == BH_OK && rec == 0);
	CHECK(bh_account_by_name(&t, "sara", &rec) == BH_NOTFOUND);
	CHECK(bh_account_by_name(&t, "sarah2", &rec) == BH_NOTFOUND);
	CHECK(bh_account_by_name(&t, "", &rec) == BH_NOTFOUND);
	CHECK(bh_account_by_uid(&t, 10042, &rec) == BH_OK && rec == 0);
	CHECK(bh_account_by_uid(&t, 0, &rec) == BH_NOTFOUND);

	struct passwd pw;
	char buf[256];
	CHECK(bh_fill_passwd(&t, 0, &pw, buf, sizeof(buf)) == BH_OK);
	CHECK(strcmp(pw.pw_name, "sarah") == 0);
	CHECK(strcmp(pw.pw_passwd, "*") == 0);
	CHECK(pw.pw_uid == 10042 && pw.pw_gid == 10042);
	CHECK(strcmp(pw.pw_gecos, "Sarah Chen") == 0);
	CHECK(strcmp(pw.pw_dir, "/home/sarah") == 0);
	CHECK(strcmp(pw.pw_shell, "/bin/bash") == 0);

	static const struct {
		const char *name;
		uint32_t gid, rec;
		const char *member;
	} want[] = {{"bunkhouse-people", 40000, 0, "sarah"},
		    {"ml-research", 40107, 1, "sarah"},
		    {"sarah", 10042, 2, NULL}};
	for (size_t i = 0; i < 3; i++) {
		struct group gr;
		CHECK(bh_group_by_name(&t, want[i].name, &rec) == BH_OK &&
		      rec == want[i].rec);
		CHECK(bh_group_by_gid(&t, want[i].gid, &rec) == BH_OK &&
		      rec == want[i].rec);
		CHECK(bh_fill_group(&t, rec, &gr, buf, sizeof(buf)) == BH_OK);
		CHECK(strcmp(gr.gr_name, want[i].name) == 0);
		CHECK(strcmp(gr.gr_passwd, "*") == 0);
		CHECK(gr.gr_gid == want[i].gid);
		if (want[i].member) {
			CHECK(gr.gr_mem[0] &&
			      strcmp(gr.gr_mem[0], want[i].member) == 0);
			CHECK(gr.gr_mem[1] == NULL);
		} else {
			CHECK(gr.gr_mem[0] == NULL);
		}
	}
	CHECK(bh_group_by_name(&t, "ml", &rec) == BH_NOTFOUND);
	CHECK(bh_group_by_gid(&t, 40001, &rec) == BH_NOTFOUND);

	uint32_t at, count;
	CHECK(bh_account_groups(&t, 0, &at, &count) == BH_OK);
	CHECK(at == 0 && count == 2);
	CHECK(bh_list_entry(&t, 0) == 40000 && bh_list_entry(&t, 1) == 40107);
}

static void test_empty_table(void)
{
	current = "a table with no records";
	size_t n;
	unsigned char *b = gen_table(NULL, 0, NULL, 0, &n);
	struct bh_table t;
	uint32_t rec;
	CHECK(n == 33);
	CHECK(bh_table_check(&t, b, n) == BH_FAULT_NONE);
	CHECK(bh_account_by_name(&t, "sarah", &rec) == BH_NOTFOUND);
	CHECK(bh_account_by_uid(&t, 10042, &rec) == BH_NOTFOUND);
	CHECK(bh_group_by_name(&t, "sarah", &rec) == BH_NOTFOUND);
	CHECK(bh_group_by_gid(&t, 10042, &rec) == BH_NOTFOUND);
	install(b, n);
	CHECK(pwnam("sarah") == NSS_STATUS_NOTFOUND);
	struct passwd pw;
	char buf[64];
	int e = 0;
	CHECK(_nss_bunkhouse_setpwent(0) == NSS_STATUS_SUCCESS);
	CHECK(_nss_bunkhouse_getpwent_r(&pw, buf, sizeof(buf), &e) ==
	      NSS_STATUS_NOTFOUND);
	CHECK(e == ENOENT);
	_nss_bunkhouse_endpwent();
	free(b);
}

static void test_entry_points(void)
{
	current = "entry points on the worked example";
	install(example, sizeof(example));

	struct passwd pw;
	struct group gr;
	char buf[1024];
	int e = 0;

	errno = 1234;
	CHECK(_nss_bunkhouse_getpwnam_r("sarah", &pw, buf, sizeof(buf), &e) ==
	      NSS_STATUS_SUCCESS);
	CHECK(errno == 1234); /* left as it was on success */
	CHECK(strcmp(pw.pw_name, "sarah") == 0 && pw.pw_uid == 10042);
	CHECK(strcmp(pw.pw_passwd, "*") == 0);
	CHECK(_nss_bunkhouse_getpwnam_r("root", &pw, buf, sizeof(buf), &e) ==
	      NSS_STATUS_NOTFOUND);
	CHECK(e == ENOENT);
	CHECK(_nss_bunkhouse_getpwuid_r(10042, &pw, buf, sizeof(buf), &e) ==
	      NSS_STATUS_SUCCESS);
	CHECK(strcmp(pw.pw_dir, "/home/sarah") == 0);
	CHECK(pwuid(0) == NSS_STATUS_NOTFOUND);
	CHECK(_nss_bunkhouse_getgrgid_r(40107, &gr, buf, sizeof(buf), &e) ==
	      NSS_STATUS_SUCCESS);
	CHECK(strcmp(gr.gr_name, "ml-research") == 0);
	CHECK(grnam("bunkhouse-people") == NSS_STATUS_SUCCESS);
	CHECK(grnam("wheel") == NSS_STATUS_NOTFOUND);

	/* A buffer that is too small is ERANGE, at every size up to the one
	   that fits: 6 + 2 + 11 + 12 + 10 bytes. */
	current = "a buffer that is too small";
	for (size_t len = 0; len <= 41; len++) {
		char *small = malloc(len ? len : 1);
		e = 0;
		enum nss_status s =
			_nss_bunkhouse_getpwnam_r("sarah", &pw, small, len, &e);
		if (len < 41)
			CHECK(s == NSS_STATUS_TRYAGAIN && e == ERANGE);
		else
			CHECK(s == NSS_STATUS_SUCCESS &&
			      strcmp(pw.pw_shell, "/bin/bash") == 0);
		free(small);
	}
	/* A group needs its member pointers aligned; start the buffer at an
	   odd address. */
	size_t need = 0;
	for (size_t len = 0; len < 200; len++) {
		char *big = malloc(len + 1);
		e = 0;
		enum nss_status s = _nss_bunkhouse_getgrnam_r(
			"bunkhouse-people", &gr, big + 1, len, &e);
		if (s == NSS_STATUS_SUCCESS) {
			need = len;
			CHECK(((uintptr_t)gr.gr_mem % _Alignof(char *)) == 0);
			CHECK(strcmp(gr.gr_mem[0], "sarah") == 0 &&
			      gr.gr_mem[1] == NULL);
			free(big);
			break;
		}
		CHECK(s == NSS_STATUS_TRYAGAIN && e == ERANGE);
		free(big);
	}
	CHECK(need > 0);

	current = "enumerating accounts";
	CHECK(_nss_bunkhouse_setpwent(0) == NSS_STATUS_SUCCESS);
	CHECK(_nss_bunkhouse_getpwent_r(&pw, buf, 3, &e) ==
	      NSS_STATUS_TRYAGAIN);
	CHECK(e == ERANGE);
	CHECK(_nss_bunkhouse_getpwent_r(&pw, buf, sizeof(buf), &e) ==
	      NSS_STATUS_SUCCESS);
	CHECK(strcmp(pw.pw_name, "sarah") == 0);
	CHECK(_nss_bunkhouse_getpwent_r(&pw, buf, sizeof(buf), &e) ==
	      NSS_STATUS_NOTFOUND);
	CHECK(e == ENOENT);
	CHECK(_nss_bunkhouse_endpwent() == NSS_STATUS_SUCCESS);

	current = "enumerating groups";
	static const char *const order[] = {"bunkhouse-people", "ml-research",
					    "sarah"};
	CHECK(_nss_bunkhouse_setgrent(0) == NSS_STATUS_SUCCESS);
	for (size_t i = 0; i < 3; i++) {
		CHECK(_nss_bunkhouse_getgrent_r(&gr, buf, sizeof(buf), &e) ==
		      NSS_STATUS_SUCCESS);
		CHECK(strcmp(gr.gr_name, order[i]) == 0);
	}
	CHECK(_nss_bunkhouse_getgrent_r(&gr, buf, sizeof(buf), &e) ==
	      NSS_STATUS_NOTFOUND);
	_nss_bunkhouse_endgrent();
	/* getXXent_r without setXXent starts an enumeration. */
	CHECK(_nss_bunkhouse_getgrent_r(&gr, buf, sizeof(buf), &e) ==
	      NSS_STATUS_SUCCESS);
	CHECK(strcmp(gr.gr_name, "bunkhouse-people") == 0);
	_nss_bunkhouse_endgrent();

	current = "the groups of an account";
	long int start = 1, size = 1;
	gid_t *g = malloc(sizeof(gid_t));
	g[0] = 10042;
	CHECK(_nss_bunkhouse_initgroups_dyn("sarah", 10042, &start, &size, &g,
					    0, &e) == NSS_STATUS_SUCCESS);
	CHECK(start == 3 && size >= 3);
	CHECK(g[0] == 10042 && g[1] == 40000 && g[2] == 40107);
	free(g);

	/* LIMIT caps the array; the primary group and GIDs already there are
	   left out. */
	start = 1;
	size = 1;
	g = malloc(sizeof(gid_t));
	g[0] = 10042;
	CHECK(_nss_bunkhouse_initgroups_dyn("sarah", 10042, &start, &size, &g,
					    2, &e) == NSS_STATUS_SUCCESS);
	CHECK(start == 2 && size == 2 && g[1] == 40000);
	free(g);
	start = 2;
	size = 8;
	g = malloc(8 * sizeof(gid_t));
	g[0] = 40000;
	g[1] = 40107;
	CHECK(_nss_bunkhouse_initgroups_dyn("sarah", 40000, &start, &size, &g,
					    0, &e) == NSS_STATUS_SUCCESS);
	CHECK(start == 2 && size == 8);
	free(g);
	CHECK(groups_of("root", 0) == NSS_STATUS_NOTFOUND);
}

static void test_file_rules(void)
{
	char path[4200];
	snprintf(path, sizeof(path), "%s/example.table", dir);

	current = "missing";
	remove_table();
	CHECK(open_fault() == BH_FAULT_OPEN);
	check_unavailable();

	current = "a good table is accepted";
	install(example, sizeof(example));
	CHECK(open_fault() == BH_FAULT_NONE);

	current = "owned by another user";
	CHECK(chown(table_path, 1000, 0) == 0);
	CHECK(open_fault() == BH_FAULT_OWNER);
	check_unavailable();

	current = "owned by root, group not root";
	install(example, sizeof(example));
	CHECK(chown(table_path, 0, 1000) == 0);
	CHECK(open_fault() == BH_FAULT_NONE);

	current = "group-writable";
	install(example, sizeof(example));
	CHECK(chmod(table_path, 0664) == 0);
	CHECK(open_fault() == BH_FAULT_MODE);
	check_unavailable();

	current = "writable by others";
	CHECK(chmod(table_path, 0646) == 0);
	CHECK(open_fault() == BH_FAULT_MODE);

	current = "readable by root only";
	CHECK(chmod(table_path, 0600) == 0);
	CHECK(open_fault() == BH_FAULT_NONE);

	current = "a symbolic link in the last part of the path";
	remove_table();
	CHECK(symlink(path, table_path) == 0);
	CHECK(open_fault() == BH_FAULT_OPEN);
	check_unavailable();

	current = "a directory";
	remove_table();
	CHECK(mkdir(table_path, 0755) == 0);
	CHECK(open_fault() == BH_FAULT_NOT_REGULAR);
	remove_table();

	current = "a FIFO";
	CHECK(mkfifo(table_path, 0644) == 0);
	CHECK(open_fault() == BH_FAULT_NOT_REGULAR);
	check_unavailable();
	remove_table();

	current = "too large";
	{
		install(example, sizeof(example));
		int fd = open(table_path, O_WRONLY);
		CHECK(fd >= 0 && ftruncate(fd, (off_t)BH_TABLE_MAX_SIZE + 1) == 0);
		close(fd);
		CHECK(open_fault() == BH_FAULT_TOO_LARGE);
		check_unavailable();
	}

	current = "empty";
	install(example, 0);
	CHECK(open_fault() == BH_FAULT_SHORT);
	current = "shorter than the header";
	install(example, 31);
	CHECK(open_fault() == BH_FAULT_SHORT);
}

/* Installs the example with one change, sealed or not. */
static unsigned char work[216];
static void changed(size_t off, uint32_t v, int seal)
{
	memcpy(work, example, sizeof(work));
	gen_put32(work + off, v);
	if (seal)
		gen_seal(work, sizeof(work));
	install(work, sizeof(work));
}

static void test_byte_rules(void)
{
	current = "cut short";
	install(example, 215);
	CHECK(open_fault() == BH_FAULT_SIZE);
	check_unavailable();

	current = "checksum";
	memcpy(work, example, sizeof(work));
	work[0x9a] ^= 0x20; /* "Sarah Chen" -> "sarah Chen" */
	install(work, sizeof(work));
	CHECK(open_fault() == BH_FAULT_CHECKSUM);
	check_unavailable();

	current = "magic";
	memcpy(work, example, sizeof(work));
	work[0] = 'X';
	gen_seal(work, sizeof(work));
	install(work, sizeof(work));
	CHECK(open_fault() == BH_FAULT_MAGIC);

	current = "version 2";
	changed(8, 2, 1);
	CHECK(open_fault() == BH_FAULT_VERSION);
	check_unavailable();

	current = "counts: more accounts than fit";
	changed(20, 5, 1);
	CHECK(open_fault() == BH_FAULT_COUNTS);
	check_unavailable();
	current = "counts: no room left for the pool";
	changed(28, 4 + 17, 1);
	CHECK(open_fault() == BH_FAULT_COUNTS);
	current = "counts: large enough to wrap in 32 bits";
	changed(28, 0xffffffffu, 1);
	CHECK(open_fault() == BH_FAULT_COUNTS);
	changed(20, 0x6666667u, 1);
	CHECK(open_fault() == BH_FAULT_COUNTS);

	current = "pool not ending in zero";
	memcpy(work, example, sizeof(work));
	work[215] = 'h';
	gen_seal(work, sizeof(work));
	install(work, sizeof(work));
	CHECK(open_fault() == BH_FAULT_POOL);
	check_unavailable();

	current = "UID index out of range";
	changed(0x44, 1, 1);
	CHECK(open_fault() == BH_FAULT_NONE);
	CHECK(pwuid(10042) == NSS_STATUS_UNAVAIL);
	current = "GID index out of range";
	changed(0x78 + 4, 3, 1);
	CHECK(grgid(40000) == NSS_STATUS_UNAVAIL);

	current = "an account's list past its section";
	changed(0x20 + 28, 3, 1); /* entries 3 and 4 of 4 */
	CHECK(pwnam("sarah") == NSS_STATUS_UNAVAIL);
	CHECK(pwuid(10042) == NSS_STATUS_UNAVAIL);
	CHECK(groups_of("sarah", 10042) == NSS_STATUS_UNAVAIL);
	CHECK(_nss_bunkhouse_setpwent(0) == NSS_STATUS_UNAVAIL);
	_nss_bunkhouse_endpwent();
	changed(0x20 + 28, 0xffffffffu, 1); /* wraps in 32 bits */
	CHECK(pwnam("sarah") == NSS_STATUS_UNAVAIL);
	current = "a group's list past its section";
	changed(0x48 + 8, 4, 1); /* bunkhouse-people's one member at 4 */
	CHECK(grnam("bunkhouse-people") == NSS_STATUS_UNAVAIL);
	CHECK(grgid(40000) == NSS_STATUS_UNAVAIL);
	CHECK(grnam("ml-research") == NSS_STATUS_SUCCESS);
	CHECK(_nss_bunkhouse_setgrent(0) == NSS_STATUS_UNAVAIL);
	_nss_bunkhouse_endgrent();

	current = "string offset outside the pool";
	changed(0x20 + 16, 68, 1); /* sarah's home */
	CHECK(pwnam("sarah") == NSS_STATUS_UNAVAIL);
	CHECK(_nss_bunkhouse_setpwent(0) == NSS_STATUS_UNAVAIL);
	_nss_bunkhouse_endpwent();
	changed(0x20 + 16, 67, 1); /* the pool's last byte: an empty string */
	CHECK(pwnam("sarah") == NSS_STATUS_SUCCESS);
	changed(0x84 + 8, 1000, 1); /* bunkhouse-people's member */
	CHECK(grnam("bunkhouse-people") == NSS_STATUS_UNAVAIL);
	CHECK(grnam("sarah") == NSS_STATUS_SUCCESS);
	changed(0x58, 500, 1); /* ml-research's name, touched by the search */
	CHECK(grnam("sarah") == NSS_STATUS_UNAVAIL);
	changed(0x20, 0xffffffffu, 1); /* sarah's name */
	CHECK(pwnam("anyone") == NSS_STATUS_UNAVAIL);

	current = "login 0";
	changed(0x20 + 24, 0, 1);
	CHECK(open_fault() == BH_FAULT_NONE);
	CHECK(pwnam("sarah") == NSS_STATUS_UNAVAIL);
	CHECK(pwuid(10042) == NSS_STATUS_UNAVAIL);
	CHECK(_nss_bunkhouse_setpwent(0) == NSS_STATUS_UNAVAIL);
	_nss_bunkhouse_endpwent();
	current = "login 3";
	changed(0x20 + 24, 3, 1);
	CHECK(pwnam("sarah") == NSS_STATUS_UNAVAIL);
	current = "login 2";
	changed(0x20 + 24, 2, 1);
	CHECK(pwnam("sarah") == NSS_STATUS_SUCCESS);
}

static void test_rename_during_enumeration(void)
{
	current = "a rename during an enumeration";
	static const struct gen_account b_accounts[] = {
		{"tim", 10050, 10050, "Tim", "/home/tim", "/bin/sh", 2},
		{"amy", 10051, 10051, "Amy", "/home/amy", "/bin/sh", 1},
	};
	size_t n;
	unsigned char *b = gen_table(b_accounts, 2, NULL, 0, &n);
	struct passwd pw;
	char buf[256];
	int e;

	install(example, sizeof(example));
	CHECK(_nss_bunkhouse_setpwent(0) == NSS_STATUS_SUCCESS);
	install(b, n);
	/* The enumeration keeps the table it started with. */
	CHECK(_nss_bunkhouse_getpwent_r(&pw, buf, sizeof(buf), &e) ==
	      NSS_STATUS_SUCCESS);
	CHECK(strcmp(pw.pw_name, "sarah") == 0);
	CHECK(_nss_bunkhouse_getpwent_r(&pw, buf, sizeof(buf), &e) ==
	      NSS_STATUS_NOTFOUND);
	/* A lookup sees the new one at once. */
	CHECK(pwnam("tim") == NSS_STATUS_SUCCESS);
	CHECK(pwnam("sarah") == NSS_STATUS_NOTFOUND);
	/* A new enumeration starts from the new one. */
	CHECK(_nss_bunkhouse_setpwent(0) == NSS_STATUS_SUCCESS);
	CHECK(_nss_bunkhouse_getpwent_r(&pw, buf, sizeof(buf), &e) ==
	      NSS_STATUS_SUCCESS);
	CHECK(strcmp(pw.pw_name, "amy") == 0);
	_nss_bunkhouse_endpwent();
	free(b);
}

/* --- A larger table checked against what it was made from --- */

static uint32_t rnd_state = 12345;
static uint32_t rnd(void)
{
	rnd_state = rnd_state * 1103515245u + 12345u;
	return rnd_state >> 8;
}

static void test_many(void)
{
	current = "500 accounts and 60 groups";
	enum { NA = 500, NG = 60 };
	static char names[NA][16], gnames[NG][16], gecos[NA][24], home[NA][24];
	static struct gen_account acc[NA];
	static struct gen_group grp[NG];
	static const char *members[NG][NA];
	static unsigned char in[NG][NA];
	for (int i = 0; i < NA; i++) {
		/* Names out of order, UIDs not following names. */
		snprintf(names[i], sizeof(names[i]), "u%c%03d",
			 'a' + (int)(rnd() % 26), i);
		snprintf(gecos[i], sizeof(gecos[i]), "User %d", i);
		snprintf(home[i], sizeof(home[i]), "/home/%.15s", names[i]);
		acc[i] = (struct gen_account){names[i], 10000 + (i * 7919) % 30000,
					      10000 + (i * 7919) % 30000, gecos[i],
					      home[i], i % 3 ? "/bin/bash" : "/bin/sh",
					      1 + (i % 2)};
	}
	for (int g = 0; g < NG; g++) {
		snprintf(gnames[g], sizeof(gnames[g]), "g%c%02d",
			 'a' + (int)(rnd() % 26), g);
		size_t k = 0;
		for (int i = 0; i < NA; i++)
			if (rnd() % 7 == 0) {
				members[g][k++] = names[i];
				in[g][i] = 1;
			}
		grp[g] = (struct gen_group){gnames[g], 40000 + (uint32_t)(g * 37) % 1000,
					    members[g], k};
	}
	size_t n;
	unsigned char *b = gen_table(acc, NA, grp, NG, &n);
	install(b, n);
	struct passwd pw;
	struct group gr;
	static char buf[65536];
	int e;
	for (int i = 0; i < NA; i++) {
		CHECK(_nss_bunkhouse_getpwnam_r(names[i], &pw, buf, sizeof(buf),
						&e) == NSS_STATUS_SUCCESS &&
		      pw.pw_uid == acc[i].uid && strcmp(pw.pw_dir, home[i]) == 0);
		CHECK(_nss_bunkhouse_getpwuid_r(acc[i].uid, &pw, buf,
						sizeof(buf), &e) ==
			      NSS_STATUS_SUCCESS &&
		      strcmp(pw.pw_name, names[i]) == 0);
		long int start = 1, size = 1;
		gid_t *gl = malloc(sizeof(gid_t));
		gl[0] = acc[i].gid;
		CHECK(_nss_bunkhouse_initgroups_dyn(names[i], acc[i].gid, &start,
						    &size, &gl, 0, &e) ==
		      NSS_STATUS_SUCCESS);
		long int want = 1;
		for (int g = 0; g < NG; g++)
			if (in[g][i]) {
				want++;
				int found = 0;
				for (long int k = 1; k < start; k++)
					found |= gl[k] == grp[g].gid;
				CHECK(found);
			}
		CHECK(start == want);
		for (long int k = 2; k < start; k++)
			CHECK(gl[k - 1] < gl[k]);
		free(gl);
	}
	for (int g = 0; g < NG; g++) {
		CHECK(_nss_bunkhouse_getgrnam_r(gnames[g], &gr, buf, sizeof(buf),
						&e) == NSS_STATUS_SUCCESS);
		size_t k = 0;
		for (; gr.gr_mem[k]; k++)
			if (k > 0)
				CHECK(strcmp(gr.gr_mem[k - 1], gr.gr_mem[k]) < 0);
		CHECK(k == grp[g].nmembers);
		CHECK(_nss_bunkhouse_getgrgid_r(grp[g].gid, &gr, buf,
						sizeof(buf), &e) ==
			      NSS_STATUS_SUCCESS &&
		      strcmp(gr.gr_name, gnames[g]) == 0);
	}
	CHECK(pwnam("ua") == NSS_STATUS_NOTFOUND);
	CHECK(pwnam("zzz") == NSS_STATUS_NOTFOUND);
	CHECK(pwuid(9999) == NSS_STATUS_NOTFOUND);
	CHECK(pwuid(40000) == NSS_STATUS_NOTFOUND);

	/* Enumerations give every record, in order of name. */
	char prev[64] = "";
	int count = 0;
	_nss_bunkhouse_setpwent(0);
	while (_nss_bunkhouse_getpwent_r(&pw, buf, sizeof(buf), &e) ==
	       NSS_STATUS_SUCCESS) {
		CHECK(strcmp(prev, pw.pw_name) < 0);
		snprintf(prev, sizeof(prev), "%s", pw.pw_name);
		count++;
	}
	_nss_bunkhouse_endpwent();
	CHECK(count == NA);
	count = 0;
	_nss_bunkhouse_setgrent(0);
	while (_nss_bunkhouse_getgrent_r(&gr, buf, sizeof(buf), &e) ==
	       NSS_STATUS_SUCCESS)
		count++;
	_nss_bunkhouse_endgrent();
	CHECK(count == NG);
	free(b);
}

int main(void)
{
	if (geteuid() != 0) {
		fprintf(stderr, "unit: run as UID 0, in a throwaway container\n");
		return 2;
	}
	char path_copy[sizeof(dir)];
	snprintf(path_copy, sizeof(path_copy), "%s", table_path);
	snprintf(dir, sizeof(dir), "%s", dirname(path_copy));
	if (mkdir(dir, 0755) != 0 && errno != EEXIST) {
		perror(dir);
		return 2;
	}
	parse_example();

	test_example_bytes();
	test_example_core();
	test_empty_table();
	test_entry_points();
	test_file_rules();
	test_byte_rules();
	test_rename_during_enumeration();
	test_many();

	remove_table();
	printf("unit: %d checks, %d failures\n", checks, failures);
	return failures ? 1 : 0;
}
