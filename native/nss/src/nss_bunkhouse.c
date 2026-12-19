/*
 * libnss_bunkhouse.so.2: the lookup module of C4, the C library's side.
 *
 * Every lookup opens the table, checks it and lets it go before returning
 * (C4, "One lookup uses one file"). An enumeration keeps the one table it
 * opened at its start until it ends. Nothing is read from the environment
 * or from any file other than the table.
 */
#define _GNU_SOURCE
#include "table.h"

#include <errno.h>
#include <grp.h>
#include <limits.h>
#include <nss.h>
#include <pthread.h>
#include <pwd.h>
#include <stdlib.h>
#include <string.h>

/* The path is fixed in the shipped library. A test build may name another
   one at compile time; the Makefile only does so for test programs. */
#ifdef BH_TEST_TABLE_PATH
#define BH_TABLE_PATH BH_TEST_TABLE_PATH
#else
#define BH_TABLE_PATH "/var/lib/bunkhouse/nss/table"
#endif

#define BH_EXPORT __attribute__((visibility("default")))

/* UIDs and GIDs in the table are 32-bit numbers, as on Linux. */
_Static_assert(sizeof(uid_t) == 4 && sizeof(gid_t) == 4,
	       "uid_t and gid_t are 32 bits");

#ifdef NSS_DECLARE_MODULE_FUNCTIONS
NSS_DECLARE_MODULE_FUNCTIONS(bunkhouse)
#endif

BH_EXPORT enum nss_status _nss_bunkhouse_getpwnam_r(const char *, struct passwd *,
						    char *, size_t, int *);
BH_EXPORT enum nss_status _nss_bunkhouse_getpwuid_r(uid_t, struct passwd *,
						    char *, size_t, int *);
BH_EXPORT enum nss_status _nss_bunkhouse_setpwent(int);
BH_EXPORT enum nss_status _nss_bunkhouse_getpwent_r(struct passwd *, char *,
						    size_t, int *);
BH_EXPORT enum nss_status _nss_bunkhouse_endpwent(void);
BH_EXPORT enum nss_status _nss_bunkhouse_getgrnam_r(const char *, struct group *,
						    char *, size_t, int *);
BH_EXPORT enum nss_status _nss_bunkhouse_getgrgid_r(gid_t, struct group *,
						    char *, size_t, int *);
BH_EXPORT enum nss_status _nss_bunkhouse_setgrent(int);
BH_EXPORT enum nss_status _nss_bunkhouse_getgrent_r(struct group *, char *,
						    size_t, int *);
BH_EXPORT enum nss_status _nss_bunkhouse_endgrent(void);
BH_EXPORT enum nss_status _nss_bunkhouse_initgroups_dyn(const char *, gid_t,
							long int *, long int *,
							gid_t **, long int,
							int *);

/* Turns the core's outcome into the C library's. A table that cannot be
   trusted is "unavailable" with ENOENT, the pair glibc documents for a
   missing input file; a small buffer is TRYAGAIN with ERANGE so that the
   caller retries with a larger one. SAVED is errno on entry, put back on
   success. */
static enum nss_status result(enum bh_status s, int *errnop, int saved)
{
	switch (s) {
	case BH_OK:
		errno = saved;
		return NSS_STATUS_SUCCESS;
	case BH_NOTFOUND:
		*errnop = ENOENT;
		return NSS_STATUS_NOTFOUND;
	case BH_RANGE:
		*errnop = ERANGE;
		return NSS_STATUS_TRYAGAIN;
	case BH_BROKEN:
		break;
	}
	*errnop = ENOENT;
	return NSS_STATUS_UNAVAIL;
}

/* --- Single lookups --- */

enum nss_status _nss_bunkhouse_getpwnam_r(const char *name, struct passwd *pw,
					  char *buf, size_t buflen, int *errnop)
{
	int saved = errno;
	struct bh_table t;
	if (bh_table_open(&t, BH_TABLE_PATH) != BH_FAULT_NONE)
		return result(BH_BROKEN, errnop, saved);
	uint32_t rec;
	enum bh_status s = bh_account_by_name(&t, name, &rec);
	if (s == BH_OK)
		s = bh_fill_passwd(&t, rec, pw, buf, buflen);
	bh_table_close(&t);
	return result(s, errnop, saved);
}

enum nss_status _nss_bunkhouse_getpwuid_r(uid_t uid, struct passwd *pw,
					  char *buf, size_t buflen, int *errnop)
{
	int saved = errno;
	struct bh_table t;
	if (bh_table_open(&t, BH_TABLE_PATH) != BH_FAULT_NONE)
		return result(BH_BROKEN, errnop, saved);
	uint32_t rec;
	enum bh_status s = bh_account_by_uid(&t, (uint32_t)uid, &rec);
	if (s == BH_OK)
		s = bh_fill_passwd(&t, rec, pw, buf, buflen);
	bh_table_close(&t);
	return result(s, errnop, saved);
}

enum nss_status _nss_bunkhouse_getgrnam_r(const char *name, struct group *gr,
					  char *buf, size_t buflen, int *errnop)
{
	int saved = errno;
	struct bh_table t;
	if (bh_table_open(&t, BH_TABLE_PATH) != BH_FAULT_NONE)
		return result(BH_BROKEN, errnop, saved);
	uint32_t rec;
	enum bh_status s = bh_group_by_name(&t, name, &rec);
	if (s == BH_OK)
		s = bh_fill_group(&t, rec, gr, buf, buflen);
	bh_table_close(&t);
	return result(s, errnop, saved);
}

enum nss_status _nss_bunkhouse_getgrgid_r(gid_t gid, struct group *gr,
					  char *buf, size_t buflen, int *errnop)
{
	int saved = errno;
	struct bh_table t;
	if (bh_table_open(&t, BH_TABLE_PATH) != BH_FAULT_NONE)
		return result(BH_BROKEN, errnop, saved);
	uint32_t rec;
	enum bh_status s = bh_group_by_gid(&t, (uint32_t)gid, &rec);
	if (s == BH_OK)
		s = bh_fill_group(&t, rec, gr, buf, buflen);
	bh_table_close(&t);
	return result(s, errnop, saved);
}

/* --- The groups of an account --- */

/* glibc's interface: append to (*groupsp)[*start..], enlarging the array
   with realloc when it is full, up to LIMIT entries when LIMIT > 0. The
   primary group GROUP is left out, as is a GID already in the array. This is
   the one place the module allocates (C4, "What the lookup module
   answers"). */
enum nss_status _nss_bunkhouse_initgroups_dyn(const char *user, gid_t group,
					      long int *start, long int *size,
					      gid_t **groupsp, long int limit,
					      int *errnop)
{
	int saved = errno;
	struct bh_table t;
	if (bh_table_open(&t, BH_TABLE_PATH) != BH_FAULT_NONE)
		return result(BH_BROKEN, errnop, saved);
	uint32_t rec, at, count;
	enum bh_status s = bh_account_by_name(&t, user, &rec);
	if (s == BH_OK)
		s = bh_account_groups(&t, rec, &at, &count);
	if (s != BH_OK) {
		bh_table_close(&t);
		return result(s, errnop, saved);
	}

	gid_t *groups = *groupsp;
	for (uint32_t i = 0; i < count; i++) {
		gid_t gid = (gid_t)bh_list_entry(&t, at + i);
		if (gid == group)
			continue;
		long int k;
		for (k = 0; k < *start; k++)
			if (groups[k] == gid)
				break;
		if (k < *start)
			continue;
		if (*start >= *size) {
			if (limit > 0 && *size >= limit)
				break;
			long int newsize = *size > 0 ? *size : 1;
			newsize = newsize <= LONG_MAX / 2 ? 2 * newsize : LONG_MAX;
			if (limit > 0 && newsize > limit)
				newsize = limit;
			gid_t *grown = NULL;
			if ((unsigned long)newsize <= SIZE_MAX / sizeof(gid_t))
				grown = realloc(groups, (size_t)newsize *
								sizeof(gid_t));
			if (grown == NULL) {
				bh_table_close(&t);
				*errnop = ENOMEM;
				return NSS_STATUS_TRYAGAIN;
			}
			*groupsp = groups = grown;
			*size = newsize;
		}
		groups[(*start)++] = gid;
	}
	bh_table_close(&t);
	return result(BH_OK, errnop, saved);
}

/* --- Enumerations --- */

/* One enumeration's state: the table opened at its start, kept until it
   ends (C4, "One lookup uses one file"), and the next record. */
struct bh_enum {
	pthread_mutex_t lock;
	int open;
	struct bh_table t;
	uint32_t next;
};

static struct bh_enum pw_enum = {.lock = PTHREAD_MUTEX_INITIALIZER};
static struct bh_enum gr_enum = {.lock = PTHREAD_MUTEX_INITIALIZER};

/* A fork while another thread holds a lock would leave it held in the
   child. Taking both around fork leaves them free on both sides. */
static void fork_prepare(void)
{
	pthread_mutex_lock(&pw_enum.lock);
	pthread_mutex_lock(&gr_enum.lock);
}

static void fork_release(void)
{
	pthread_mutex_unlock(&gr_enum.lock);
	pthread_mutex_unlock(&pw_enum.lock);
}

__attribute__((constructor)) static void bh_register_fork(void)
{
	pthread_atfork(fork_prepare, fork_release, fork_release);
}

/* The lock is held with cancellation off. Opening a table calls open()
   and close(), which are cancellation points, and glibc does not turn
   cancellation off around the module: a thread cancelled there would
   leave the lock held, and every later enumeration and every fork of the
   process would wait for it for ever. */
static int enum_lock(struct bh_enum *e)
{
	int state;
	pthread_setcancelstate(PTHREAD_CANCEL_DISABLE, &state);
	pthread_mutex_lock(&e->lock);
	return state;
}

static void enum_unlock(struct bh_enum *e, int state)
{
	pthread_mutex_unlock(&e->lock);
	pthread_setcancelstate(state, NULL);
}

static void enum_stop(struct bh_enum *e)
{
	if (e->open)
		bh_table_close(&e->t);
	e->open = 0;
	e->next = 0;
}

/* Opens a table for a new enumeration. Every record it will give is
   checked first, so that an enumeration serves either all of a table or
   nothing from it. */
static enum bh_status enum_start(struct bh_enum *e, int groups)
{
	enum_stop(e);
	if (bh_table_open(&e->t, BH_TABLE_PATH) != BH_FAULT_NONE)
		return BH_BROKEN;
	uint32_t n = groups ? e->t.groups : e->t.accounts;
	for (uint32_t r = 0; r < n; r++) {
		enum bh_status s = groups ? bh_group_valid(&e->t, r)
					  : bh_account_valid(&e->t, r);
		if (s != BH_OK) {
			bh_table_close(&e->t);
			return BH_BROKEN;
		}
	}
	e->open = 1;
	return BH_OK;
}

static enum nss_status enum_set(struct bh_enum *e, int groups)
{
	int saved = errno;
	int state = enum_lock(e);
	enum bh_status s = enum_start(e, groups);
	enum_unlock(e, state);
	errno = saved;
	return s == BH_OK ? NSS_STATUS_SUCCESS : NSS_STATUS_UNAVAIL;
}

static enum nss_status enum_end(struct bh_enum *e)
{
	int saved = errno;
	int state = enum_lock(e);
	enum_stop(e);
	enum_unlock(e, state);
	errno = saved;
	return NSS_STATUS_SUCCESS;
}

/* Gives the next record. A buffer that is too small leaves the record to
   be given again. */
static enum nss_status enum_next(struct bh_enum *e, int groups, void *out,
				 char *buf, size_t buflen, int *errnop)
{
	int saved = errno;
	int state = enum_lock(e);
	enum bh_status s = BH_OK;
	if (!e->open)
		s = enum_start(e, groups);
	if (s == BH_OK) {
		uint32_t n = groups ? e->t.groups : e->t.accounts;
		if (e->next >= n)
			s = BH_NOTFOUND;
		else if (groups)
			s = bh_fill_group(&e->t, e->next, out, buf, buflen);
		else
			s = bh_fill_passwd(&e->t, e->next, out, buf, buflen);
		if (s == BH_OK)
			e->next++;
	}
	enum_unlock(e, state);
	return result(s, errnop, saved);
}

enum nss_status _nss_bunkhouse_setpwent(int stayopen)
{
	(void)stayopen;
	return enum_set(&pw_enum, 0);
}

enum nss_status _nss_bunkhouse_getpwent_r(struct passwd *pw, char *buf,
					  size_t buflen, int *errnop)
{
	return enum_next(&pw_enum, 0, pw, buf, buflen, errnop);
}

enum nss_status _nss_bunkhouse_endpwent(void)
{
	return enum_end(&pw_enum);
}

enum nss_status _nss_bunkhouse_setgrent(int stayopen)
{
	(void)stayopen;
	return enum_set(&gr_enum, 1);
}

enum nss_status _nss_bunkhouse_getgrent_r(struct group *gr, char *buf,
					  size_t buflen, int *errnop)
{
	return enum_next(&gr_enum, 1, gr, buf, buflen, errnop);
}

enum nss_status _nss_bunkhouse_endgrent(void)
{
	return enum_end(&gr_enum);
}
