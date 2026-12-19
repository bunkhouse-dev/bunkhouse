/*
 * The reader core of C4, "The table".
 */
#define _GNU_SOURCE
#include "table.h"

#include <fcntl.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

/* --- CRC-32 (C4: polynomial 0xEDB88320, reflected, both ends inverted) --- */

/* Slicing-by-8 tables, filled once when the library is loaded, before any
   thread can call into it. */
static uint32_t crc_tab[8][256];

__attribute__((constructor)) static void crc_init(void)
{
	for (uint32_t i = 0; i < 256; i++) {
		uint32_t c = i;
		for (int k = 0; k < 8; k++)
			c = (c & 1) ? 0xEDB88320u ^ (c >> 1) : c >> 1;
		crc_tab[0][i] = c;
	}
	for (uint32_t i = 0; i < 256; i++)
		for (int k = 1; k < 8; k++)
			crc_tab[k][i] = (crc_tab[k - 1][i] >> 8) ^
					crc_tab[0][crc_tab[k - 1][i] & 0xff];
}

static uint32_t le32(const unsigned char *p)
{
	return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 |
	       (uint32_t)p[3] << 24;
}

static uint32_t crc_update(uint32_t c, const unsigned char *p, size_t n)
{
	while (n >= 8) {
		uint32_t a = c ^ le32(p);
		uint32_t b = le32(p + 4);
		c = crc_tab[7][a & 0xff] ^ crc_tab[6][(a >> 8) & 0xff] ^
		    crc_tab[5][(a >> 16) & 0xff] ^ crc_tab[4][a >> 24] ^
		    crc_tab[3][b & 0xff] ^ crc_tab[2][(b >> 8) & 0xff] ^
		    crc_tab[1][(b >> 16) & 0xff] ^ crc_tab[0][b >> 24];
		p += 8;
		n -= 8;
	}
	while (n--)
		c = crc_tab[0][(c ^ *p++) & 0xff] ^ (c >> 8);
	return c;
}

uint32_t bh_crc32(const unsigned char *p, size_t len, int header)
{
	static const unsigned char zero[4];
	uint32_t c = 0xffffffffu;
	if (header && len >= 20) {
		/* C4, "The header": computed with the checksum's 4 bytes as zero. */
		c = crc_update(c, p, 16);
		c = crc_update(c, zero, 4);
		c = crc_update(c, p + 20, len - 20);
	} else {
		c = crc_update(c, p, len);
	}
	return ~c;
}

/* --- Checking a table --- */

enum bh_fault bh_table_check(struct bh_table *t, const unsigned char *data,
			     size_t size)
{
	memset(t, 0, sizeof(*t));
	/* Step 2: at least 32 bytes, the magic, version 1. */
	if (size < BH_HEADER_SIZE)
		return BH_FAULT_SHORT;
	if ((uint64_t)size > BH_TABLE_MAX_SIZE)
		return BH_FAULT_TOO_LARGE;
	if (memcmp(data, "BHNSSTBL", 8) != 0)
		return BH_FAULT_MAGIC;
	if (le32(data + 8) != 1)
		return BH_FAULT_VERSION;
	/* Step 3: the header's size equals the size of the file. */
	if ((uint64_t)le32(data + 12) != (uint64_t)size)
		return BH_FAULT_SIZE;
	/* Step 4: 32 + 40A + 20G + 4W < size, in 64 bits so that it cannot
	   wrap; what is left is the pool and its last byte is zero. */
	uint32_t a = le32(data + 20), g = le32(data + 24), w = le32(data + 28);
	uint64_t end = (uint64_t)BH_HEADER_SIZE + 40 * (uint64_t)a +
		       20 * (uint64_t)g + 4 * (uint64_t)w;
	if (end >= (uint64_t)size)
		return BH_FAULT_COUNTS;
	if (data[size - 1] != 0)
		return BH_FAULT_POOL;
	/* Step 5: the checksum. */
	if (bh_crc32(data, size, 1) != le32(data + 16))
		return BH_FAULT_CHECKSUM;

	t->data = data;
	t->size = size;
	t->accounts = a;
	t->groups = g;
	t->entries = w;
	t->uid_index_at = BH_HEADER_SIZE + (size_t)BH_ACCOUNT_SIZE * a;
	t->group_at = t->uid_index_at + (size_t)4 * a;
	t->gid_index_at = t->group_at + (size_t)BH_GROUP_SIZE * g;
	t->lists_at = t->gid_index_at + (size_t)4 * g;
	t->pool_at = t->lists_at + (size_t)4 * w;
	t->pool_size = size - t->pool_at;
	return BH_FAULT_NONE;
}

enum bh_fault bh_table_open(struct bh_table *t, const char *path)
{
	memset(t, 0, sizeof(*t));
	/* C4: open without following a symbolic link in the last part of the
	   path. O_NONBLOCK keeps a FIFO from blocking the open; it is refused
	   below as not a regular file. */
	int fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK |
				    O_NOCTTY);
	if (fd < 0)
		return BH_FAULT_OPEN;
	/* C4: the checks are on the opened file, not the path. */
	struct stat st;
	enum bh_fault f = BH_FAULT_NONE;
	if (fstat(fd, &st) != 0)
		f = BH_FAULT_OPEN;
	else if (!S_ISREG(st.st_mode))
		f = BH_FAULT_NOT_REGULAR;
	else if (st.st_uid != 0)
		f = BH_FAULT_OWNER;
	else if (st.st_mode & (S_IWGRP | S_IWOTH))
		f = BH_FAULT_MODE;
	/* C4: the size is checked before the content is read. */
	else if (st.st_size < 0 || (uint64_t)st.st_size > BH_TABLE_MAX_SIZE)
		f = BH_FAULT_TOO_LARGE;
	else if ((uint64_t)st.st_size < BH_HEADER_SIZE)
		f = BH_FAULT_SHORT;
	if (f != BH_FAULT_NONE) {
		close(fd);
		return f;
	}
	size_t size = (size_t)st.st_size;
	void *m = mmap(NULL, size, PROT_READ, MAP_PRIVATE | MAP_POPULATE, fd, 0);
	close(fd);
	if (m == MAP_FAILED)
		return BH_FAULT_MAP;
	f = bh_table_check(t, m, size);
	if (f != BH_FAULT_NONE) {
		munmap(m, size);
		memset(t, 0, sizeof(*t));
		return f;
	}
	t->mapped = 1;
	return BH_FAULT_NONE;
}

void bh_table_close(struct bh_table *t)
{
	if (t->mapped)
		munmap((void *)t->data, t->size);
	memset(t, 0, sizeof(*t));
}

/* --- Reading records, with C4's checks at each use --- */

static uint32_t account_field(const struct bh_table *t, uint32_t rec, int k)
{
	return le32(t->data + BH_HEADER_SIZE + (size_t)rec * BH_ACCOUNT_SIZE +
		    4 * (size_t)k);
}

static uint32_t group_field(const struct bh_table *t, uint32_t rec, int k)
{
	return le32(t->data + t->group_at + (size_t)rec * BH_GROUP_SIZE +
		    4 * (size_t)k);
}

enum { A_NAME, A_UID, A_GID, A_GECOS, A_HOME, A_SHELL, A_LOGIN, A_AT, A_COUNT };
enum { G_NAME, G_GID, G_AT, G_COUNT };

/* C4: a string's offset is inside the pool. The search for its end is
   bounded by the pool too. */
static enum bh_status pool_string(const struct bh_table *t, uint32_t off,
				  const char **s, size_t *len)
{
	if ((size_t)off >= t->pool_size)
		return BH_BROKEN;
	const char *p = (const char *)t->data + t->pool_at + off;
	const char *z = memchr(p, 0, t->pool_size - off);
	if (z == NULL)
		return BH_BROKEN;
	*s = p;
	*len = (size_t)(z - p);
	return BH_OK;
}

/* C4: a list lies wholly inside the lists section. */
static enum bh_status list_inside(const struct bh_table *t, uint32_t at,
				  uint32_t count)
{
	return (uint64_t)at + count <= t->entries ? BH_OK : BH_BROKEN;
}

uint32_t bh_list_entry(const struct bh_table *t, uint32_t i)
{
	return le32(t->data + t->lists_at + 4 * (size_t)i);
}

/* Names compare by their bytes (C4, "Sorted means strictly increasing"). */
static int name_cmp(const char *key, size_t klen, const char *s, size_t slen)
{
	int c = memcmp(key, s, klen < slen ? klen : slen);
	if (c != 0)
		return c;
	return klen < slen ? -1 : klen > slen ? 1 : 0;
}

enum bh_status bh_account_valid(const struct bh_table *t, uint32_t rec)
{
	static const int strings[] = {A_NAME, A_GECOS, A_HOME, A_SHELL};
	const char *s;
	size_t len;
	if (rec >= t->accounts)
		return BH_BROKEN;
	for (size_t i = 0; i < sizeof(strings) / sizeof(strings[0]); i++)
		if (pool_string(t, account_field(t, rec, strings[i]), &s, &len))
			return BH_BROKEN;
	/* C4: no other value than 1 and 2 is valid for login. */
	uint32_t login = account_field(t, rec, A_LOGIN);
	if (login != 1 && login != 2)
		return BH_BROKEN;
	return list_inside(t, account_field(t, rec, A_AT),
			   account_field(t, rec, A_COUNT));
}

enum bh_status bh_group_valid(const struct bh_table *t, uint32_t rec)
{
	const char *s;
	size_t len;
	if (rec >= t->groups)
		return BH_BROKEN;
	if (pool_string(t, group_field(t, rec, G_NAME), &s, &len))
		return BH_BROKEN;
	uint32_t at = group_field(t, rec, G_AT);
	uint32_t count = group_field(t, rec, G_COUNT);
	if (list_inside(t, at, count))
		return BH_BROKEN;
	for (uint32_t i = 0; i < count; i++)
		if (pool_string(t, bh_list_entry(t, at + i), &s, &len))
			return BH_BROKEN;
	return BH_OK;
}

enum bh_status bh_account_by_name(const struct bh_table *t, const char *name,
				  uint32_t *rec)
{
	size_t klen = strlen(name);
	uint32_t lo = 0, hi = t->accounts;
	while (lo < hi) {
		uint32_t mid = lo + (hi - lo) / 2;
		const char *s;
		size_t len;
		if (pool_string(t, account_field(t, mid, A_NAME), &s, &len))
			return BH_BROKEN;
		int c = name_cmp(name, klen, s, len);
		if (c == 0) {
			*rec = mid;
			return bh_account_valid(t, mid);
		}
		if (c < 0)
			hi = mid;
		else
			lo = mid + 1;
	}
	return BH_NOTFOUND;
}

enum bh_status bh_account_by_uid(const struct bh_table *t, uint32_t uid,
				 uint32_t *rec)
{
	uint32_t lo = 0, hi = t->accounts;
	while (lo < hi) {
		uint32_t mid = lo + (hi - lo) / 2;
		/* C4: a record number in an index is below A. */
		uint32_t r = le32(t->data + t->uid_index_at + 4 * (size_t)mid);
		if (r >= t->accounts)
			return BH_BROKEN;
		uint32_t v = account_field(t, r, A_UID);
		if (v == uid) {
			*rec = r;
			return bh_account_valid(t, r);
		}
		if (uid < v)
			hi = mid;
		else
			lo = mid + 1;
	}
	return BH_NOTFOUND;
}

enum bh_status bh_group_by_name(const struct bh_table *t, const char *name,
				uint32_t *rec)
{
	size_t klen = strlen(name);
	uint32_t lo = 0, hi = t->groups;
	while (lo < hi) {
		uint32_t mid = lo + (hi - lo) / 2;
		const char *s;
		size_t len;
		if (pool_string(t, group_field(t, mid, G_NAME), &s, &len))
			return BH_BROKEN;
		int c = name_cmp(name, klen, s, len);
		if (c == 0) {
			*rec = mid;
			return bh_group_valid(t, mid);
		}
		if (c < 0)
			hi = mid;
		else
			lo = mid + 1;
	}
	return BH_NOTFOUND;
}

enum bh_status bh_group_by_gid(const struct bh_table *t, uint32_t gid,
			       uint32_t *rec)
{
	uint32_t lo = 0, hi = t->groups;
	while (lo < hi) {
		uint32_t mid = lo + (hi - lo) / 2;
		/* C4: a record number in an index is below G. */
		uint32_t r = le32(t->data + t->gid_index_at + 4 * (size_t)mid);
		if (r >= t->groups)
			return BH_BROKEN;
		uint32_t v = group_field(t, r, G_GID);
		if (v == gid) {
			*rec = r;
			return bh_group_valid(t, r);
		}
		if (gid < v)
			hi = mid;
		else
			lo = mid + 1;
	}
	return BH_NOTFOUND;
}

enum bh_status bh_account_groups(const struct bh_table *t, uint32_t rec,
				 uint32_t *at, uint32_t *count)
{
	if (rec >= t->accounts)
		return BH_BROKEN;
	*at = account_field(t, rec, A_AT);
	*count = account_field(t, rec, A_COUNT);
	return list_inside(t, *at, *count);
}

/* --- Writing answers into the caller's buffer --- */

/* Copies LEN bytes and a zero into BUF at *USED, if they fit in BUFLEN. */
static char *put(char *buf, size_t buflen, size_t *used, const char *s,
		 size_t len)
{
	if (buflen - *used < len + 1 || len + 1 == 0)
		return NULL;
	char *out = buf + *used;
	memcpy(out, s, len);
	out[len] = '\0';
	*used += len + 1;
	return out;
}

enum bh_status bh_fill_passwd(const struct bh_table *t, uint32_t rec,
			      struct passwd *pw, char *buf, size_t buflen)
{
	const char *name, *gecos, *home, *shell;
	size_t nl, gl, hl, sl;
	if (rec >= t->accounts ||
	    pool_string(t, account_field(t, rec, A_NAME), &name, &nl) ||
	    pool_string(t, account_field(t, rec, A_GECOS), &gecos, &gl) ||
	    pool_string(t, account_field(t, rec, A_HOME), &home, &hl) ||
	    pool_string(t, account_field(t, rec, A_SHELL), &shell, &sl))
		return BH_BROKEN;
	size_t used = 0;
	/* C4, "What the lookup module answers": `*` as the password. */
	if (!(pw->pw_name = put(buf, buflen, &used, name, nl)) ||
	    !(pw->pw_passwd = put(buf, buflen, &used, "*", 1)) ||
	    !(pw->pw_gecos = put(buf, buflen, &used, gecos, gl)) ||
	    !(pw->pw_dir = put(buf, buflen, &used, home, hl)) ||
	    !(pw->pw_shell = put(buf, buflen, &used, shell, sl)))
		return BH_RANGE;
	pw->pw_uid = (uid_t)account_field(t, rec, A_UID);
	pw->pw_gid = (gid_t)account_field(t, rec, A_GID);
	return BH_OK;
}

enum bh_status bh_fill_group(const struct bh_table *t, uint32_t rec,
			     struct group *gr, char *buf, size_t buflen)
{
	const char *name;
	size_t nl;
	if (rec >= t->groups ||
	    pool_string(t, group_field(t, rec, G_NAME), &name, &nl))
		return BH_BROKEN;
	uint32_t at = group_field(t, rec, G_AT);
	uint32_t count = group_field(t, rec, G_COUNT);
	if (list_inside(t, at, count))
		return BH_BROKEN;

	/* The member pointers come first, aligned, then the strings. */
	size_t pad = (size_t)(-(uintptr_t)buf) & (_Alignof(char *) - 1);
	size_t used = 0;
	if (pad > buflen)
		return BH_RANGE;
	used = pad;
	char **mem = (char **)(void *)(buf + pad);
	if ((uint64_t)count + 1 > (uint64_t)((buflen - used) / sizeof(char *)))
		return BH_RANGE;
	used += ((size_t)count + 1) * sizeof(char *);

	if (!(gr->gr_name = put(buf, buflen, &used, name, nl)) ||
	    !(gr->gr_passwd = put(buf, buflen, &used, "*", 1)))
		return BH_RANGE;
	for (uint32_t i = 0; i < count; i++) {
		const char *m;
		size_t ml;
		if (pool_string(t, bh_list_entry(t, at + i), &m, &ml))
			return BH_BROKEN;
		if (!(mem[i] = put(buf, buflen, &used, m, ml)))
			return BH_RANGE;
	}
	mem[count] = NULL;
	gr->gr_mem = mem;
	gr->gr_gid = (gid_t)group_field(t, rec, G_GID);
	return BH_OK;
}
