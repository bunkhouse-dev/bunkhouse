/*
 * A table generator for tests, following C4, "Layout" and "What the writer
 * guarantees", so that the same content gives the same bytes.
 */
#include "gen.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void *xalloc(size_t n)
{
	void *p = calloc(n ? n : 1, 1);
	if (p == NULL) {
		perror("gen");
		exit(2);
	}
	return p;
}

uint32_t gen_get32(const unsigned char *p)
{
	return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 |
	       (uint32_t)p[3] << 24;
}

void gen_put32(unsigned char *p, uint32_t v)
{
	p[0] = (unsigned char)v;
	p[1] = (unsigned char)(v >> 8);
	p[2] = (unsigned char)(v >> 16);
	p[3] = (unsigned char)(v >> 24);
}

uint32_t gen_crc32(const unsigned char *p, size_t len)
{
	uint32_t c = 0xffffffffu;
	for (size_t i = 0; i < len; i++) {
		c ^= p[i];
		for (int k = 0; k < 8; k++)
			c = (c >> 1) ^ (0xEDB88320u & (0u - (c & 1)));
	}
	return ~c;
}

void gen_seal(unsigned char *buf, size_t len)
{
	gen_put32(buf + 12, (uint32_t)len);
	gen_put32(buf + 16, 0);
	gen_put32(buf + 16, gen_crc32(buf, len));
}

/* --- The string pool: each distinct string once, in order of first use --- */

struct pool {
	unsigned char *bytes;
	size_t len, cap;
	/* An open-addressing set of offsets, keyed by the string. */
	uint32_t *slots; /* offset + 1, or 0 for empty */
	size_t nslots, used;
};

static size_t hash(const char *s)
{
	size_t h = 1469598103934665603u;
	for (; *s; s++)
		h = (h ^ (unsigned char)*s) * 1099511628211u;
	return h;
}

static void pool_rehash(struct pool *p)
{
	size_t n = p->nslots ? 2 * p->nslots : 1024;
	uint32_t *slots = xalloc(n * sizeof(*slots));
	for (size_t i = 0; i < p->nslots; i++) {
		if (!p->slots[i])
			continue;
		const char *s = (const char *)p->bytes + p->slots[i] - 1;
		size_t j = hash(s) & (n - 1);
		while (slots[j])
			j = (j + 1) & (n - 1);
		slots[j] = p->slots[i];
	}
	free(p->slots);
	p->slots = slots;
	p->nslots = n;
}

static uint32_t pool_intern(struct pool *p, const char *s)
{
	if (2 * (p->used + 1) > p->nslots)
		pool_rehash(p);
	size_t j = hash(s) & (p->nslots - 1);
	while (p->slots[j]) {
		if (strcmp((const char *)p->bytes + p->slots[j] - 1, s) == 0)
			return p->slots[j] - 1;
		j = (j + 1) & (p->nslots - 1);
	}
	size_t n = strlen(s) + 1;
	if (p->len + n > p->cap) {
		size_t cap = p->cap ? p->cap : 4096;
		while (cap < p->len + n)
			cap *= 2;
		unsigned char *b = xalloc(cap);
		if (p->len)
			memcpy(b, p->bytes, p->len);
		free(p->bytes);
		p->bytes = b;
		p->cap = cap;
	}
	uint32_t off = (uint32_t)p->len;
	memcpy(p->bytes + p->len, s, n);
	p->len += n;
	p->slots[j] = off + 1;
	p->used++;
	return off;
}

/* --- Sorting --- */

static const struct gen_account *sort_acc;
static const struct gen_group *sort_grp;
static const char *const *sort_names;

static int by_acc_name(const void *a, const void *b)
{
	return strcmp(sort_acc[*(const size_t *)a].name,
		      sort_acc[*(const size_t *)b].name);
}

static int by_grp_name(const void *a, const void *b)
{
	return strcmp(sort_grp[*(const size_t *)a].name,
		      sort_grp[*(const size_t *)b].name);
}

static int by_member_name(const void *a, const void *b)
{
	return strcmp(sort_names[*(const size_t *)a],
		      sort_names[*(const size_t *)b]);
}

static int by_u32(const void *a, const void *b)
{
	uint32_t x = *(const uint32_t *)a, y = *(const uint32_t *)b;
	return x < y ? -1 : x > y;
}

/* Sorts record numbers 0..N-1 by KEYS[i]. */
static const uint32_t *sort_keys;
static int by_key(const void *a, const void *b)
{
	uint32_t x = sort_keys[*(const uint32_t *)a];
	uint32_t y = sort_keys[*(const uint32_t *)b];
	return x < y ? -1 : x > y;
}

unsigned char *gen_table(const struct gen_account *accounts, size_t na,
			 const struct gen_group *groups, size_t ng, size_t *len)
{
	/* Records sorted by name. */
	size_t *ao = xalloc(na * sizeof(*ao)), *go = xalloc(ng * sizeof(*go));
	for (size_t i = 0; i < na; i++)
		ao[i] = i;
	for (size_t i = 0; i < ng; i++)
		go[i] = i;
	sort_acc = accounts;
	qsort(ao, na, sizeof(*ao), by_acc_name);
	sort_grp = groups;
	qsort(go, ng, sizeof(*go), by_grp_name);

	/* The pool, in order of first use. */
	struct pool pool = {0};
	uint32_t *astr = xalloc(na * 4 * sizeof(*astr));
	uint32_t *gname = xalloc(ng * sizeof(*gname));
	for (size_t r = 0; r < na; r++) {
		const struct gen_account *a = &accounts[ao[r]];
		astr[4 * r + 0] = pool_intern(&pool, a->name);
		astr[4 * r + 1] = pool_intern(&pool, a->gecos);
		astr[4 * r + 2] = pool_intern(&pool, a->home);
		astr[4 * r + 3] = pool_intern(&pool, a->shell);
	}
	for (size_t r = 0; r < ng; r++)
		gname[r] = pool_intern(&pool, groups[go[r]].name);
	if (pool.len == 0)
		pool_intern(&pool, ""); /* at least one byte */

	/* Each account's GIDs: those of the groups that list it. */
	uint32_t **agids = xalloc(na * sizeof(*agids));
	size_t *acount = xalloc(na * sizeof(*acount));
	size_t members_total = 0;
	for (size_t r = 0; r < ng; r++)
		members_total += groups[go[r]].nmembers;
	uint32_t *gidbuf = xalloc(members_total * sizeof(*gidbuf));
	{
		/* Count first, then fill. */
		for (size_t r = 0; r < ng; r++) {
			const struct gen_group *g = &groups[go[r]];
			for (size_t m = 0; m < g->nmembers; m++) {
				struct gen_account key = {.name = g->members[m]};
				sort_acc = accounts;
				size_t lo = 0, hi = na;
				while (lo < hi) {
					size_t mid = (lo + hi) / 2;
					int c = strcmp(key.name,
						       accounts[ao[mid]].name);
					if (c == 0) {
						acount[mid]++;
						break;
					}
					if (c < 0)
						hi = mid;
					else
						lo = mid + 1;
				}
			}
		}
		size_t at = 0;
		for (size_t r = 0; r < na; r++) {
			agids[r] = gidbuf + at;
			at += acount[r];
			acount[r] = 0;
		}
		for (size_t r = 0; r < ng; r++) {
			const struct gen_group *g = &groups[go[r]];
			for (size_t m = 0; m < g->nmembers; m++) {
				size_t lo = 0, hi = na;
				while (lo < hi) {
					size_t mid = (lo + hi) / 2;
					int c = strcmp(g->members[m],
						       accounts[ao[mid]].name);
					if (c == 0) {
						agids[mid][acount[mid]++] = g->gid;
						break;
					}
					if (c < 0)
						hi = mid;
					else
						lo = mid + 1;
				}
			}
		}
		for (size_t r = 0; r < na; r++)
			qsort(agids[r], acount[r], sizeof(uint32_t), by_u32);
	}

	/* The lists section: accounts' lists, then groups' lists. */
	size_t w = 0;
	for (size_t r = 0; r < na; r++)
		w += acount[r];
	w += members_total;
	uint32_t *lists = xalloc(w * sizeof(*lists));
	uint32_t *aat = xalloc(na * sizeof(*aat));
	uint32_t *gat = xalloc(ng * sizeof(*gat));
	size_t k = 0;
	for (size_t r = 0; r < na; r++) {
		aat[r] = acount[r] ? (uint32_t)k : 0;
		for (size_t i = 0; i < acount[r]; i++)
			lists[k++] = agids[r][i];
	}
	for (size_t r = 0; r < ng; r++) {
		const struct gen_group *g = &groups[go[r]];
		gat[r] = g->nmembers ? (uint32_t)k : 0;
		size_t *mo = xalloc(g->nmembers * sizeof(*mo));
		for (size_t m = 0; m < g->nmembers; m++)
			mo[m] = m;
		sort_names = g->members;
		qsort(mo, g->nmembers, sizeof(*mo), by_member_name);
		for (size_t m = 0; m < g->nmembers; m++)
			lists[k++] = pool_intern(&pool, g->members[mo[m]]);
		free(mo);
	}

	/* The indexes: record numbers in order of UID and of GID. */
	uint32_t *keys = xalloc((na > ng ? na : ng) * sizeof(*keys));
	uint32_t *uidx = xalloc(na * sizeof(*uidx));
	uint32_t *gidx = xalloc(ng * sizeof(*gidx));
	for (size_t r = 0; r < na; r++) {
		keys[r] = accounts[ao[r]].uid;
		uidx[r] = (uint32_t)r;
	}
	sort_keys = keys;
	qsort(uidx, na, sizeof(*uidx), by_key);
	for (size_t r = 0; r < ng; r++) {
		keys[r] = groups[go[r]].gid;
		gidx[r] = (uint32_t)r;
	}
	qsort(gidx, ng, sizeof(*gidx), by_key);

	/* The file. */
	size_t size = 32 + 40 * na + 20 * ng + 4 * w + pool.len;
	unsigned char *buf = xalloc(size), *p = buf;
	memcpy(p, "BHNSSTBL", 8);
	gen_put32(p + 8, 1);
	gen_put32(p + 20, (uint32_t)na);
	gen_put32(p + 24, (uint32_t)ng);
	gen_put32(p + 28, (uint32_t)w);
	p += 32;
	for (size_t r = 0; r < na; r++, p += 36) {
		const struct gen_account *a = &accounts[ao[r]];
		uint32_t f[9] = {astr[4 * r], a->uid, a->gid,
				 astr[4 * r + 1], astr[4 * r + 2],
				 astr[4 * r + 3], a->login, aat[r],
				 (uint32_t)acount[r]};
		for (int i = 0; i < 9; i++)
			gen_put32(p + 4 * i, f[i]);
	}
	for (size_t r = 0; r < na; r++, p += 4)
		gen_put32(p, uidx[r]);
	for (size_t r = 0; r < ng; r++, p += 16) {
		const struct gen_group *g = &groups[go[r]];
		gen_put32(p, gname[r]);
		gen_put32(p + 4, g->gid);
		gen_put32(p + 8, gat[r]);
		gen_put32(p + 12, (uint32_t)g->nmembers);
	}
	for (size_t r = 0; r < ng; r++, p += 4)
		gen_put32(p, gidx[r]);
	for (size_t i = 0; i < w; i++, p += 4)
		gen_put32(p, lists[i]);
	memcpy(p, pool.bytes, pool.len);
	gen_seal(buf, size);

	free(ao);
	free(go);
	free(astr);
	free(gname);
	free(agids);
	free(acount);
	free(gidbuf);
	free(lists);
	free(aat);
	free(gat);
	free(keys);
	free(uidx);
	free(gidx);
	free(pool.bytes);
	free(pool.slots);
	*len = size;
	return buf;
}
