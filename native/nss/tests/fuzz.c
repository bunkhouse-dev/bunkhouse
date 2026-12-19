/*
 * libFuzzer target for the reader core. Each input is checked as it is,
 * then again with its size and checksum set right, so that the fuzzer
 * reaches the checks made at each use. Whatever the bytes, the core may
 * refuse them but must not read outside them or write outside the buffer it
 * was given.
 */
#include "../src/table.h"
#include "gen.h"

#include <stdlib.h>
#include <string.h>

static char buf[4096];
static const size_t sizes[] = {0, 1, 7, 40, 100, 4096};

static void exercise(const struct bh_table *t)
{
	struct passwd pw;
	struct group gr;
	uint32_t rec, at, count;

	uint32_t na = t->accounts < 64 ? t->accounts : 64;
	for (uint32_t r = 0; r < na; r++) {
		int valid = bh_account_valid(t, r) == BH_OK;
		for (size_t i = 0; i < sizeof(sizes) / sizeof(sizes[0]); i++)
			if (bh_fill_passwd(t, r, &pw, buf, sizes[i]) == BH_OK &&
			    valid) {
				char name[256];
				size_t n = strlen(pw.pw_name);
				if (n < sizeof(name)) {
					memcpy(name, pw.pw_name, n + 1);
					bh_account_by_name(t, name, &rec);
				}
				bh_account_by_uid(t, pw.pw_uid, &rec);
			}
		if (bh_account_groups(t, r, &at, &count) == BH_OK)
			for (uint32_t k = 0; k < count && k < 64; k++)
				(void)bh_list_entry(t, at + k);
	}
	uint32_t ng = t->groups < 64 ? t->groups : 64;
	for (uint32_t r = 0; r < ng; r++) {
		int valid = bh_group_valid(t, r) == BH_OK;
		for (size_t i = 0; i < sizeof(sizes) / sizeof(sizes[0]); i++)
			if (bh_fill_group(t, r, &gr, buf + (i & 1), sizes[i] -
				(sizes[i] && (i & 1))) == BH_OK && valid) {
				char name[256];
				size_t n = strlen(gr.gr_name);
				for (char **m = gr.gr_mem; *m; m++)
					(void)strlen(*m);
				if (n < sizeof(name)) {
					memcpy(name, gr.gr_name, n + 1);
					bh_group_by_name(t, name, &rec);
				}
				bh_group_by_gid(t, gr.gr_gid, &rec);
			}
	}
	static const char *const names[] = {"", "sarah", "bunkhouse-people",
					     "zzzzzzzz"};
	for (size_t i = 0; i < sizeof(names) / sizeof(names[0]); i++) {
		bh_account_by_name(t, names[i], &rec);
		bh_group_by_name(t, names[i], &rec);
	}
	static const uint32_t ids[] = {0, 10042, 40000, 0xffffffffu};
	for (size_t i = 0; i < sizeof(ids) / sizeof(ids[0]); i++) {
		bh_account_by_uid(t, ids[i], &rec);
		bh_group_by_gid(t, ids[i], &rec);
	}
}

int LLVMFuzzerTestOneInput(const unsigned char *data, size_t size);

int LLVMFuzzerTestOneInput(const unsigned char *data, size_t size)
{
	if (size > (1u << 20))
		return 0;
	/* An exact copy, so that a read past the end is caught. */
	unsigned char *b = malloc(size ? size : 1);
	if (b == NULL)
		return 0;
	if (size)
		memcpy(b, data, size);
	struct bh_table t;
	if (bh_table_check(&t, b, size) == BH_FAULT_NONE)
		exercise(&t);
	if (size >= BH_HEADER_SIZE) {
		gen_seal(b, size);
		if (bh_table_check(&t, b, size) == BH_FAULT_NONE)
			exercise(&t);
	}
	free(b);
	return 0;
}
