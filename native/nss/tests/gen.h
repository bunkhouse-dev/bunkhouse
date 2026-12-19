/*
 * A table generator for tests: writes the bytes C4 ("What the writer
 * guarantees") requires for a set of accounts and groups. It shares no code
 * with the reader, its CRC-32 included.
 */
#ifndef BH_GEN_H
#define BH_GEN_H

#include <stddef.h>
#include <stdint.h>

struct gen_account {
	const char *name;
	uint32_t uid;
	uint32_t gid;
	const char *gecos;
	const char *home;
	const char *shell;
	uint32_t login;
};

struct gen_group {
	const char *name;
	uint32_t gid;
	const char *const *members;
	size_t nmembers;
};

/* Builds a table; returns a buffer from malloc and its length in *LEN.
   Accounts and groups may come in any order. Exits on allocation failure. */
unsigned char *gen_table(const struct gen_account *accounts, size_t na,
			 const struct gen_group *groups, size_t ng, size_t *len);

/* Sets the header's size to LEN and recomputes its checksum, after a test
   has changed something else. */
void gen_seal(unsigned char *buf, size_t len);

/* Reads and writes little-endian 32-bit numbers. */
uint32_t gen_get32(const unsigned char *p);
void gen_put32(unsigned char *p, uint32_t v);

/* Bitwise CRC-32 of zlib and gzip. */
uint32_t gen_crc32(const unsigned char *p, size_t len);

#endif
