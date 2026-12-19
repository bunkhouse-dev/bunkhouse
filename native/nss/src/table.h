/*
 * The reader core: checks a table of C4 ("The table") and answers from it.
 *
 * Nothing here allocates memory. A table is either a file mapped read-only by
 * bh_table_open or bytes the caller holds, checked by bh_table_check.
 */
#ifndef BH_TABLE_H
#define BH_TABLE_H

#include <grp.h>
#include <pwd.h>
#include <stddef.h>
#include <stdint.h>

/* C4, "Rules for both kinds of file": the table's largest size. */
#define BH_TABLE_MAX_SIZE ((uint64_t)64 * 1024 * 1024)

/* C4, "Layout": sizes in bytes. */
#define BH_HEADER_SIZE 32u
#define BH_ACCOUNT_SIZE 36u
#define BH_GROUP_SIZE 16u

/* The outcome of a lookup or of filling an answer. */
enum bh_status {
	BH_OK = 0,
	BH_NOTFOUND, /* the table is good and has no such entry */
	BH_BROKEN,   /* a value failed a check: the file is not trusted */
	BH_RANGE,    /* the caller's buffer is too small */
};

/* Why a file or its header was refused. Zero means accepted. */
enum bh_fault {
	BH_FAULT_NONE = 0,
	BH_FAULT_OPEN,        /* missing, a symbolic link, or not openable */
	BH_FAULT_NOT_REGULAR, /* not a regular file */
	BH_FAULT_OWNER,       /* not owned by UID 0 */
	BH_FAULT_MODE,        /* writable by its group or by others */
	BH_FAULT_TOO_LARGE,   /* larger than 64 MiB */
	BH_FAULT_SHORT,       /* smaller than the header */
	BH_FAULT_MAP,         /* the content could not be mapped */
	BH_FAULT_MAGIC,       /* the magic is not BHNSSTBL */
	BH_FAULT_VERSION,     /* the version is not 1 */
	BH_FAULT_SIZE,        /* the header's size is not the file's size */
	BH_FAULT_COUNTS,      /* the sections leave no string pool */
	BH_FAULT_POOL,        /* the pool's last byte is not zero */
	BH_FAULT_CHECKSUM,    /* the CRC-32 does not match */
};

/* A checked table. Offsets are in bytes from the start of the file. */
struct bh_table {
	const unsigned char *data;
	size_t size;
	int mapped; /* nonzero when bh_table_open mapped DATA */
	uint32_t accounts; /* A */
	uint32_t groups;   /* G */
	uint32_t entries;  /* W */
	size_t uid_index_at;
	size_t group_at;
	size_t gid_index_at;
	size_t lists_at;
	size_t pool_at;
	size_t pool_size;
};

/* The CRC-32 of zlib and gzip over LEN bytes, the header's checksum field
   read as zero when HEADER is nonzero and LEN covers it. */
uint32_t bh_crc32(const unsigned char *p, size_t len, int header);

/* C4, "What a reader checks", steps 2 to 5, over bytes already read. */
enum bh_fault bh_table_check(struct bh_table *t, const unsigned char *data,
			     size_t size);

/* Opens PATH and checks the opened file by every rule of C4, then maps it.
   On success T holds the mapping until bh_table_close. */
enum bh_fault bh_table_open(struct bh_table *t, const char *path);

/* Lets go of a table that bh_table_open mapped. */
void bh_table_close(struct bh_table *t);

/* Finds an account record by name or by UID and checks the whole record. */
enum bh_status bh_account_by_name(const struct bh_table *t, const char *name,
				  uint32_t *rec);
enum bh_status bh_account_by_uid(const struct bh_table *t, uint32_t uid,
				 uint32_t *rec);

/* Finds a group record by name or by GID and checks the whole record. */
enum bh_status bh_group_by_name(const struct bh_table *t, const char *name,
				uint32_t *rec);
enum bh_status bh_group_by_gid(const struct bh_table *t, uint32_t gid,
			       uint32_t *rec);

/* Checks every value of one record that an answer could touch. */
enum bh_status bh_account_valid(const struct bh_table *t, uint32_t rec);
enum bh_status bh_group_valid(const struct bh_table *t, uint32_t rec);

/* Writes record REC into the caller's structure and buffer. */
enum bh_status bh_fill_passwd(const struct bh_table *t, uint32_t rec,
			      struct passwd *pw, char *buf, size_t buflen);
enum bh_status bh_fill_group(const struct bh_table *t, uint32_t rec,
			     struct group *gr, char *buf, size_t buflen);

/* The account's list of GIDs: entries AT to AT + COUNT of the lists
   section, checked to lie inside it. */
enum bh_status bh_account_groups(const struct bh_table *t, uint32_t rec,
				 uint32_t *at, uint32_t *count);

/* Entry I of the lists section. The caller has checked I < W. */
uint32_t bh_list_entry(const struct bh_table *t, uint32_t i);

#endif
