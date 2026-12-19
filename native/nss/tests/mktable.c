/*
 * mktable OUT: writes a table to OUT from lines on standard input, for the
 * container tests.
 *
 *   a:NAME:UID:GID:DISPLAY NAME:HOME:SHELL:LOGIN
 *   g:NAME:GID:MEMBER,MEMBER,...
 */
#define _GNU_SOURCE
#include "gen.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void die(const char *what, const char *line)
{
	fprintf(stderr, "mktable: %s: %s\n", what, line);
	exit(2);
}

/* Splits LINE at ':' into at most MAX fields. */
static size_t split(char *line, char sep, char **f, size_t max)
{
	size_t n = 0;
	f[n++] = line;
	for (char *p = line; *p && n < max; p++)
		if (*p == sep) {
			*p = '\0';
			f[n++] = p + 1;
		}
	return n;
}

static uint32_t number(const char *s, const char *line)
{
	char *end;
	unsigned long v = strtoul(s, &end, 10);
	if (*s == '\0' || *end != '\0' || v > 0xffffffffUL)
		die("bad number", line);
	return (uint32_t)v;
}

int main(int argc, char **argv)
{
	if (argc != 2) {
		fprintf(stderr, "usage: mktable OUT < spec\n");
		return 2;
	}
	size_t na = 0, ng = 0, ca = 16, cg = 16;
	struct gen_account *acc = malloc(ca * sizeof(*acc));
	struct gen_group *grp = malloc(cg * sizeof(*grp));
	char *line = NULL;
	size_t cap = 0;
	ssize_t len;
	while ((len = getline(&line, &cap, stdin)) >= 0) {
		if (len && line[len - 1] == '\n')
			line[--len] = '\0';
		if (len == 0)
			continue;
		char *copy = strdup(line), *f[9];
		if (line[0] == 'a') {
			if (split(copy, ':', f, 9) != 8)
				die("an account needs 8 fields", line);
			if (na == ca)
				acc = realloc(acc, (ca *= 2) * sizeof(*acc));
			acc[na++] = (struct gen_account){
				f[1], number(f[2], line), number(f[3], line),
				f[4], f[5], f[6], number(f[7], line)};
		} else if (line[0] == 'g') {
			if (split(copy, ':', f, 5) != 4)
				die("a group needs 4 fields", line);
			if (ng == cg)
				grp = realloc(grp, (cg *= 2) * sizeof(*grp));
			size_t nm = 0;
			const char **m = NULL;
			if (f[3][0]) {
				size_t commas = 1;
				for (char *p = f[3]; *p; p++)
					commas += *p == ',';
				m = malloc(commas * sizeof(*m));
				nm = split(f[3], ',', (char **)m, commas);
			}
			grp[ng++] = (struct gen_group){f[1], number(f[2], line),
						       m, nm};
		} else {
			die("unknown line", line);
		}
	}
	size_t n;
	unsigned char *b = gen_table(acc, na, grp, ng, &n);
	FILE *out = fopen(argv[1], "wb");
	if (!out || fwrite(b, 1, n, out) != n || fclose(out) != 0) {
		perror(argv[1]);
		return 1;
	}
	return 0;
}
