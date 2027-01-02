/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * The profile compiler of libsandbox: the sandbox profile language (SBPL, a Scheme) to the byte code that Sandbox.kext of macOS
 * 26.7.2 runs, and darwinator (src/sb_eval.c has the layout).  As Apple's libsandbox does, the profile runs in TinyScheme
 * (tinyscheme/, init.scm and sbpl.scm): it may import other profiles and define procedures, as Apple's own profiles do.  The
 * rules it makes are turned into the graph here.  Checked against the kernel of a Mac (test/sbpl_mac.c).
 */
#include <errno.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "sbpl.h"
#include "tinyscheme/config.h"
#include "tinyscheme/scheme-private.h"
#include "sbpl_scm.h"		/* init.scm and sbpl.scm, made by gen-scm.sh */

#define	NOPS	200

static const char *const ops[NOPS] = {
#include "sb_ops.h"
};

enum { F_PATH = 1, F_IPC_NAME = 5, F_GLOBAL_NAME = 6, F_LOCAL_NAME = 7, F_LOCAL = 8, F_REMOTE = 9, F_SOCK_DOMAIN = 11, F_SOCK_TYPE = 12,
    F_SOCK_PROTOCOL = 13, F_TARGET = 14, F_EXTENSION = 23, F_PREFERENCE_DOMAIN = 28, F_VNODE_TYPE = 29, F_SYSCTL_NAME = 38,
    F_PROCESS_PATH = 39, F_XPC_SERVICE_NAME = 50, F_SIGNING_ID = 51, F_ENT_TRUE = 87, F_ENT_PRESENT = 88,
    F_MOUNT_PATH = 2, F_XATTR = 3, F_CONTROL_NAME = 10, F_IOKIT_CLASS = 17, F_IOKIT_PROPERTY = 18, F_IOKIT_CONNECTION = 19,
    F_DEVICE_CONFORMS = 22, F_EXTENSION_CLASS = 24, F_APPLEEVENT = 25, F_SYSTEM_ATTRIBUTE = 26, F_RIGHT_NAME = 27,
    F_PROCESS_ATTRIBUTE = 43, F_FILESYSTEM_NAME = 48, F_EXTENSION_ANCESTOR = 56, F_FILE_ATTRIBUTE = 57, F_STORAGE_CLASS = 58 };

/* ---- a rule as the Scheme left it ---- */

enum { T_LIST, T_SYMBOL, T_STRING, T_NUMBER, T_BOOL };
struct node {
	int		type;
	char		*text;		/* symbol, string */
	long		number;
	struct node	**item;
	size_t		count;
};

/* every allocation of a compilation is on one list: freed together, whatever happens */
struct block { struct block *next; };
#define	NHASH	4096
struct compiler {
	struct block	*blocks;
	const char	*const *params;
	size_t		nparams;
	const char	*error;
	char		errbuf[512];
	/* the Scheme run */
	struct node	*emitted;
	const char	*dir;		/* the folder of the profile being compiled, for import */
	/* output */
	uint8_t		*pool;
	size_t		poollen, poolcap;
	uint8_t		(*nodes)[8];
	uint32_t	*chain;		/* the next node with the same hash, plus one */
	uint32_t	hash[NHASH];
	size_t		nnodes, nodecap;
	uint16_t	vars[16], res[256];
	const char	*varname[16];
	size_t		nvars, nres;
};

static void *
alloc(struct compiler *c, size_t n)
{
	struct block *b = calloc(1, sizeof(*b) + n);

	if (b == NULL) {
		c->error = "out of memory";
		return NULL;
	}
	b->next = c->blocks;
	c->blocks = b;
	return b + 1;
}

static void
fail(struct compiler *c, const char *format, ...)
{
	va_list ap;

	if (c->error != NULL)
		return;
	va_start(ap, format);
	vsnprintf(c->errbuf, sizeof(c->errbuf), format, ap);
	va_end(ap);
	c->error = c->errbuf;
}

static bool
is(const struct node *n, const char *symbol)
{
	return n != NULL && n->type == T_SYMBOL && strcmp(n->text, symbol) == 0;
}

static struct node *
head(struct node *n)
{
	return n != NULL && n->type == T_LIST && n->count > 0 ? n->item[0] : NULL;
}

/* ---- the pool ---- */

/* an entry on an 8 byte boundary; the offset in units of 8, an equal entry is used again */
static unsigned
pool_add(struct compiler *c, const void *data, size_t len)
{
	size_t at;

	for (at = 0; at + len <= c->poollen; at += 8)
		if (memcmp(c->pool + at, data, len) == 0)
			return at / 8;
	at = c->poollen;
	if (at + len + 8 > c->poolcap) {
		size_t cap = (at + len + 8) * 2;
		uint8_t *p = realloc(c->pool, cap);

		if (p == NULL) {
			fail(c, "out of memory");
			return 0;
		}
		c->pool = p;
		c->poolcap = cap;
	}
	memset(c->pool + at, 0, len + 8);
	memcpy(c->pool + at, data, len);
	c->poollen = (at + len + 7) & ~(size_t)7;
	if (c->poollen / 8 > 0xffff)
		fail(c, "the profile is too large");
	return at / 8;
}

static unsigned
pool_counted(struct compiler *c, const uint8_t *data, size_t len)
{
	uint8_t *e;

	if (len > 0xffff || (e = alloc(c, len + 2)) == NULL) {
		fail(c, "a string is too long");
		return 0;
	}
	e[0] = len;
	e[1] = len >> 8;
	memcpy(e + 2, data, len);
	return pool_add(c, e, len + 2);
}

/* ---- patterns ---- */

struct code { uint8_t b[4096]; size_t n; };

static void
emit(struct compiler *c, struct code *o, unsigned byte)
{
	if (o->n < sizeof(o->b))
		o->b[o->n++] = byte;
	else
		fail(c, "a pattern is too long");
}

static unsigned
variable(struct compiler *c, const char *name, size_t len)
{
	uint8_t z[64];
	size_t i;
	char *copy;

	for (i = 0; i < c->nvars; i++)
		if (strlen(c->varname[i]) == len && memcmp(c->varname[i], name, len) == 0)
			return i;
	if (c->nvars >= 16 || len >= sizeof(z) || (copy = alloc(c, len + 1)) == NULL) {
		fail(c, "too many variables");
		return 0;
	}
	memcpy(copy, name, len);
	memcpy(z, name, len);
	z[len] = 0;
	c->varname[c->nvars] = copy;
	c->vars[c->nvars] = pool_counted(c, z, len + 1);
	return c->nvars++;
}

/* the literals and ${variables} of a string, each followed by "fail unless it matched" */
static void
emit_text(struct compiler *c, struct code *o, const char *s, size_t len)
{
	while (len > 0 && c->error == NULL) {
		const char *v = NULL, *end;
		size_t n, i;

		for (i = 0; i + 1 < len; i++)
			if (s[i] == '$' && s[i + 1] == '{') {
				v = s + i;
				break;
			}
		n = v != NULL ? (size_t)(v - s) : len;
		while (n > 0) {
			size_t part = n > 64 ? 64 : n;

			emit(c, o, 0x40 + part - 1);
			for (i = 0; i < part; i++)
				emit(c, o, (uint8_t)s[i]);
			emit(c, o, 0x0f);
			s += part;
			len -= part;
			n -= part;
		}
		if (v == NULL)
			continue;
		if ((end = memchr(s, '}', len)) == NULL) {
			fail(c, "a variable without '}'");
			return;
		}
		emit(c, o, 0x10 + variable(c, s + 2, end - s - 2));
		emit(c, o, 0x0f);
		len -= end + 1 - s;
		s = end + 1;
	}
}

enum match { LITERAL, PREFIX, SUBPATH };

static unsigned
pattern(struct compiler *c, const char *text, enum match kind, bool path)
{
	struct code *o = alloc(c, sizeof(*o));
	char *s = alloc(c, strlen(text) + 1);
	size_t i, len = strlen(text);

	if (o == NULL || s == NULL)
		return 0;
	for (i = 0; i <= len; i++)	/* the volume is case insensitive: paths are compared in lower case */
		s[i] = path && text[i] >= 'A' && text[i] <= 'Z' && !(i > 1 && memchr(text, '$', i) != NULL && strchr(text + i, '}') != NULL) ?
		    text[i] + ('a' - 'A') : text[i];
	if (kind == SUBPATH)
		while (len > 0 && s[len - 1] == '/')
			len--;
	emit_text(c, o, s, len);
	if (kind == SUBPATH) {		/* then the end, or "/" and anything */
		emit(c, o, 0x40);
		emit(c, o, '/');
		emit(c, o, 0x80);
		emit(c, o, 0x0a);
		emit(c, o, 0x00);
		emit(c, o, 0x0f);
	} else if (kind == LITERAL) {
		emit(c, o, 0x00);
		emit(c, o, 0x0f);
	}
	emit(c, o, 0x0a);
	return pool_counted(c, o->b, o->n);
}

/*
 * A regular expression, in AppleMatch's form (version 3): 0x02 character, 0x09 any, 0x19 ^, 0x29 $, 0x0a address jump,
 * 0x2f address split, count<<4|0x0b ranges, 0x15 0 match.  Apple's compiler makes a pattern (see above) of the expressions that it
 * can, and keeps this form for the others; here every expression has this form.
 */
struct re { struct compiler *c; const char *s; bool fold; uint8_t b[768]; size_t n; };

static void re_alternation(struct re *, int);

static void
re_emit(struct re *r, unsigned byte)
{
	if (r->n < sizeof(r->b))
		r->b[r->n++] = byte;
	else
		fail(r->c, "regular expression too long");
}

static void
re_address(struct re *r, size_t at, size_t to)
{
	if (at + 1 < sizeof(r->b)) {
		r->b[at] = to;
		r->b[at + 1] = to >> 8;
	}
}

/* room for a 3 byte instruction before the code from "at" on; the addresses in it move */
static void
re_insert(struct re *r, size_t at, unsigned op, size_t n)
{
	size_t i, to;

	if (r->n + n > sizeof(r->b)) {
		fail(r->c, "regular expression too long");
		return;
	}
	for (i = at; i < r->n; ) {
		unsigned o = r->b[i];

		if (o == 0x0a || o == 0x2f) {
			to = r->b[i + 1] | r->b[i + 2] << 8;
			if (to >= at)
				re_address(r, i + 1, to + n);
			i += 3;
		} else if (o == 0x02)
			i += 2;
		else if ((o & 0xf) == 0xb)
			i += 1 + 2 * (o >> 4);
		else
			i++;
	}
	memmove(r->b + at + n, r->b + at, r->n - at);
	r->n += n;
	r->b[at] = op;
}

static unsigned
re_char(struct re *r, unsigned c)
{
	return r->fold && c >= 'A' && c <= 'Z' ? c + ('a' - 'A') : c;
}

static void
re_class(struct re *r)
{
	unsigned lo[16], hi[16], n = 0, i;
	bool negate = *r->s == '^';

	if (negate)
		r->s++;
	do {
		if (*r->s == 0 || n >= 15) {
			fail(r->c, "regular expression: bad set");
			return;
		}
		lo[n] = hi[n] = re_char(r, (uint8_t)*r->s++);
		if (*r->s == '-' && r->s[1] != ']' && r->s[1] != 0) {
			hi[n] = re_char(r, (uint8_t)r->s[1]);
			r->s += 2;
		}
		n++;
	} while (*r->s != ']');
	r->s++;
	if (negate) {		/* the ranges between: they are in order for one range, which wraps round */
		unsigned a, b;

		for (i = 1; i < n; i++)
			for (a = i; a > 0 && lo[a] < lo[a - 1]; a--) {
				b = lo[a]; lo[a] = lo[a - 1]; lo[a - 1] = b;
				b = hi[a]; hi[a] = hi[a - 1]; hi[a - 1] = b;
			}
		if (n == 1) {
			re_emit(r, 0x1b);
			re_emit(r, (hi[0] + 1) & 0xff);
			re_emit(r, (lo[0] - 1) & 0xff);
			return;
		}
		re_emit(r, (n + 1) << 4 | 0xb);
		re_emit(r, 0);
		re_emit(r, lo[0] - 1);
		for (i = 0; i + 1 < n; i++) {
			re_emit(r, hi[i] + 1);
			re_emit(r, lo[i + 1] - 1);
		}
		re_emit(r, hi[n - 1] + 1);
		re_emit(r, 0xff);
		return;
	}
	re_emit(r, n << 4 | 0xb);
	for (i = 0; i < n; i++) {
		re_emit(r, lo[i]);
		re_emit(r, hi[i]);
	}
}

static void
re_piece(struct re *r, int depth)
{
	size_t at = r->n;
	char ch = *r->s++;

	switch (ch) {
	case '(':
		re_alternation(r, depth + 1);
		if (*r->s != ')') {
			fail(r->c, "regular expression: missing )");
			return;
		}
		r->s++;
		break;
	case '[':
		re_class(r);
		break;
	case '.':
		re_emit(r, 0x09);
		break;
	case '^':
		re_emit(r, 0x19);
		break;
	case '$':
		re_emit(r, 0x29);
		break;
	case '*':
	case '+':
	case '?':
		fail(r->c, "regular expression: nothing to repeat");
		return;
	case '\\':
		if (*r->s != 0)
			ch = *r->s++;
		/* FALLTHROUGH */
	default:
		re_emit(r, 0x02);
		re_emit(r, re_char(r, (uint8_t)ch));
	}
	while (r->c->error == NULL && (*r->s == '*' || *r->s == '+' || *r->s == '?')) {
		char q = *r->s++;

		if (q == '+') {			/* again: split back */
			size_t split = r->n;

			re_emit(r, 0x2f); re_emit(r, 0); re_emit(r, 0);
			re_emit(r, 0x0a); re_emit(r, at); re_emit(r, at >> 8);
			re_address(r, split + 1, r->n);
			continue;
		}
		re_insert(r, at, 0x2f, 3);
		if (q == '*') {
			re_emit(r, 0x0a); re_emit(r, at); re_emit(r, at >> 8);
		}
		re_address(r, at + 1, r->n);
	}
}

static void
re_alternation(struct re *r, int depth)
{
	size_t start = r->n, jumps[32], n = 0, i;

	if (depth > 16) {
		fail(r->c, "regular expression nested too deeply");
		return;
	}
	for (;;) {
		while (r->c->error == NULL && *r->s != 0 && *r->s != '|' && *r->s != ')')
			re_piece(r, depth);
		if (*r->s != '|' || r->c->error != NULL)
			break;
		r->s++;
		if (n >= 32) {
			fail(r->c, "regular expression: too many alternatives");
			return;
		}
		/* split here: this branch or what follows; the branch ends with a jump to the end of all */
		re_insert(r, start, 0x2f, 3);
		for (i = 0; i < n; i++)
			jumps[i] += 3;
		jumps[n++] = r->n;
		re_emit(r, 0x0a); re_emit(r, 0); re_emit(r, 0);
		re_address(r, start + 1, r->n);
		start = r->n;
	}
	for (i = 0; i < n; i++)
		re_address(r, jumps[i] + 1, r->n);
}

static unsigned
regex(struct compiler *c, const char *text, bool path)
{
	struct re *r = alloc(c, sizeof(*r));
	uint8_t e[6 + sizeof(r->b) + 8];
	size_t any = 0;
	unsigned offset, i;

	if (r == NULL)
		return 0;
	r->c = c;
	r->s = text;
	r->fold = path;
	if (*text != '^') {	/* anywhere in the string: here, or after one more character */
		re_emit(r, 0x2f); re_emit(r, 0); re_emit(r, 0);
	}
	re_alternation(r, 0);
	if (*r->s != 0)
		fail(c, "regular expression: unmatched )");
	re_emit(r, 0x15);
	re_emit(r, 0);
	if (*text != '^') {
		any = r->n;
		re_emit(r, 0x09);
		re_emit(r, 0x0a); re_emit(r, 0); re_emit(r, 0);
		re_address(r, 1, any);
	}
	e[0] = (r->n + 6) & 0xff;
	e[1] = (r->n + 6) >> 8;
	memcpy(e + 2, "\0\0\0\3", 4);
	e[6] = r->n;
	e[7] = r->n >> 8;
	memcpy(e + 8, r->b, r->n);
	offset = pool_add(c, e, 8 + r->n);
	for (i = 0; i < c->nres; i++)
		if (c->res[i] == offset)
			return i;
	if (c->nres >= sizeof(c->res) / sizeof(c->res[0])) {
		fail(c, "too many regular expressions");
		return 0;
	}
	c->res[c->nres] = offset;
	return c->nres++;
}

/* ---- the graph ---- */

static unsigned
node(struct compiler *c, unsigned type, unsigned filter, unsigned arg, unsigned yes, unsigned no)
{
	uint8_t n[8] = { type, filter, arg, arg >> 8, yes, yes >> 8, no, no >> 8 };
	uint32_t h = 2166136261u;
	size_t i;

	for (i = 0; i < 8; i++)
		h = (h ^ n[i]) * 16777619u;
	h %= NHASH;
	for (i = c->hash[h]; i != 0; i = c->chain[i - 1])
		if (memcmp(c->nodes[i - 1], n, 8) == 0)
			return i - 1;
	if (c->nnodes >= 0xffff) {
		fail(c, "the profile is too large");
		return 0;
	}
	if (c->nnodes == c->nodecap) {
		size_t cap = c->nodecap != 0 ? c->nodecap * 2 : 64;
		uint8_t (*p)[8] = realloc(c->nodes, cap * 8);
		uint32_t *q = realloc(c->chain, cap * sizeof(*q));

		if (p != NULL)
			c->nodes = p;
		if (q != NULL)
			c->chain = q;
		if (p == NULL || q == NULL) {
			fail(c, "out of memory");
			return 0;
		}
		c->nodecap = cap;
	}
	memcpy(c->nodes[c->nnodes], n, 8);
	c->chain[c->nnodes] = c->hash[h];
	c->hash[h] = c->nnodes + 1;
	return c->nnodes++;
}

static unsigned
terminal(struct compiler *c, unsigned flags)
{
	return node(c, 1, flags, flags >> 8, 0, 0);
}

static const struct { const char *name; int value; } constants[] = {
	{ "REGULAR-FILE", 1 }, { "DIRECTORY", 2 }, { "BLOCK-DEVICE", 3 }, { "CHARACTER-DEVICE", 4 }, { "SYMLINK", 5 },
	{ "SOCKET", 6 }, { "FIFO", 7 },
	{ "AF_UNSPEC", 0 }, { "AF_UNIX", 1 }, { "AF_LOCAL", 1 }, { "AF_INET", 2 }, { "AF_ROUTE", 17 }, { "AF_NDRV", 27 },
	{ "AF_INET6", 30 }, { "AF_SYSTEM", 32 },
	{ "SOCK_STREAM", 1 }, { "SOCK_DGRAM", 2 }, { "SOCK_RAW", 3 },
	{ "IPPROTO_IP", 0 }, { "IPPROTO_ICMP", 1 }, { "IPPROTO_TCP", 6 }, { "IPPROTO_UDP", 17 }, { "SYSPROTO_CONTROL", 2 },
	{ "self", 1 }, { "pgrp", 2 }, { "others", 3 }, { "children", 4 }, { "same-sandbox", 5 }, { "TTY", 0xffff },
	{ "fileprovider-owned", 20 }, { "apple-internal", 0 }, { "is-plugin", 0 }, { "is-restricted", 2 },
	{ "is-platform-binary", 4 }, { "is-apple-signed-executable", 9 },
};

static int
number(struct compiler *c, struct node *n)
{
	size_t i;

	if (n != NULL && n->type == T_NUMBER)
		return n->number;
	if (n != NULL && n->type == T_SYMBOL)
		for (i = 0; i < sizeof(constants) / sizeof(constants[0]); i++)
			if (strcmp(constants[i].name, n->text) == 0)
				return constants[i].value;
	fail(c, "unknown constant %s", n != NULL && n->text != NULL ? n->text : "");
	return 0;
}

/* (remote ip "host:port"), (local udp), (remote unix-socket (path-literal "...")) */
static unsigned
network(struct compiler *c, unsigned filter, struct node *f, unsigned yes, unsigned no, int depth);

static unsigned filter_graph(struct compiler *, struct node *, unsigned, unsigned, int);

static const struct { const char *name; unsigned filter; int kind; } rules[] = {
	/* kind: 0 literal, 1 prefix, 2 subpath, 3 regex, 4 number, 5 string in the pool */
	{ "literal", F_PATH, 0 }, { "path", F_PATH, 0 }, { "path-literal", F_PATH, 0 }, { "prefix", F_PATH, 1 },
	{ "path-prefix", F_PATH, 1 }, { "subpath", F_PATH, 2 }, { "path-subpath", F_PATH, 2 }, { "regex", F_PATH, 3 },
	{ "path-regex", F_PATH, 3 },
	{ "process-path", F_PROCESS_PATH, 0 },
	{ "global-name", F_GLOBAL_NAME, 0 }, { "global-name-prefix", F_GLOBAL_NAME, 1 }, { "global-name-regex", F_GLOBAL_NAME, 3 },
	{ "local-name", F_LOCAL_NAME, 0 }, { "local-name-prefix", F_LOCAL_NAME, 1 }, { "local-name-regex", F_LOCAL_NAME, 3 },
	{ "ipc-posix-name", F_IPC_NAME, 0 }, { "ipc-posix-name-prefix", F_IPC_NAME, 1 }, { "ipc-posix-name-regex", F_IPC_NAME, 3 },
	{ "sysctl-name", F_SYSCTL_NAME, 0 }, { "sysctl-name-prefix", F_SYSCTL_NAME, 1 }, { "sysctl-name-regex", F_SYSCTL_NAME, 3 },
	{ "preference-domain", F_PREFERENCE_DOMAIN, 0 }, { "preference-domain-prefix", F_PREFERENCE_DOMAIN, 1 },
	{ "xpc-service-name", F_XPC_SERVICE_NAME, 0 }, { "xpc-service-name-prefix", F_XPC_SERVICE_NAME, 1 },
	{ "signing-identifier", F_SIGNING_ID, 0 },
	{ "mount-relative-literal", F_MOUNT_PATH, 0 }, { "mount-relative-regex", F_MOUNT_PATH, 3 },
	{ "xattr", F_XATTR, 0 }, { "xattr-prefix", F_XATTR, 1 }, { "control-name", F_CONTROL_NAME, 0 },
	{ "iokit-registry-entry-class", F_IOKIT_CLASS, 0 }, { "iokit-user-client-class", F_IOKIT_CLASS, 0 },
	{ "iokit-property", F_IOKIT_PROPERTY, 0 }, { "iokit-connection", F_IOKIT_CONNECTION, 0 },
	{ "device-conforms-to", F_DEVICE_CONFORMS, 5 }, { "extension-class", F_EXTENSION_CLASS, 0 },
	{ "appleevent-destination", F_APPLEEVENT, 0 }, { "right-name", F_RIGHT_NAME, 0 }, { "right-name-regex", F_RIGHT_NAME, 3 },
	{ "filesystem-name", F_FILESYSTEM_NAME, 0 }, { "storage-class", F_STORAGE_CLASS, 5 },
	{ "system-attribute", F_SYSTEM_ATTRIBUTE, 4 }, { "process-attribute", F_PROCESS_ATTRIBUTE, 4 },
	{ "file-attribute", F_FILE_ATTRIBUTE, 4 },
	{ "vnode-type", F_VNODE_TYPE, 4 }, { "target", F_TARGET, 4 }, { "socket-domain", F_SOCK_DOMAIN, 4 },
	{ "socket-type", F_SOCK_TYPE, 4 }, { "socket-protocol", F_SOCK_PROTOCOL, 4 },
	{ "extension", F_EXTENSION, 5 }, { "require-entitlement", F_ENT_TRUE, 5 },
};

/* the start node of "if the filter matches go to yes, else to no" */
static unsigned
filter_graph(struct compiler *c, struct node *f, unsigned yes, unsigned no, int depth)
{
	struct node *h;
	size_t i, k;

	if (c->error != NULL || depth > 32) {
		fail(c, "the filter is nested too deeply");
		return no;
	}
	if (f == NULL)
		return no;
	if (f->type == T_BOOL)
		return f->number ? yes : no;
	h = head(f);
	if (is(h, "never"))
		return no;
	if (is(h, "extension-path-ancestor"))
		return node(c, 0, F_EXTENSION_ANCESTOR, 0, yes, no);
	if (h == NULL || h->type != T_SYMBOL) {
		fail(c, "unknown filter %s", f->text != NULL ? f->text : "");
		return no;
	}
	if (is(h, "require-all")) {
		for (i = f->count - 1; i > 0 && i < f->count; i--)
			yes = filter_graph(c, f->item[i], yes, no, depth + 1);
		return yes;
	}
	if (is(h, "require-any")) {
		for (i = f->count - 1; i > 0; i--)
			no = filter_graph(c, f->item[i], yes, no, depth + 1);
		return no;
	}
	if (is(h, "require-not") && f->count == 2)
		return filter_graph(c, f->item[1], no, yes, depth + 1);
	if (is(h, "local") || is(h, "remote"))
		return network(c, h->text[0] == 'l' ? F_LOCAL : F_REMOTE, f, yes, no, depth);
	for (k = 0; k < sizeof(rules) / sizeof(rules[0]); k++)
		if (strcmp(rules[k].name, h->text) == 0)
			break;
	if (k == sizeof(rules) / sizeof(rules[0])) {
		fail(c, "unknown filter %s", h->text);
		return no;
	}
	/* more than one argument: any of them */
	for (i = f->count - 1; i > 0; i--) {
		struct node *v = f->item[i];
		unsigned filter = rules[k].filter, arg = 0;
		bool path = filter == F_PATH || filter == F_PROCESS_PATH || filter == F_PREFERENCE_DOMAIN;	/* compared in lower case */

		if (v == NULL)
			return no;
		if (v->type == T_BOOL && !v->number)	/* a parameter that is not set matches nothing */
			continue;
		switch (rules[k].kind) {
		case 0: case 1: case 2:
			if (v->type == T_STRING)
				arg = pattern(c, v->text, rules[k].kind, path);
			else
				fail(c, "%s: not a string", rules[k].name);
			break;
		case 3:
			if (v->type != T_STRING)
				fail(c, "%s: not a regular expression", rules[k].name);
			else {
				filter |= 0x80;
				arg = regex(c, v->text, path);
			}
			break;
		case 4:
			arg = number(c, v);
			break;
		default:
			if (v->type != T_STRING)
				fail(c, "%s: not a string", rules[k].name);
			else
				arg = pool_counted(c, (const uint8_t *)v->text, strlen(v->text) + 1);
		}
		no = node(c, 0, filter, arg, yes, no);
	}
	return no;
}

static unsigned
network(struct compiler *c, unsigned filter, struct node *f, unsigned yes, unsigned no, int depth)
{
	static const struct { const char *name; uint8_t bits; } proto[] = {
		{ "ip", 3 }, { "ip4", 1 }, { "ip6", 2 }, { "tcp", 7 }, { "tcp4", 5 }, { "tcp6", 6 }, { "udp", 11 }, { "udp4", 9 },
		{ "udp6", 10 },
	};
	uint8_t e[4] = { 0 };
	const char *colon;
	size_t i;

	if (f->count >= 2 && is(f->item[1], "unix-socket")) {
		/* a UNIX domain socket, by its path if one is given */
		if (f->count > 2)
			yes = filter_graph(c, f->item[2], yes, no, depth + 1);
		return node(c, 0, F_SOCK_DOMAIN, 1, yes, no);
	}
	for (i = 0; f->count >= 2 && i < sizeof(proto) / sizeof(proto[0]); i++)
		if (is(f->item[1], proto[i].name))
			break;
	if (f->count < 2 || i == sizeof(proto) / sizeof(proto[0])) {
		fail(c, "unknown network filter");
		return no;
	}
	e[0] = proto[i].bits;
	if (f->count > 2) {
		struct node *v = f->item[2];

		if (v == NULL || v->type != T_STRING || (colon = strrchr(v->text, ':')) == NULL ||
		    (strncmp(v->text, "*:", 2) != 0 && strncmp(v->text, "localhost:", 10) != 0)) {
			fail(c, "a network address is \"*:port\" or \"localhost:port\"");
			return no;
		}
		e[1] = v->text[0] == 'l';
		if (strcmp(colon + 1, "*") != 0) {
			long port = strtol(colon + 1, NULL, 10);

			e[2] = port;
			e[3] = port >> 8;
		}
	}
	return node(c, 0, filter, pool_add(c, e, sizeof(e)), yes, no);
}

/* ---- rules ---- */

struct rule {
	struct rule	*next;		/* the rule before this one */
	struct node	*form;
	unsigned	flags;
	uint8_t		named[NOPS];	/* 1 + how closely it names the operation; 0: not at all */
};

/* does a name with "*" at the end cover the operation?  "file*" and "file-read*" are operations themselves */
static bool
covers(const char *name, const char *op)
{
	size_t n = strlen(name);

	if (strcmp(name, op) == 0)
		return true;
	if (n < 2 || name[n - 1] != '*')
		return false;
	return strncmp(name, op, n - 1) == 0 && (op[n - 1] == '-' || op[n - 1] == 0 || op[n - 1] == '*');
}

/* the levels of the operation groups: "default" 0, "file*" 1, "file-read*" 2, "file-read-data" 3 */
static int
parent_of(int op, long version)
{
	/* where Apple's tree is not what the names say (measured, test/sbpl_ops_mac.c): {operation, its group or "default"} */
	static const char *const moved[][2] = {
		{ "network-bind", "network-inbound" }, { "qtn-exec", "qtn-user" }, { "sysctl*", "sysctl-write" },
		{ "process-legacy-codesigning-entitlements-der-blob-get", "process-legacy-codesigning-entitlements-blob-get" },
		{ "managed-preference-read", "user-preference-read" }, { "file-mount-update", "file-mount" },
		{ "file-write-setugid", "default" }, { "file-graft", "default" }, { "file-lock", "default" }, { "file-ungraft", "default" },
		{ "mach-derive-port", "default" }, { "mach-task-inspect", "default" }, { "mach-task-name", "default" },
		{ "mach-task-read", "default" }, { "mach-task-exception-port-set", "default" },
		{ "mach-task-special-port*", "default" }, { "process-codesigning*", "default" }, { "process-codesigning", "default" },
		{ "process-info-sandbox-container", "default" }, { "process-iopolicy*", "default" }, { "process-exec-update-label", "default" },
		{ "system-privilege", "default" }, { "system-kas-info", "default" }, { "syscall-mig", "default" },
		{ "qtn-exec-no-quarantine", "qtn-user" },
	};
	/* and in a version 1 profile these are in no group */
	static const char *const alone[] = { "file-clone", "file-link", "file-map-executable", "file-test-existence",
		"fs-snapshot-mount", "iokit-get-properties", "iokit-open-service", "mach-bootstrap", "mach-cross-domain-lookup",
		"process-info*", "process-info-codesignature", "syscall-unix", "socket-option-get", "socket-option-set", "syscall-mach", "system-fcntl", "system-mac-syscall",
		"system-memorystatus-control", "system-necp-client-action" };
	int best = 0, i;
	size_t len = 0, k;

	for (k = 0; k < sizeof(moved) / sizeof(moved[0]); k++)
		if (strcmp(ops[op], moved[k][0]) == 0) {
			for (i = 0; i < NOPS && strcmp(ops[i], moved[k][1]) != 0; i++)
				;
			return i < NOPS ? i : 0;
		}
	for (k = 0; version == 1 && k < sizeof(alone) / sizeof(alone[0]); k++)
		if (strcmp(ops[op], alone[k]) == 0)
			return 0;

	for (i = 1; i < NOPS; i++) {
		size_t n = strlen(ops[i]);

		if (i != op && n > len && ops[i][n - 1] == '*' && covers(ops[i], ops[op])) {
			best = i;
			len = n;
		}
	}
	return best;
}

static struct rule *
rule(struct compiler *c, struct node *f, struct rule *before)
{
	struct rule *r = alloc(c, sizeof(*r));
	size_t i;
	int op;

	if (r == NULL)
		return before;
	r->next = before;
	r->form = f;
	r->flags = is(f->item[0], "deny") ? 1 | 4 : 0;
	for (i = 1; i < f->count; i++) {
		struct node *x = f->item[i];

		if (x->type == T_SYMBOL) {
			for (op = 0; op < NOPS && strcmp(ops[op], x->text) != 0; op++)
				;
			if (op == NOPS)
				fail(c, "unbound variable: %s", x->text);
			else if (op != 0)
				r->named[op] = 1;
		} else if (is(head(x), "with")) {
			size_t k;

			for (k = 1; k < x->count; k++)
				if (is(x->item[k], "no-report") || is(x->item[k], "no-log"))
					r->flags = (r->flags & ~4u) | 8;
				else if (is(x->item[k], "report"))
					r->flags |= 4;
		}
	}
	return r;
}

/* the start node of one operation: its own rules, the last first, then those of its groups, then the default */
static unsigned
operation(struct compiler *c, int op, const struct rule *last, unsigned fallback, long version)
{
	const struct rule *r;
	unsigned next = fallback, yes;
	int chain[8], depth = 0, o, level;
	struct rule const **list;
	size_t n, total = 0;

	for (r = last; r != NULL; r = r->next)
		total++;
	if (total == 0 || (list = malloc(total * sizeof(*list))) == NULL)
		return fallback;

	for (o = op; o != 0 && depth < 8; o = parent_of(o, version))
		chain[depth++] = o;
	/* build from the weakest: the outermost group's first rule ... the operation's own last rule */
	for (level = depth - 1; level >= 0; level--) {
		o = chain[level];
		for (r = last, n = 0; r != NULL; r = r->next)
			if (r->named[o])
				list[n++] = r;
		while (n > 0) {
			const struct node *f;
			size_t i;

			r = list[--n];
			f = r->form;
			yes = terminal(c, r->flags);
			bool filtered = false;
			unsigned start = next;

			for (i = f->count - 1; i > 0; i--) {
				struct node *x = f->item[i];

				if (x->type == T_SYMBOL || is(head(x), "with"))
					continue;
				start = filter_graph(c, x, yes, filtered ? start : next, 0);
				filtered = true;
			}
			next = filtered ? start : yes;
		}
	}
	free(list);
	return next;
}

/* ---- the Scheme ---- */

/* the cells of the list of rules to nodes of this compilation */
static struct node *
convert(struct compiler *c, scheme *sc, pointer x, int depth)
{
	struct node *n = alloc(c, sizeof(*n));
	const char *text = NULL;

	if (n == NULL || depth > 64) {
		fail(c, "the profile is nested too deeply");
		return NULL;
	}
	if (x == sc->T || x == sc->F) {
		n->type = T_BOOL;
		n->number = x == sc->T;
	} else if (sc->vptr->is_string(x)) {
		n->type = T_STRING;
		text = sc->vptr->string_value(x);
	} else if (sc->vptr->is_symbol(x)) {
		n->type = T_SYMBOL;
		text = sc->vptr->symname(x);
	} else if (sc->vptr->is_number(x)) {
		n->type = T_NUMBER;
		n->number = sc->vptr->ivalue(x);
	} else if (x == sc->NIL || sc->vptr->is_pair(x)) {
		pointer y;
		size_t count = 0;

		n->type = T_LIST;
		for (y = x; sc->vptr->is_pair(y); y = sc->vptr->pair_cdr(y))
			count++;
		if (count != 0 && (n->item = alloc(c, count * sizeof(*n->item))) == NULL)
			return NULL;
		for (y = x; sc->vptr->is_pair(y); y = sc->vptr->pair_cdr(y))
			if ((n->item[n->count++] = convert(c, sc, sc->vptr->pair_car(y), depth + 1)) == NULL)
				return NULL;
	} else {
		fail(c, "a value in a rule that is not understood (proc %d closure %d char %d vector %d unspecified %d)", sc->vptr->is_proc(x), sc->vptr->is_closure(x), sc->vptr->is_character(x), sc->vptr->is_vector(x), x == sc->EOF_OBJ);
		return NULL;
	}
	if (text != NULL && (n->text = alloc(c, strlen(text) + 1)) != NULL)
		strcpy(n->text, text);
	return n;
}

static pointer
emit_rules(scheme *sc, pointer args)
{
	struct compiler *c = sc->ext_data;

	if (sc->vptr->is_pair(args))
		c->emitted = convert(c, sc, sc->vptr->pair_car(args), 0);
	return sc->T;
}

static char *
slurp(const char *path)
{
	FILE *f = fopen(path, "r");
	size_t size = 0, cap = 0x8000, got;
	char *text, *more;

	if (f == NULL)
		return NULL;
	if ((text = malloc(cap)) != NULL)
		while ((got = fread(text + size, 1, cap - size - 1, f)) > 0) {
			size += got;
			if (size == cap - 1) {
				if ((more = realloc(text, cap *= 2)) == NULL) {
					free(text);
					text = NULL;
					break;
				}
				text = more;
			}
		}
	fclose(f);
	if (text != NULL)
		text[size] = 0;
	return text;
}

/* (%read-file name): the text of a profile: a path, or a name in the folder of the profile and those of the system */
static pointer
read_file(scheme *sc, pointer args)
{
	struct compiler *c = sc->ext_data;
	const char *dirs[] = { c->dir, "/Library/Sandbox/Profiles", "/System/Library/Sandbox/Profiles", "/usr/share/sandbox" };
	const char *name;
	char path[1024], *text = NULL;
	pointer s;
	size_t i;

	if (!sc->vptr->is_pair(args) || !sc->vptr->is_string(sc->vptr->pair_car(args)))
		return sc->vptr->mk_string(sc, "(%fail \"import: not a name\")");
	name = sc->vptr->string_value(sc->vptr->pair_car(args));
	if (name[0] == '/')
		text = slurp(name);
	else
		for (i = 0; text == NULL && i < sizeof(dirs) / sizeof(dirs[0]); i++)
			if (dirs[i] != NULL) {
				snprintf(path, sizeof(path), "%s/%s", dirs[i], name);
				text = slurp(path);
			}
	if (text == NULL) {
		fail(c, "%s: profile not found", name);
		return sc->vptr->mk_string(sc, "(%fail)");
	}
	s = sc->vptr->mk_string(sc, text);
	free(text);
	return s;
}

struct out { char *p; size_t n, cap; };

static void
add(struct compiler *c, struct out *o, const char *s, size_t len)
{
	if (o->n + len + 1 > o->cap) {
		size_t cap = (o->n + len + 1) * 2;
		char *p = realloc(o->p, cap);

		if (p == NULL) {
			fail(c, "out of memory");
			return;
		}
		o->p = p;
		o->cap = cap;
	}
	memcpy(o->p + o->n, s, len);
	o->n += len;
	o->p[o->n] = 0;
}

#define	ADD(c, o, s)	add(c, o, s, strlen(s))

static void
add_string(struct compiler *c, struct out *o, const char *s)
{
	ADD(c, o, "\"");
	for (; *s != 0; s++) {
		if (*s == '"' || *s == '\\')
			ADD(c, o, "\\");
		add(c, o, s, 1);
	}
	ADD(c, o, "\"");
}

static void
define_procedure(scheme *sc, const char *name, foreign_func f)
{
	sc->vptr->scheme_define(sc, sc->global_env, sc->vptr->mk_symbol(sc, name), sc->vptr->mk_foreign_func(sc, f));
}

/* run the profiles of in: 0 and c->emitted is the list of the rules */
static int
evaluate(struct compiler *c, const struct sbpl_input *in)
{
	static char message[384];
	struct out o = { 0 };
	scheme *sc = scheme_init_new();
	size_t i;

	if (sc == NULL) {
		fail(c, "out of memory");
		return -1;
	}
	memset(message, 0, sizeof(message));
	scheme_set_external_data(sc, c);
	scheme_set_output_port_string(sc, message, message + sizeof(message) - 1);
	define_procedure(sc, "%read-file", read_file);
	define_procedure(sc, "%emit", emit_rules);
	scheme_load_string(sc, init_scm);
	if (sc->retcode == 0)
		scheme_load_string(sc, sbpl_scm);
	/* the operations are variables; "process-exec" is the group "process-exec*" */
	for (i = 0; i < NOPS; i++) {
		size_t len = strlen(ops[i]);
		char name[128];
		size_t j;

		sc->vptr->scheme_define(sc, sc->global_env, sc->vptr->mk_symbol(sc, ops[i]), sc->vptr->mk_symbol(sc, ops[i]));
		if (len < 2 || len >= sizeof(name) || ops[i][len - 1] != '*')
			continue;
		memcpy(name, ops[i], len - 1);
		name[len - 1] = 0;
		for (j = 0; j < NOPS && strcmp(ops[j], name) != 0; j++)
			;
		if (j == NOPS)
			sc->vptr->scheme_define(sc, sc->global_env, sc->vptr->mk_symbol(sc, name),
			    sc->vptr->mk_symbol(sc, ops[i]));
	}
	ADD(c, &o, "(define *params* (list");
	for (i = 0; i + 1 < c->nparams; i += 2) {
		ADD(c, &o, " (cons ");
		add_string(c, &o, c->params[i]);
		ADD(c, &o, " ");
		add_string(c, &o, c->params[i + 1]);
		ADD(c, &o, ")");
	}
	ADD(c, &o, "))\n");
	if (in->entitlements != NULL) {
		ADD(c, &o, "(define *entitlements* '");
		ADD(c, &o, in->entitlements);
		ADD(c, &o, ")\n");
	}
	/* one form: an error inside leaves the rest of it undone, %emit too */
	ADD(c, &o, "(begin ");
	if (in->files != NULL)
		for (i = 0; in->files[i] != NULL; i++) {
			ADD(c, &o, "(%eval-forms (%read-file ");
			add_string(c, &o, in->files[i]);
			ADD(c, &o, "))");
		}
	if (in->text != NULL) {
		ADD(c, &o, "(%eval-forms ");
		add_string(c, &o, in->text);
		ADD(c, &o, ")");
	}
	ADD(c, &o, "(if (= *version* 0) (error \"no version specified\") (%emit (cons *version* (reverse *rules*)))))\n");
	if (c->error == NULL && sc->retcode == 0)
		scheme_load_string(sc, o.p);
	free(o.p);
	if (c->error == NULL) {
		if (c->emitted == NULL) {
			char *e = strstr(message, "Error:");

			e = e != NULL ? e + 6 : message;
			while (*e == ' ')
				e++;
			e[strcspn(e, "\n")] = 0;
			fail(c, "%s", *e != 0 ? e : "the profile cannot be evaluated");
		}
	}
	scheme_deinit(sc);
	free(sc);
	return c->error != NULL ? -1 : 0;
}

/* ---- the rules to the graph ---- */

/*
 * What an operation that no rule names is, where that is not what "default" says: measured with Apple's compiler (macOS 26.7.2,
 * "(version N)(deny default)" and "(allow default)"), by operation number.  Version 1 profiles allow more of them.
 */
static unsigned
implicit(struct compiler *c, int op, long version, unsigned defaults, unsigned fallback)
{
	static const uint8_t always[] = { 4, 14, 18, 30, 91, 102, 106, 107, 108, 120, 133, 135, 136, 137, 153, 162, 186, 197, 199 };
	static const uint8_t version1[] = { 8, 10, 13, 17, 19, 29, 44, 45, 46, 47, 48, 49, 50, 51, 52, 57, 62, 66, 89, 90, 109, 114,
	    115, 116, 117, 124, 125, 126, 127, 128, 129, 130, 131, 132, 134, 155, 157, 158, 160, 161, 171, 181, 182, 183 };
	size_t i;

	if (!(defaults & 1))		/* (allow default) still denies these */
		return op == 40 || op == 86 || op == 174 || op == 198 ? terminal(c, 1 | 4) : fallback;
	for (i = 0; i < sizeof(always); i++)
		if (always[i] == op)
			return terminal(c, 0);
	if (version == 1)
		for (i = 0; i < sizeof(version1); i++)
			if (version1[i] == op)
				return terminal(c, 0);
	if (op == 103 || op == 104 || op == 105 || op == 154)	/* of the caller itself */
		return node(c, 0, F_TARGET, 1, terminal(c, 0), fallback);
	return fallback;
}

static void
top(struct compiler *c, struct node *f, struct rule **last, unsigned *defaults)
{
	size_t i;

	if (head(f) == NULL) {
		fail(c, "a rule that is not understood");
		return;
	}
	for (i = 1; i < f->count; i++)
		if (is(f->item[i], "default")) {
			size_t k, j;

			*defaults = is(f->item[0], "deny") ? 1 | 4 : 0;
			for (k = 1; k < f->count; k++)
				if (is(head(f->item[k]), "with"))
					for (j = 1; j < f->item[k]->count; j++)
						if (is(f->item[k]->item[j], "no-report") || is(f->item[k]->item[j], "no-log"))
							*defaults = 1 | 8;
			break;
		}
	*last = rule(c, f, *last);
}

static int
compile(const struct sbpl_input *in, void **code, size_t *length, char **error)
{
	struct compiler *c = calloc(1, sizeof(*c));
	struct rule *last = NULL;
	unsigned defaults = 1 | 4, fallback, table[NOPS];
	int op, r = -1;
	long version = 1;
	uint8_t *out, *p;
	size_t head_len, total, i;
	struct block *b;

	*code = NULL;
	*length = 0;
	*error = NULL;
	if (c == NULL) {
		*error = strdup("out of memory");
		return -1;
	}
	c->params = in->params;
	c->nparams = in->params != NULL ? in->count : 0;
	c->dir = in->dir;
	if (evaluate(c, in) == 0)
		for (version = c->emitted->item[0]->number, i = 1; i < c->emitted->count && c->error == NULL; i++)
			top(c, c->emitted->item[i], &last, &defaults);
	if (c->error == NULL) {
		fallback = terminal(c, defaults);
		for (op = 0; op < NOPS && c->error == NULL; op++)
			table[op] = op == 0 ? fallback : operation(c, op, last, implicit(c, op, version, defaults, fallback), version);
	}
	if (c->error == NULL) {
		head_len = (16 + 2 * c->nres + 2 * c->nvars + 2 * NOPS + 7) & ~(size_t)7;
		total = head_len + 8 * c->nnodes + c->poollen;
		if ((out = calloc(1, total)) == NULL)
			fail(c, "out of memory");
		else {
			out[2] = c->nnodes;
			out[3] = c->nnodes >> 8;
			out[4] = NOPS;
			out[5] = c->nvars;
			out[12] = c->nres;
			out[13] = c->nres >> 8;
			p = out + 16;
			for (i = 0; i < c->nres; i++, p += 2) {
				p[0] = c->res[i];
				p[1] = c->res[i] >> 8;
			}
			for (i = 0; i < c->nvars; i++, p += 2) {
				p[0] = c->vars[i];
				p[1] = c->vars[i] >> 8;
			}
			for (op = 0; op < NOPS; op++, p += 2) {
				unsigned n = c->nnodes - 1 - table[op];

				p[0] = n;
				p[1] = n >> 8;
			}
			/* a node's successors are made before it; in the profile they come after it, as Apple's compiler orders them */
			for (i = 0, p = out + head_len; i < c->nnodes; i++, p += 8) {
				memcpy(p, c->nodes[c->nnodes - 1 - i], 8);
				if (p[0] != 0)
					continue;
				for (int e = 4; e < 8; e += 2) {
					unsigned n = c->nnodes - 1 - (p[e] | p[e + 1] << 8);

					p[e] = n;
					p[e + 1] = n >> 8;
				}
			}
			if (c->poollen != 0)
				memcpy(out + head_len + 8 * c->nnodes, c->pool, c->poollen);
			*code = out;
			*length = total;
			r = 0;
		}
	}
	if (r != 0)
		*error = strdup(c->error != NULL ? c->error : "compilation failed");
	while ((b = c->blocks) != NULL) {
		c->blocks = b->next;
		free(b);
	}
	free(c->pool);
	free(c->nodes);
	free(c->chain);
	free(c);
	return r;
}

int
sbpl_compile(const char *text, const char *const *params, size_t nparams, void **code, size_t *length, char **error)
{
	struct sbpl_input in = { .text = text, .params = params, .count = nparams };

	return compile(&in, code, length, error);
}

int
sbpl_compile_input(const struct sbpl_input *in, void **code, size_t *length, char **error)
{
	return compile(in, code, length, error);
}
