/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * The profile compiler of libsandbox: the sandbox profile language (SBPL, a Scheme) to the byte code that Sandbox.kext of macOS
 * 26.7.2 runs, and darwinator (src/sb_eval.c has the layout).  Apple's compiler runs the profile in a Scheme interpreter; this one
 * takes the rules themselves: (version 1), (allow|deny OPERATION... FILTER... (with MODIFIER...)), (define NAME value), (if ...),
 * (when ...), (unless ...), (param "X"), (string-append ...), require-all, require-any, require-not and the filters of rules[]
 * below.  A profile with procedures of its own (Apple's do) is refused.  Checked against the kernel of a Mac (test/sbpl_mac.c).
 */
#include <errno.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "sbpl.h"

#define	NOPS	200

static const char *const ops[NOPS] = {
#include "sb_ops.h"
};

enum { F_PATH = 1, F_IPC_NAME = 5, F_GLOBAL_NAME = 6, F_LOCAL_NAME = 7, F_LOCAL = 8, F_REMOTE = 9, F_SOCK_DOMAIN = 11, F_SOCK_TYPE = 12,
    F_SOCK_PROTOCOL = 13, F_TARGET = 14, F_EXTENSION = 23, F_PREFERENCE_DOMAIN = 28, F_VNODE_TYPE = 29, F_SYSCTL_NAME = 38,
    F_PROCESS_PATH = 39, F_XPC_SERVICE_NAME = 50, F_SIGNING_ID = 51, F_ENT_TRUE = 87, F_ENT_PRESENT = 88 };

/* ---- the reader ---- */

enum { T_LIST, T_SYMBOL, T_STRING, T_REGEX, T_NUMBER, T_BOOL };
struct node {
	int		type;
	char		*text;		/* symbol, string, regex */
	long		number;
	struct node	**item;
	size_t		count;
};

/* every allocation of a compilation is on one list: freed together, whatever happens */
struct block { struct block *next; };
struct compiler {
	struct block	*blocks;
	const char	*const *params;
	size_t		nparams;
	const char	*error;
	char		errbuf[256];
	struct define	{ const char *name; struct node *value; } def[128];
	size_t		ndef;
	/* output */
	uint8_t		*pool;
	size_t		poollen, poolcap;
	uint8_t		(*nodes)[8];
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

static void
skip(const char **s)
{
	for (;;) {
		if (**s == ';') {
			while (**s != 0 && **s != '\n')
				(*s)++;
		} else if (**s == ' ' || **s == '\t' || **s == '\r' || **s == '\n')
			(*s)++;
		else
			return;
	}
}

static struct node *
read_node(struct compiler *c, const char **s, int depth)
{
	struct node *n = alloc(c, sizeof(*n));
	const char *b;
	size_t len, cap = 0;
	char *o;

	skip(s);
	if (n == NULL || depth > 64) {
		fail(c, "the profile is nested too deeply");
		return NULL;
	}
	if (**s == 0) {
		fail(c, "syntax error: expecting ')'");
		return NULL;
	}
	if (**s == '(') {
		struct node **item = NULL;

		(*s)++;
		n->type = T_LIST;
		for (skip(s); **s != ')'; skip(s)) {
			struct node *v = read_node(c, s, depth + 1), **more;

			if (v == NULL)
				return NULL;
			if (n->count == cap) {
				cap = cap != 0 ? cap * 2 : 8;
				if ((more = alloc(c, cap * sizeof(*more))) == NULL)
					return NULL;
				if (n->count != 0)
					memcpy(more, item, n->count * sizeof(*more));
				item = more;
			}
			item[n->count++] = v;
		}
		(*s)++;
		n->item = item;
		return n;
	}
	if (**s == ')') {
		fail(c, "syntax error: illegal token");
		return NULL;
	}
	if (**s == '"' || (**s == '#' && (*s)[1] == '"')) {
		bool regex = **s == '#';

		*s += regex ? 2 : 1;
		n->type = regex ? T_REGEX : T_STRING;
		if ((o = n->text = alloc(c, strlen(*s) + 1)) == NULL)
			return NULL;
		for (; **s != '"'; (*s)++) {
			if (**s == 0) {
				fail(c, "Error reading string");
				return NULL;
			}
			/* a regex keeps its backslashes, but \" is the quote */
			if (**s == '\\' && (*s)[1] != 0 && (!regex || (*s)[1] == '"'))
				(*s)++;
			else if (**s == '\\' && (*s)[1] != 0)
				*o++ = *(*s)++;
			*o++ = **s;
		}
		(*s)++;
		return n;
	}
	for (b = *s; **s != 0 && strchr(" \t\r\n();\"", **s) == NULL; (*s)++)
		;
	len = *s - b;
	if ((n->text = alloc(c, len + 1)) == NULL)
		return NULL;
	memcpy(n->text, b, len);
	if (strcmp(n->text, "#t") == 0 || strcmp(n->text, "#f") == 0) {
		n->type = T_BOOL;
		n->number = n->text[1] == 't';
	} else if (n->text[0] >= '0' && n->text[0] <= '9') {
		n->type = T_NUMBER;
		n->number = strtol(n->text, NULL, 0);
	} else
		n->type = T_SYMBOL;
	return n;
}

/* ---- the little of Scheme that profiles of rules use ---- */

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

static struct node *value(struct compiler *, struct node *, int);

static struct node *
make_string(struct compiler *c, const char *text)
{
	struct node *n = alloc(c, sizeof(*n));

	if (n != NULL) {
		n->type = T_STRING;
		if ((n->text = alloc(c, strlen(text) + 1)) != NULL)
			strcpy(n->text, text);
	}
	return n;
}

static bool
truth(struct compiler *c, struct node *n, int depth)
{
	struct node *h = head(n);
	size_t i;

	if (is(h, "not") && n->count == 2)
		return !truth(c, n->item[1], depth + 1);
	if (is(h, "and") || is(h, "or")) {
		bool and = h->text[0] == 'a';

		for (i = 1; i < n->count; i++)
			if (truth(c, n->item[i], depth + 1) != and)
				return !and;
		return and;
	}
	if ((is(h, "equal?") || is(h, "string=?")) && n->count == 3) {
		struct node *a = value(c, n->item[1], depth + 1), *b = value(c, n->item[2], depth + 1);

		return a != NULL && b != NULL && a->text != NULL && b->text != NULL && strcmp(a->text, b->text) == 0;
	}
	n = value(c, n, depth + 1);
	return n != NULL && !(n->type == T_BOOL && n->number == 0);
}

static struct node *
value(struct compiler *c, struct node *n, int depth)
{
	struct node *h = head(n);
	size_t i;

	if (n == NULL || depth > 32) {
		fail(c, "the profile is nested too deeply");
		return NULL;
	}
	if (n->type == T_SYMBOL) {
		for (i = c->ndef; i > 0; i--)
			if (strcmp(c->def[i - 1].name, n->text) == 0)
				return c->def[i - 1].value;
		return n;		/* a constant of a filter: self, REGULAR-FILE, AF_UNIX ... */
	}
	if (is(h, "param") && n->count == 2) {
		struct node *k = value(c, n->item[1], depth + 1);
		struct node *f;

		if (k == NULL || k->text == NULL)
			return NULL;
		for (i = 0; i + 1 < c->nparams; i += 2)
			if (strcmp(c->params[i], k->text) == 0)
				return make_string(c, c->params[i + 1]);
		if ((f = alloc(c, sizeof(*f))) != NULL)
			f->type = T_BOOL;		/* a parameter that is not set is #f */
		return f;
	}
	if (is(h, "string-append")) {
		char *s = NULL, *more;
		size_t len = 0;

		for (i = 1; i < n->count; i++) {
			struct node *v = value(c, n->item[i], depth + 1);

			if (v == NULL || v->type != T_STRING) {
				fail(c, "string-append: not a string");
				return NULL;
			}
			if ((more = alloc(c, len + strlen(v->text) + 1)) == NULL)
				return NULL;
			if (len != 0)
				memcpy(more, s, len);
			strcpy(more + len, v->text);
			len += strlen(v->text);
			s = more;
		}
		return make_string(c, s != NULL ? s : "");
	}
	return n;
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
	size_t i;

	for (i = 0; i < c->nnodes; i++)
		if (memcmp(c->nodes[i], n, 8) == 0)
			return i;
	if (c->nnodes == c->nodecap) {
		size_t cap = c->nodecap != 0 ? c->nodecap * 2 : 64;
		uint8_t (*p)[8] = realloc(c->nodes, cap * 8);

		if (p == NULL || cap > 0x10000) {
			free(p);
			c->nodes = NULL;
			c->nodecap = c->nnodes = 0;
			fail(c, "the profile is too large");
			return 0;
		}
		c->nodes = p;
		c->nodecap = cap;
	}
	memcpy(c->nodes[c->nnodes], n, 8);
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
	{ "self", 1 }, { "pgrp", 2 }, { "others", 3 }, { "children", 4 }, { "same-sandbox", 5 },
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
	f = value(c, f, 0);
	if (f == NULL)
		return no;
	if (f->type == T_BOOL)
		return f->number ? yes : no;
	h = head(f);
	if (h == NULL || h->type != T_SYMBOL) {
		fail(c, "unknown filter %s", f->text != NULL ? f->text : "");
		return no;
	}
	if (is(h, "require-all")) {
		for (i = f->count - 1; i > 0; i--)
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
	if (k == sizeof(rules) / sizeof(rules[0]) || f->count < 2) {
		fail(c, "unknown filter %s", h->text);
		return no;
	}
	/* more than one argument: any of them */
	for (i = f->count - 1; i > 0; i--) {
		struct node *v = value(c, f->item[i], 0);
		unsigned filter = rules[k].filter, arg = 0;
		bool path = filter == F_PATH || filter == F_PROCESS_PATH;

		if (v == NULL)
			return no;
		if (v->type == T_BOOL && !v->number)	/* a parameter that is not set matches nothing */
			continue;
		switch (rules[k].kind) {
		case 0: case 1: case 2:
			if (v->type == T_REGEX) {
				filter |= 0x80;
				arg = regex(c, v->text, path);
			} else if (v->type == T_STRING)
				arg = pattern(c, v->text, rules[k].kind, path);
			else
				fail(c, "%s: not a string", rules[k].name);
			break;
		case 3:
			if (v->type != T_REGEX && v->type != T_STRING)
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
		struct node *v = value(c, f->item[2], 0);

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
parent_of(int op)
{
	int best = 0, i;
	size_t len = 0;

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
			size_t len = strlen(x->text);

			for (op = 0; op < NOPS && strcmp(ops[op], x->text) != 0; op++)
				;
			if (op == NOPS)		/* "process-exec" is the group "process-exec*" */
				for (op = 0; op < NOPS && (strncmp(ops[op], x->text, len) != 0 || strcmp(ops[op] + len, "*") != 0); op++)
					;
			if (op == NOPS)
				fail(c, "unbound variable: %s", x->text);
			else
				r->named[op] = 1;
		} else if (is(head(x), "with")) {
			size_t k;

			for (k = 1; k < x->count; k++)
				if (is(x->item[k], "no-report"))
					r->flags = (r->flags & ~4u) | 8;
				else if (is(x->item[k], "report"))
					r->flags |= 4;
		}
	}
	return r;
}

/* the start node of one operation: its own rules, the last first, then those of its groups, then the default */
static unsigned
operation(struct compiler *c, int op, const struct rule *last, unsigned fallback)
{
	const struct rule *r;
	unsigned next = fallback, yes;
	int chain[8], depth = 0, o, level;
	struct rule const *list[512];
	size_t n;

	for (o = op; o != 0 && depth < 8; o = parent_of(o))
		chain[depth++] = o;
	/* build from the weakest: the outermost group's first rule ... the operation's own last rule */
	for (level = depth - 1; level >= 0; level--) {
		o = chain[level];
		for (r = last, n = 0; r != NULL && n < 512; r = r->next)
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
	return next;
}

static void
top(struct compiler *c, struct node *f, struct rule **last, unsigned *defaults, int *version, int depth)
{
	struct node *h = head(f);
	size_t i;

	if (depth > 32 || h == NULL || h->type != T_SYMBOL) {
		fail(c, "a form that is not understood");
		return;
	}
	if (is(h, "version")) {
		*version = 1;
		return;
	}
	if (!*version) {
		fail(c, "no version specified");
		return;
	}
	if (is(h, "allow") || is(h, "deny")) {
		if (f->count >= 2 && is(f->item[1], "default")) {
			*defaults = is(h, "deny") ? 1 | 4 : 0;
			for (i = 2; i < f->count; i++)
				if (is(head(f->item[i]), "with") && f->item[i]->count > 1 && is(f->item[i]->item[1], "no-report"))
					*defaults = 1 | 8;
		} else
			*last = rule(c, f, *last);
		return;
	}
	if (is(h, "define") && f->count == 3 && f->item[1]->type == T_SYMBOL) {
		if (c->ndef >= sizeof(c->def) / sizeof(c->def[0])) {
			fail(c, "too many definitions");
			return;
		}
		c->def[c->ndef].value = value(c, f->item[2], 0);
		c->def[c->ndef++].name = f->item[1]->text;
		return;
	}
	if ((is(h, "if") && (f->count == 3 || f->count == 4)) || ((is(h, "when") || is(h, "unless")) && f->count >= 2)) {
		bool yes = truth(c, f->item[1], 0);

		if (is(h, "if")) {
			if (yes)
				top(c, f->item[2], last, defaults, version, depth + 1);
			else if (f->count == 4)
				top(c, f->item[3], last, defaults, version, depth + 1);
		} else if (yes == is(h, "when"))
			for (i = 2; i < f->count; i++)
				top(c, f->item[i], last, defaults, version, depth + 1);
		return;
	}
	if (is(h, "begin")) {
		for (i = 1; i < f->count; i++)
			top(c, f->item[i], last, defaults, version, depth + 1);
		return;
	}
	fail(c, "unbound variable: %s", h->text);
}

int
sbpl_compile(const char *text, const char *const *params, size_t nparams, void **code, size_t *length, char **error)
{
	struct compiler *c = calloc(1, sizeof(*c));
	struct rule *last = NULL;
	unsigned defaults = 1 | 4, fallback, table[NOPS];
	int version = 0, op, r = -1;
	const char *s = text;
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
	c->params = params;
	c->nparams = params != NULL ? nparams : 0;
	for (skip(&s); *s != 0 && c->error == NULL; skip(&s)) {
		struct node *f = read_node(c, &s, 0);

		if (f != NULL && c->error == NULL)
			top(c, f, &last, &defaults, &version, 0);
	}
	if (c->error == NULL && !version)
		fail(c, "no version specified");
	if (c->error == NULL) {
		fallback = terminal(c, defaults);
		for (op = 0; op < NOPS; op++)
			table[op] = op == 0 ? fallback : operation(c, op, last, fallback);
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
	free(c);
	return r;
}
