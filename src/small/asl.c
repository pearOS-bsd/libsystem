/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * syslog(3) for the libsystem_asl slot: openlog, syslog, vsyslog, closelog, setlogmask.  Apple's library hands the message to ASL and the
 * unified log; here it goes, as in every BSD, to the datagram socket /var/run/log of syslogd, with the usual "<pri>Mmm dd hh:mm:ss ident[pid]: text".
 * Of the ASL API (asl.h, asl_object.h of Apple's syslog) there are the message, query, list and client objects and what Libc's utmpx and Libinfo call: asl_new, asl_set, asl_get, asl_set_query,
 * asl_append, asl_get_index, asl_next, asl_prev, asl_match, asl_search, asl_open, asl_close, asl_send, asl_log, asl_retain, asl_release, asl_free.  A message sent
 * (asl_send, asl_log) goes to syslogd's socket as a line of text; there is no ASL store behind it (that is Apple's syslogd with its own database files), so a search
 * (asl_match, asl_search) finds nothing: the answer of an ASL with an empty store.
 */
#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <sys/socket.h>
#include <sys/un.h>
/* the values of <syslog.h>, not included: its prototypes carry the $DARWIN_EXTSN labels this file defines itself */
#define LOG_PID 0x01
#define LOG_CONS 0x02
#define LOG_PERROR 0x20
#define LOG_USER (1 << 3)
#define LOG_FACMASK 0x03f8
#define LOG_PRIMASK 0x07
#define LOG_PRI(p) ((p) & LOG_PRIMASK)
#define LOG_MASK(pri) (1 << (pri))

void vsyslog(int, const char *, va_list); void openlog(const char *, int, int); void syslog(int, const char *, ...);
static const char *ident; static int logopt, logfac = LOG_USER, mask = 0xff, fd = -1;

void openlog(const char *id, int opt, int fac) { ident = id; logopt = opt; if (fac) logfac = fac & LOG_FACMASK; }
void closelog(void) { if (fd >= 0) close(fd); fd = -1; }
int setlogmask(int m) { int o = mask; if (m) mask = m; return o; }

void vsyslog(int pri, const char *fmt, va_list ap)
{
	char buf[1024], msg[900], ts[32]; struct sockaddr_un sa; time_t t; struct tm tm; int n;
	if (!(mask & LOG_MASK(LOG_PRI(pri)))) return;
	if (!(pri & LOG_FACMASK)) pri |= logfac;
	t = time(0); localtime_r(&t, &tm); strftime(ts, sizeof ts, "%b %e %T", &tm);
	vsnprintf(msg, sizeof msg, fmt, ap);
	n = snprintf(buf, sizeof buf, "<%d>%s %s%s%.0d%s: %s", pri, ts, ident ? ident : "", (logopt & LOG_PID) ? "[" : "", (logopt & LOG_PID) ? getpid() : 0, (logopt & LOG_PID) ? "]" : "", msg);
	if (n >= (int)sizeof buf) n = sizeof buf - 1;
	if (fd < 0) fd = socket(AF_UNIX, SOCK_DGRAM, 0);
	memset(&sa, 0, sizeof sa); sa.sun_family = AF_UNIX; strcpy(sa.sun_path, "/var/run/log");
	if (fd < 0 || sendto(fd, buf, n, 0, (struct sockaddr *)&sa, sizeof sa) < 0) {
		if (logopt & LOG_CONS) write(2, buf, n);
	}
	if (logopt & LOG_PERROR) { write(2, msg, strlen(msg)); write(2, "\n", 1); }
}
void syslog(int pri, const char *fmt, ...) { va_list ap; va_start(ap, fmt); vsyslog(pri, fmt, ap); va_end(ap); }
/* the $DARWIN_EXTSN names the SDK headers use (sys/cdefs.h: __DARWIN_EXTSN) */
void syslog_ext(int pri, const char *fmt, ...) __asm__("_syslog$DARWIN_EXTSN");
void syslog_ext(int pri, const char *fmt, ...) { va_list ap; va_start(ap, fmt); vsyslog(pri, fmt, ap); va_end(ap); }


/* ---- the ASL objects ---- */
#include <stdlib.h>
#include <stdint.h>
#include <stddef.h>
#define ASL_TYPE_MSG 0
#define ASL_TYPE_QUERY 1
#define ASL_TYPE_LIST 2
#define ASL_TYPE_CLIENT 5
#define ASL_OPT_STDERR 1
struct pear_asl {
	int type, refs;
	int n; char **key, **val; uint32_t *op;	/* message and query: the keys and values (query: and the operation) */
	int nitems, pos; struct pear_asl **items;	/* list: the objects, and where asl_next is */
	char *ident, *facility; uint32_t opts;	/* client */
};
typedef struct pear_asl *asl_object_t;

asl_object_t asl_new(uint32_t type)
{
	asl_object_t o;
	if (type != ASL_TYPE_MSG && type != ASL_TYPE_QUERY && type != ASL_TYPE_LIST) return 0;
	o = calloc(1, sizeof *o);
	if (o) { o->type = type; o->refs = 1; }
	return o;
}
asl_object_t asl_retain(asl_object_t o) { if (o) o->refs++; return o; }
void asl_release(asl_object_t o)
{
	int i;
	if (!o || --o->refs > 0) return;
	for (i = 0; i < o->n; i++) { free(o->key[i]); free(o->val[i]); }
	for (i = 0; i < o->nitems; i++) asl_release(o->items[i]);
	free(o->key); free(o->val); free(o->op); free(o->items); free(o->ident); free(o->facility); free(o);
}
void asl_free(asl_object_t o) { asl_release(o); }

static int setkv(asl_object_t o, const char *k, const char *v, uint32_t op)
{
	int i; char *kk, *vv;
	if (!o || !k || (o->type != ASL_TYPE_MSG && o->type != ASL_TYPE_QUERY)) return -1;
	for (i = 0; i < o->n; i++) if (!strcmp(o->key[i], k) && o->type == ASL_TYPE_MSG) break;
	if (i == o->n) {
		char **nk = realloc(o->key, (o->n + 1) * sizeof *nk), **nv; uint32_t *no;
		if (!nk) return -1; o->key = nk;
		nv = realloc(o->val, (o->n + 1) * sizeof *nv); if (!nv) return -1; o->val = nv;
		no = realloc(o->op, (o->n + 1) * sizeof *no); if (!no) return -1; o->op = no;
		if (!(kk = strdup(k))) return -1;
		o->key[i] = kk; o->val[i] = 0; o->op[i] = 0; o->n++;
	}
	vv = v ? strdup(v) : 0;
	if (v && !vv) return -1;
	free(o->val[i]); o->val[i] = vv; o->op[i] = op;
	return 0;
}
int asl_set(asl_object_t o, const char *k, const char *v) { return o && o->type == ASL_TYPE_MSG ? setkv(o, k, v, 0) : -1; }
int asl_set_query(asl_object_t o, const char *k, const char *v, uint32_t op) { return o && o->type == ASL_TYPE_QUERY ? setkv(o, k, v, op) : -1; }
const char *asl_get(asl_object_t o, const char *k)
{
	int i;
	if (!o || !k) return 0;
	for (i = 0; i < o->n; i++) if (!strcmp(o->key[i], k)) return o->val[i];
	return 0;
}
void asl_append(asl_object_t list, asl_object_t o)
{
	asl_object_t *n;
	if (!list || !o || list->type != ASL_TYPE_LIST) return;
	n = realloc(list->items, (list->nitems + 1) * sizeof *n);
	if (!n) return;
	list->items = n; list->items[list->nitems++] = asl_retain(o);
}
asl_object_t asl_get_index(asl_object_t list, size_t i) { return list && list->type == ASL_TYPE_LIST && i < (size_t)list->nitems ? list->items[i] : 0; }
asl_object_t asl_next(asl_object_t list) { return list && list->type == ASL_TYPE_LIST && list->pos < list->nitems ? list->items[list->pos++] : 0; }
asl_object_t asl_prev(asl_object_t list) { return list && list->type == ASL_TYPE_LIST && list->pos > 0 ? list->items[--list->pos] : 0; }
/* no store to search: an empty list (what an ASL store with no matching record gives) */
asl_object_t asl_match(asl_object_t data, asl_object_t query, size_t *last, size_t start, size_t count, uint32_t duration, int32_t dir)
{
	(void)data; (void)query; (void)start; (void)count; (void)duration; (void)dir;
	if (last) *last = 0;
	return asl_new(ASL_TYPE_LIST);
}
asl_object_t asl_search(asl_object_t data, asl_object_t query) { (void)data; (void)query; return asl_new(ASL_TYPE_LIST); }

asl_object_t asl_open(const char *ident, const char *facility, uint32_t opts)
{
	asl_object_t c = calloc(1, sizeof *c);
	if (!c) return 0;
	c->type = ASL_TYPE_CLIENT; c->refs = 1; c->opts = opts;
	c->ident = ident ? strdup(ident) : 0; c->facility = facility ? strdup(facility) : 0;
	return c;
}
void asl_close(asl_object_t c) { asl_release(c); }

static void sendtext(asl_object_t c, int level, const char *text)
{
	const char *old = ident; int oldopt = logopt;
	if (c && c->ident) ident = c->ident;
	if (c && (c->opts & ASL_OPT_STDERR)) logopt |= LOG_PERROR;
	syslog(level < 0 || level > 7 ? 5 : level, "%s", text);
	ident = old; logopt = oldopt;
}
int asl_send(asl_object_t c, asl_object_t msg)
{
	const char *t = asl_get(msg, "Message"), *l = asl_get(msg, "Level");
	if (!msg || msg->type != ASL_TYPE_MSG) return -1;
	sendtext(c, l ? atoi(l) : 5, t ? t : "");
	return 0;
}
int asl_log(asl_object_t c, asl_object_t msg, int level, const char *fmt, ...)
{
	char b[1024]; va_list ap;
	va_start(ap, fmt); vsnprintf(b, sizeof b, fmt ? fmt : "", ap); va_end(ap);
	(void)msg;
	sendtext(c, level, b);
	return 0;
}
