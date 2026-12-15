/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * syslog(3) for the libsystem_asl slot: openlog, syslog, vsyslog, closelog, setlogmask.  Apple's library hands the message to ASL and the
 * unified log; here it goes, as in every BSD, to the datagram socket /var/run/log of syslogd, with the usual "<pri>Mmm dd hh:mm:ss ident[pid]: text".
 * The ASL API itself (asl_log, asl_search ...) is not here.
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
