// SPDX-License-Identifier: BSD-2-Clause
// os_log format buffers and the composition of messages (os_log_fmt_compose of 26.7.2).
// Buffer: u8 summary, u8 item count, then items {u8 descriptor, u8 size, data[size]}.
// Descriptor: low nibble 1 private, 2 public, 5 sensitive; high nibble 0 scalar, 1 count/precision, 2 string,
// 3 data (%.*P), 4 object, 5 wide string, 6 errno, 7 mask.
#include <ctype.h>
#include <errno.h>
#include <signal.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <wchar.h>
#include <uuid/uuid.h>
#include <mach/mach.h>
#include <mach/mach_error.h>
#include "trace.h"

extern const char *bootstrap_strerror(kern_return_t);
extern void *objc_autoreleasePoolPush(void); extern void objc_autoreleasePoolPop(void *);
extern void *objc_msgSend(void); extern void *sel_registerName(const char *);

enum { K_SCALAR, K_COUNT, K_STRING, K_DATA, K_OBJC, K_WIDE, K_ERRNO, K_MASK };
enum { L_NONE, L_HH, L_H, L_L, L_LL, L_J, L_Z, L_T, L_BIGL };

struct spec {
	char flags[8]; int width, prec; bool star_width, star_prec, has_prec;
	int lenmod; char conv;
	char annot[96];			// inside %{...}
};

// Parses a conversion starting at '%'; returns its length, 0 if it is not one.
static size_t parse_spec(const char *f, struct spec *s)
{
	const char *p = f + 1;
	memset(s, 0, sizeof *s);
	s->width = -1; s->prec = -1;
	if (*p == '{') {
		const char *e = strchr(p, '}');
		if (!e) return 0;
		size_t n = (size_t)(e - p - 1);
		if (n >= sizeof s->annot) n = sizeof s->annot - 1;
		memcpy(s->annot, p + 1, n);
		p = e + 1;
	}
	size_t nf = 0;
	while (*p && strchr("-+ #0'", *p)) { if (nf < sizeof s->flags - 1 && !strchr(s->flags, *p)) s->flags[nf++] = *p; p++; }
	if (*p == '*') { s->star_width = true; p++; }
	else if (isdigit((unsigned char)*p)) { s->width = 0; while (isdigit((unsigned char)*p)) s->width = s->width * 10 + *p++ - '0'; }
	if (*p == '.') {
		p++; s->has_prec = true;
		if (*p == '*') { s->star_prec = true; p++; }
		else { s->prec = 0; while (isdigit((unsigned char)*p)) s->prec = s->prec * 10 + *p++ - '0'; }
	}
	switch (*p) {
	case 'h': s->lenmod = p[1] == 'h' ? L_HH : L_H; p += p[1] == 'h' ? 2 : 1; break;
	case 'l': s->lenmod = p[1] == 'l' ? L_LL : L_L; p += p[1] == 'l' ? 2 : 1; break;
	case 'q': s->lenmod = L_LL; p++; break;
	case 'j': s->lenmod = L_J; p++; break;
	case 'z': s->lenmod = L_Z; p++; break;
	case 't': s->lenmod = L_T; p++; break;
	case 'L': s->lenmod = L_BIGL; p++; break;
	}
	if (!*p || !strchr("diouxXDOUaAeEfFgGcCsSpPm@%", *p)) return 0;
	s->conv = *p;
	return (size_t)(p + 1 - f);
}

// the annotation is a comma separated list: privacy words and at most one type name
static bool annot_has(const char *a, const char *word)
{
	size_t n = strlen(word);
	for (const char *p = a; *p; ) {
		while (*p == ' ' || *p == ',') p++;
		const char *e = p; while (*e && *e != ',') e++;
		const char *t = e; while (t > p && t[-1] == ' ') t--;
		if ((size_t)(t - p) == n && !memcmp(p, word, n)) return true;
		p = e;
	}
	return false;
}
static bool annot_type(const char *a, char *out, size_t cap)
{
	for (const char *p = a; *p; ) {
		while (*p == ' ' || *p == ',') p++;
		const char *e = p; while (*e && *e != ',') e++;
		const char *t = e; while (t > p && t[-1] == ' ') t--;
		size_t n = (size_t)(t - p);
		char w[64];
		if (n && n < sizeof w) {
			memcpy(w, p, n); w[n] = 0;
			if (strcmp(w, "public") && strcmp(w, "private") && strcmp(w, "sensitive") && !strchr(w, '=')) { snprintf(out, cap, "%s", w); return true; }
		}
		p = e;
	}
	out[0] = 0;
	return false;
}

static uint64_t scalar(const uint8_t *d, unsigned n, bool sign)
{
	switch (n) {
	case 1: return sign ? (uint64_t)(int64_t)(int8_t)d[0] : d[0];
	case 2: { uint16_t v; memcpy(&v, d, 2); return sign ? (uint64_t)(int64_t)(int16_t)v : v; }
	case 4: { uint32_t v; memcpy(&v, d, 4); return sign ? (uint64_t)(int64_t)(int32_t)v : v; }
	case 8: { uint64_t v; memcpy(&v, d, 8); return v; }
	}
	return 0;
}

static void scaled(blob_t *b, uint64_t v, unsigned base, const char *const *units)
{
	unsigned i = 0; uint64_t rem = 0;
	while (v > 999 && units[i + 1]) { rem = v % base; v /= base; i++; }
	unsigned cents = (unsigned)((double)(rem * 100) / base + 0.5);
	if (cents == 100) { v++; cents = 0; }
	if (i && v < 10 && cents % 10) blob_addf(b, "%llu.%02u %s", (unsigned long long)v, cents, units[i]);
	else if (i && v <= 99 && cents) blob_addf(b, "%llu.%01u %s", (unsigned long long)v, cents / 10, units[i]);
	else blob_addf(b, "%llu %s", (unsigned long long)v, units[i]);
}

static const char *const u_bytes[] = { "B", "kB", "MB", "GB", "TB", "PB", "EB", NULL };
static const char *const u_iec_bytes[] = { "B", "KiB", "MiB", "GiB", "TiB", "PiB", "EiB", NULL };
static const char *const u_bitrate[] = { "bps", "kbps", "Mbps", "Gbps", "Tbps", "Pbps", "Ebps", NULL };
static const char *const u_iec_bitrate[] = { "bps", "Kibps", "Mibps", "Gibps", "Tibps", "Pibps", "Eibps", NULL };

static void add_mode(blob_t *b, uint32_t m)
{
	char s[11];
	s[0] = "-pc#d#b#-#l#s#w#"[m >> 12 & 0xf];
	for (int i = 0; i < 3; i++) {
		unsigned bits = m >> (6 - 3 * i) & 7, special = m & (04000u >> i);
		s[1 + 3 * i] = bits & 4 ? 'r' : '-';
		s[2 + 3 * i] = bits & 2 ? 'w' : '-';
		char x = i == 2 ? 't' : 's';
		s[3 + 3 * i] = special ? (bits & 1 ? x : (char)(x - 32)) : (bits & 1 ? 'x' : '-');
	}
	s[10] = 0;
	blob_adds(b, s);
}

// built-in value types; false: not one, format normally
static bool builtin(blob_t *b, const char *type, const struct spec *s, const uint8_t *d, unsigned n)
{
	bool isint = strchr("diouxXc", s->conv) != NULL;
	if (!strcmp(type, "bool") || !strcmp(type, "BOOL")) {
		if (!isint) return false;
		uint64_t v = scalar(d, n, false);
		blob_adds(b, type[0] == 'B' ? (v ? "YES" : "NO") : (v ? "true" : "false"));
	} else if (!strcmp(type, "darwin.errno")) {
		if (!isint || n != 4) return false;
		int v = (int)scalar(d, n, true);
		blob_addf(b, "[%d: %s]", v, v ? strerror(v) : "Success");
	} else if (!strcmp(type, "darwin.signal")) {
		if (!isint || n != 4) return false;
		int v = (int)scalar(d, n, true);
		if (v >= 0 && v < 32) blob_addf(b, "[sig%s: %s]", sys_signame[v], sys_siglist[v]);
		else blob_addf(b, "[%d: Unknown signal]", v);
	} else if (!strcmp(type, "darwin.mode")) {
		if (!isint || n != 4) return false;
		add_mode(b, (uint32_t)scalar(d, n, false));
	} else if (!strcmp(type, "mach.errno")) {
		if (!isint || n != 4) return false;
		uint32_t v = (uint32_t)scalar(d, n, false);
		blob_addf(b, "[%#x: %s]", v, v - 1100 < 7 ? bootstrap_strerror((kern_return_t)v) : mach_error_string((kern_return_t)(v & 0xffffc1ff)));
	} else if (!strcmp(type, "bytes") || !strcmp(type, "iec-bytes") || !strcmp(type, "bitrate") || !strcmp(type, "iec-bitrate")) {
		if (!isint) return false;
		bool iec = type[0] == 'i';
		const char *const *u = type[iec ? 4 : 0] == 'b' && type[iec ? 5 : 1] == 'y' ? (iec ? u_iec_bytes : u_bytes) : (iec ? u_iec_bitrate : u_bitrate);
		scaled(b, scalar(d, n, false), iec ? 1024 : 1000, u);
	} else if (!strcmp(type, "time_t")) {
		if (!isint || (n != 4 && n != 8)) return false;
		blob_localtime(b, (long)scalar(d, n, true), 0, 3);
	} else if (!strcmp(type, "timeval") || !strcmp(type, "timespec")) {
		if (s->conv != 'P' || n != 16) return false;
		long sec; memcpy(&sec, d, 8);
		long sub = type[4] == 'v' ? (long)(int)scalar(d + 8, 4, true) : (long)scalar(d + 8, 8, true);
		blob_localtime(b, sec, sub, type[4] == 'v');
	} else if (!strcmp(type, "uuid_t")) {
		if (s->conv != 'P' || n != 16) return false;
		char u[37]; uuid_unparse_upper(d, u); blob_adds(b, u);
	} else
		return false;
	return true;
}

static void printf_one(blob_t *b, const struct spec *s, int width, bool has_w, int prec, bool has_p, const char *lenmod, char conv, int kind, uint64_t iv, double dv, const void *pv)
{
	char f[32];
	snprintf(f, sizeof f, "%%%s%s%s%s%c", s->flags, has_w ? "*" : "", has_p ? ".*" : "", lenmod, conv);
#define GO(v) do { if (has_w && has_p) blob_addf(b, f, width, prec, v); else if (has_w) blob_addf(b, f, width, v); else if (has_p) blob_addf(b, f, prec, v); else blob_addf(b, f, v); } while (0)
	if (kind == 0) GO(iv);
	else if (kind == 1) GO(dv);
	else if (kind == 2) GO((const char *)pv);
	else if (kind == 3) GO((int)iv);
	else GO(pv);
#undef GO
}

static void add_object(blob_t *b, void *obj)
{
	if (!obj) { blob_adds(b, "(null)"); return; }
	void *pool = objc_autoreleasePoolPush();
	void *d = ((void *(*)(void *, void *))objc_msgSend)(obj, sel_registerName("description"));
	const char *u = d ? ((const char *(*)(void *, void *))objc_msgSend)(d, sel_registerName("UTF8String")) : NULL;
	blob_adds(b, u ? u : "(null)");
	objc_autoreleasePoolPop(pool);
}

// Composes fmt with the arguments of buf.  Flattened buffers (priv or pub data, items of strings being {u16 offset, u16 length})
// pass the data area in priv (public items' data in pub, when it is apart); live buffers (items are pointers) pass priv == NULL.
void fmt_compose(blob_t *out, const char *fmt, const uint8_t *buf, size_t len, const uint8_t *area, size_t arealen, const uint8_t *pub, size_t publen, bool reveal)
{
	const uint8_t *p = buf + 2, *end = buf + len;
	unsigned left = len >= 2 ? buf[1] : 0;
	int err = errno;
	while (*fmt) {
		size_t n = strcspn(fmt, "%");
		blob_add(out, fmt, n);
		fmt += n;
		if (!*fmt) break;
		struct spec s;
		size_t sl = parse_spec(fmt, &s);
		if (!sl) {
			if (!fmt[1]) break;
			blob_add(out, fmt + 1, 1); fmt += 2; continue;
		}
		if (s.conv == '%') { blob_adds(out, "%"); fmt += sl; continue; }
		fmt += sl;
		int width = s.width, prec = s.prec;
		bool has_w = s.width >= 0, has_p = s.has_prec;
#define NEXT(desc, size, data) \
		if (!left || p + 2 > end || p + 2 + p[1] > end) goto short_buffer; \
		uint8_t desc = p[0]; unsigned size = p[1]; const uint8_t *data = p + 2; p += 2 + size; left--;
		if (s.star_width) { NEXT(d, z, v); (void)d; width = (int)scalar(v, z, true); has_w = true; }
		if (s.star_prec) { NEXT(d, z, v); (void)d; prec = (int)scalar(v, z, true); has_p = prec >= 0; if (s.conv == 'P' && prec < 0) prec = 0; }
		else if (s.has_prec && (s.conv == 's' || s.conv == 'P') && left && p + 2 <= end && (p[0] >> 4) == K_COUNT) { NEXT(d, z, v); (void)d; (void)z; (void)v; }
		if (s.conv == 'm' && !(left && p + 2 <= end && (p[0] >> 4) == K_ERRNO)) { blob_adds(out, strerror(err)); continue; }
		NEXT(desc, size, data);
		int kind = desc >> 4;
		if (kind == K_MASK) { blob_adds(out, "<mask>"); continue; }
		char type[64]; annot_type(s.annot, type, sizeof type);
		bool priv = (desc & 1) && !(desc & 2);
		if ((priv || (kind == K_DATA && !(desc & 2))) && !reveal) { blob_adds(out, "<private>"); continue; }
		bool indirect = kind == K_STRING || kind == K_DATA || kind == K_OBJC || kind == K_WIDE;
		const void *ptr = NULL; unsigned dlen = 0; bool have = true;
		if (indirect && area) {
			uint16_t off = 0, l = 0;
			if (size != 4) goto mismatch;
			memcpy(&off, data, 2); memcpy(&l, data + 2, 2); l &= 0x7fff;
			bool apart = pub && !(desc & 1);
			if ((size_t)off + l > (apart ? publen : arealen)) goto mismatch;
			ptr = (apart ? pub : area) + off; dlen = l; have = l != 0;
		} else if (indirect) {
			ptr = (const void *)(uintptr_t)scalar(data, size, false); dlen = prec > 0 ? (unsigned)prec : 0; have = ptr != NULL;
		}
		switch (s.conv) {
		case 's':
			if (kind != K_STRING || s.lenmod == L_L) goto mismatch;
			if (!have) printf_one(out, &s, width, has_w, prec, has_p, "", 's', 2, 0, 0, "(null)");
			else if (area) printf_one(out, &s, width, has_w, (int)(has_p && prec >= 0 && (unsigned)prec < strnlen(ptr, dlen) ? (unsigned)prec : strnlen(ptr, dlen)), true, "", 's', 2, 0, 0, ptr);
			else printf_one(out, &s, width, has_w, prec, has_p, "", 's', 2, 0, 0, ptr);
			break;
		case 'S':
			if (kind != K_WIDE) goto mismatch;
			{ const wchar_t *w = have ? ptr : L"(null)"; wchar_t tmp[1024]; size_t i = 0, max = area && have ? dlen / 4 : 1023;
			  while (i < max && i < 1023 && w[i] && (!has_p || prec < 0 || i < (size_t)prec)) { tmp[i] = w[i]; i++; }
			  tmp[i] = 0; printf_one(out, &s, width, has_w, 0, false, "l", 's', 4, 0, 0, tmp); }
			break;
		case '@':
			if (kind != K_OBJC) goto mismatch;
			if (!have) blob_adds(out, "(null)");
			else if (area) blob_add(out, ptr, strnlen(ptr, dlen));
			else add_object(out, (void *)ptr);
			break;
		case 'P':
			if (kind != K_DATA) goto mismatch;
			if (type[0] && have && builtin(out, type, &s, ptr, dlen)) break;
			if (!have) blob_adds(out, prec == 0 ? "" : "(null)");
			else blob_hexdump(out, ptr, dlen);
			break;
		case 'm':
			blob_adds(out, strerror(size ? (int)scalar(data, size, true) : err));
			break;
		case 'p':
			if (type[0] && builtin(out, type, &s, data, size)) break;
			printf_one(out, &s, width, has_w, prec, has_p, "", 'p', 4, 0, 0, (void *)(uintptr_t)scalar(data, size, false));
			break;
		case 'a': case 'A': case 'e': case 'E': case 'f': case 'F': case 'g': case 'G':
			if (size == 8) { double v; memcpy(&v, data, 8); printf_one(out, &s, width, has_w, prec, has_p, "", s.conv, 1, 0, v, NULL); }
			else if (size == sizeof(long double)) {
				long double v; memcpy(&v, data, sizeof v);
				char f[32]; snprintf(f, sizeof f, "%%%s*.*L%c", s.flags, s.conv);
				blob_addf(out, f, has_w ? width : 0, has_p ? prec : (s.conv == 'a' || s.conv == 'A' ? -1 : 6), v);
			} else goto mismatch;
			break;
		default: {
			if (kind != K_SCALAR && kind != K_COUNT && kind != K_ERRNO) goto mismatch;
			if (size > 8) goto mismatch;
			if (type[0] && builtin(out, type, &s, data, size)) break;
			char conv = s.conv; const char *lm = "";
			if (conv == 'D') conv = 'd'; else if (conv == 'O') conv = 'o'; else if (conv == 'U') conv = 'u';
			if (conv == 'c' || conv == 'C') { printf_one(out, &s, width, has_w, prec, has_p, conv == 'C' ? "l" : "", 'c', 3, scalar(data, size, false), 0, NULL); break; }
			uint64_t v = scalar(data, size, conv == 'd' || conv == 'i');
			if (s.lenmod == L_HH) v = conv == 'd' || conv == 'i' ? (uint64_t)(int64_t)(int8_t)v : (uint8_t)v;
			else if (s.lenmod == L_H) v = conv == 'd' || conv == 'i' ? (uint64_t)(int64_t)(int16_t)v : (uint16_t)v;
			else if (size == 4 && s.lenmod == L_NONE && conv != 'd' && conv != 'i') v = (uint32_t)v;
			lm = "ll";
			printf_one(out, &s, width, has_w, prec, has_p, lm, conv, 0, v, 0, NULL);
		} }
		continue;
	mismatch:
		{ static const char *const kinds[] = { "SCALAR", "COUNT", "STRING", "PBUFFER", "OBJECT", "WIDE_STRING", "ERRNO", "MASK" };
		  blob_addf(out, "<decode: mismatch for [%.*s] got [%s %s sz:%u]>", (int)sl, fmt - sl, kind < 8 ? kinds[kind] : "?",
			desc & 2 ? "public" : desc & 1 ? "private" : "", !area && kind == K_STRING && size == 8 && scalar(data, 8, false) ? (unsigned)strlen((const char *)(uintptr_t)scalar(data, 8, false)) + 1 : kind == K_STRING && area && size == 4 ? (unsigned)(scalar(data + 2, 2, false) & 0x7fff) : size); }
		continue;
	short_buffer:
		blob_adds(out, "<decode: missing data>");
#undef NEXT
	}
	while (out->len && isspace((unsigned char)out->p[out->len - 1])) out->len--;
	if (out->cap) out->p[out->len] = 0;
}

bool fmt_flatten(flat_t *f, const char *fmt, const uint8_t *buf, uint32_t len, int saved_errno, bool private_on)
{
	blob_t *pub = &f->pub;
	const uint8_t *p = buf + 2, *end = buf + len;
	unsigned left = len >= 2 ? buf[1] : 0;
	uint8_t hdr[2] = { len >= 1 ? buf[0] : 0, (uint8_t)left };
	blob_add(pub, hdr, 2);
	// items first (fixed size), the strings and data they point to after them, in two areas
	char areastack[256];
	blob_t area = { areastack, 0, sizeof areastack, 0x8000, false, false, true };
	struct spec s; bool have_spec = false; int prec = -1;
	while (left && p + 2 <= end && p + 2 + p[1] <= end) {
		uint8_t desc = p[0], size = p[1]; const uint8_t *data = p + 2;
		p += 2 + size; left--;
		int kind = desc >> 4;
		// find the conversion this item belongs to
		while (!have_spec && *fmt) {
			fmt += strcspn(fmt, "%");
			if (!*fmt) break;
			size_t sl = parse_spec(fmt, &s);
			if (!sl) { fmt += fmt[1] ? 2 : 1; continue; }
			fmt += sl;
			if (s.conv == '%' || (s.conv == 'm' && kind != K_ERRNO)) continue;
			have_spec = true; prec = s.has_prec && !s.star_prec ? s.prec : -1;
		}
		if (kind == K_COUNT || (have_spec && s.star_width && kind == K_SCALAR)) {
			if (kind == K_COUNT) prec = (int)scalar(data, size, true); else s.star_width = false;
			uint8_t h[2] = { desc, size }; blob_add(pub, h, 2); blob_add(pub, data, size);
			continue;
		}
		have_spec = false;
		if (kind == K_ERRNO) {
			int32_t e = saved_errno; uint8_t h[2] = { desc, 4 };
			blob_add(pub, h, 2); blob_add(pub, &e, 4); continue;
		}
		if (kind != K_STRING && kind != K_DATA && kind != K_OBJC && kind != K_WIDE) {
			uint8_t h[2] = { desc, size }; blob_add(pub, h, 2); blob_add(pub, data, size); continue;
		}
		const void *ptr = (const void *)(uintptr_t)scalar(data, size, false);
		uint16_t ref[2] = { (uint16_t)area.len, 0 };
		bool priv = (desc & 1) && !(desc & 2);
		if (ptr && (!priv || private_on)) {
			if (kind == K_STRING) {
				size_t l = prec >= 0 ? strnlen(ptr, (size_t)prec) : strlen(ptr);
				blob_add(&area, ptr, l); blob_add(&area, "", 1);
			} else if (kind == K_WIDE) {
				const wchar_t *w = ptr; size_t l = 0; while (w[l] && (prec < 0 || l < (size_t)prec)) l++;
				blob_add(&area, w, l * 4); wchar_t z = 0; blob_add(&area, &z, 4);
			} else if (kind == K_OBJC) {
				char tmp[256]; BLOB_ON(d, tmp);
				add_object(&d, (void *)ptr);
				blob_add(&area, d.p, d.len); blob_add(&area, "", 1);
				if (d.heap) free(d.p);
			} else
				blob_add(&area, ptr, prec > 0 ? (size_t)prec : 0);
			ref[1] = (uint16_t)(area.len - ref[0]);
		}
		uint8_t h[2] = { desc, 4 }; blob_add(pub, h, 2); blob_add(pub, ref, 4);
	}
	blob_add(&f->priv, area.p, area.len);
	if (area.heap) free(area.p);
	return !left;
}
