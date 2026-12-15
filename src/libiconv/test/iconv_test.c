/*
 * SPDX-License-Identifier: BSD-2-Clause
 * Differential test of libiconv and libcharset: the output must be the same with Apple's libraries and with ours.
 * The path of the library that answered goes to stderr (dladdr), so that run.sh can check which one was loaded.
 */
#include <dlfcn.h>
#include <errno.h>
#include <iconv.h>
#include <locale.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

extern const char *locale_charset(void);

static int all;			/* digest of everything converted */
static const char *const enc[] = {
	"UTF-8", "UTF-8-MAC", "UTF-16", "UTF-16BE", "UTF-16LE", "UTF-32", "UTF-32LE", "UCS-2", "UCS-4LE", "UTF-7",
	"US-ASCII", "ISO-8859-1", "ISO-8859-2", "ISO-8859-5", "ISO-8859-7", "ISO-8859-15", "MACROMAN", "CP1250", "CP1251",
	"CP1252", "CP437", "CP850", "CP866", "KOI8-R", "KOI8-U", "SHIFT_JIS", "CP932", "EUC-JP", "ISO-2022-JP", "EUC-CN",
	"GBK", "GB18030", "BIG5", "BIG5-HKSCS", "EUC-KR", "CP949", "JOHAB", "EUC-TW", "HZ", "ISO-2022-KR", "ISO-2022-CN",
	"TIS-620", "VISCII", "VIQR", "ARMSCII-8", "GEORGIAN-PS", "C99", "JAVA", "WCHAR_T", "CHAR", "", "NOSUCH",
};
static const char *const text[] = {
	"Hello, World! 0123456789 ~\\{}",
	"Gr\xc3\xbc\xc3\x9f" "e, \xc8\x99i \xc8\x9b" "ar\xc4\x83 \xe2\x82\xac",
	"\xd0\x9f\xd1\x80\xd0\xb8\xd0\xb2\xd0\xb5\xd1\x82 \xce\xb1\xce\xb2\xce\xb3",
	"\xe6\x97\xa5\xe6\x9c\xac\xe8\xaa\x9e \xe4\xb8\xad\xe6\x96\x87 \xed\x95\x9c\xea\xb8\x80 \xf0\x9f\x98\x80",
	"a\xc0\xaf\xed\xa0\x80z",	/* not valid UTF-8 */
	"ab\xe6\x97",			/* cut in the middle of a character */
};

static unsigned
hash(const void *p, size_t n)
{
	const unsigned char *s = p;
	unsigned h = 2166136261u;
	while (n--)
		h = (h ^ *s++) * 16777619u;
	return h;
}

/* one conversion with an output buffer of `room` bytes per call, so that E2BIG paths run too */
static size_t
convert(const char *to, const char *from, const char *in, size_t len, char *out, size_t size, size_t room)
{
	iconv_t cd = iconv_open(to, from);
	char *ip = (char *)in, *op = out;
	size_t left = len, total;

	if (cd == (iconv_t)-1) {
		printf(" open:%d", errno);
		return 0;
	}
	for (int i = 0; i < 4096; i++) {
		size_t ol = (size_t)(out + size - op), give = ol < room ? ol : room, g = give;
		char *before = op;
		errno = 0;
		size_t r = iconv(cd, &ip, &left, &op, &g);
		if (r != (size_t)-1) {
			printf(" r=%zu", r);
			break;
		}
		if (errno != E2BIG || op == before) {
			printf(" e=%d left=%zu", errno, left);
			break;
		}
	}
	size_t ol = (size_t)(out + size - op);
	iconv(cd, NULL, NULL, &op, &ol);	/* shift sequence */
	total = (size_t)(op - out);
	iconv_close(cd);
	return total;
}

static int
one_name(unsigned int count, const char *const *names, void *data)
{
	for (unsigned i = 0; i < count; i++)
		*(unsigned *)data ^= hash(names[i], strlen(names[i]));
	(*(int *)((unsigned *)data + 1))++;
	return 0;
}

int
main(void)
{
	static const char *const suffix[] = { "", "//TRANSLIT", "//IGNORE" };
	static const char *const loc[] = { "C", "POSIX", "en_US.UTF-8", "en_US.ISO8859-1", "ja_JP.SJIS", "ru_RU.KOI8-R", "zh_CN.GBK" };
	char out[2048], back[2048];
	Dl_info di;

	if (dladdr((void *)iconv_open, &di))
		fprintf(stderr, "iconv_open from %s\n", di.dli_fname);
	if (dladdr((void *)locale_charset, &di))
		fprintf(stderr, "locale_charset from %s\n", di.dli_fname);

	printf("version %x\n", _libiconv_version);
	for (size_t i = 0; i < sizeof loc / sizeof *loc; i++) {
		setlocale(LC_ALL, loc[i]);
		printf("locale_charset %s %s\n", loc[i], locale_charset());
	}
	setlocale(LC_ALL, "en_US.UTF-8");

	for (size_t e = 0; e < sizeof enc / sizeof *enc; e++) {
		for (size_t t = 0; t < sizeof text / sizeof *text; t++) {
			for (size_t s = 0; s < 3; s++) {
				char to[64];
				snprintf(to, sizeof to, "%s%s", enc[e], suffix[s]);
				printf("%s #%zu:", to, t);
				size_t n = convert(to, "UTF-8", text[t], strlen(text[t]), out, sizeof out, s ? sizeof out : 7);
				printf(" n=%zu h=%08x", n, hash(out, n));
				size_t m = convert("UTF-8", enc[e], out, n, back, sizeof back, sizeof back);
				printf(" back=%zu h=%08x\n", m, hash(back, m));
				all ^= hash(out, n);
				if (e > 50)
					break;
			}
		}
		const char *c = iconv_canonicalize(enc[e]);
		printf("canonical %s = %s\n", enc[e], c ? c : "(null)");
	}

	iconv_t cd = iconv_open("ISO-8859-1//TRANSLIT", "UTF-8");
	if (cd != (iconv_t)-1) {
		static const int req[] = { ICONV_TRIVIALP, ICONV_GET_TRANSLITERATE, ICONV_GET_DISCARD_ILSEQ };
		for (size_t i = 0; i < 3; i++) {
			int v = -1, r = iconvctl(cd, req[i], &v);
			printf("iconvctl %d: %d %d\n", req[i], r, v);
		}
		iconv_close(cd);
	}
	unsigned acc[2] = { 0, 0 };
	iconvlist(one_name, acc);
	printf("iconvlist: %u groups, hash %08x\n", acc[1], acc[0]);
	printf("digest %08x\n", all);
	return 0;
}
