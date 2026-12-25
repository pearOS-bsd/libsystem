/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * libcompiler_rt through dlsym, so that the same program runs against Apple's and ours:
 *   compiler_rt_test all LIBRARY        (test/closed.sh compiler_rt records Apple's lines)
 * Every helper gets the same inputs (edge values, then a fixed pseudo random sequence) and its results are hashed, one line a helper.
 * Inputs for which C leaves the result open (division by zero, out of range conversions, the trapping -ftrapv helpers) are left out.
 */
#include <complex.h>
#include <dlfcn.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef int si;
typedef unsigned su;
typedef long long di;
typedef unsigned long long du;
typedef __int128 ti;
typedef unsigned __int128 tu;
typedef long double xf;
typedef _Complex float cfloat;
typedef _Complex double cdouble;
typedef _Complex long double cxf;

static void *lib;
static uint64_t h, state;
#define ROUNDS 4000

static void *
sym(const char *name)
{
	void *p = dlsym(lib, name);
	if (p == NULL) {
		printf("missing %s\n", name);
		exit(1);
	}
	return p;
}

static void
mix(const void *p, size_t n)
{
	for (size_t i = 0; i < n; i++)
		h = (h ^ ((const unsigned char *)p)[i]) * 1099511628211ULL;
}

static uint64_t
rnd(void)
{
	state ^= state << 13;
	state ^= state >> 7;
	state ^= state << 17;
	return state;
}

/* an integer of a random width, so that small and large operands both occur */
static tu
wide(int i)
{
	static const uint64_t edge[] = { 0, 1, 2, 3, 0x7f, 0xff, 0x7fffffff, 0x80000000, 0xffffffff, 0x100000000ULL,
	    0x7fffffffffffffffULL, 0x8000000000000000ULL, 0xffffffffffffffffULL };
	if (i < 169)
		return (tu)edge[i / 13] << 64 | edge[i % 13];
	tu v = (tu)rnd() << 64 | rnd();
	v >>= rnd() % 128;
	return rnd() & 1 ? -v : v;
}

static void
begin(void)
{
	h = 14695981039346656037ULL;
	state = 0x9e3779b97f4a7c15ULL;
}

static void
end(const char *name)
{
	printf("%s %016llx\n", name, (unsigned long long)h);
}

#define EACH	begin(); for (int i = 0; i < ROUNDS; i++)
#define OUT(v, n)	mix(&(v), (n))

/* r = f(a, b); skip: inputs with no defined result */
#define BIN(name, R, A, B, skip) do { R (*f)(A, B) = sym(#name); EACH { A a = (A)wide(i); B b = (B)wide(i * 7 % 169 + (i >= 169 ? 169 : 0)); \
	if (skip) continue; R r = f(a, b); OUT(r, sizeof(r)); } end(#name); } while (0)
#define UN(name, R, A, skip) do { R (*f)(A) = sym(#name); EACH { A a = (A)wide(i); if (skip) continue; R r = f(a); OUT(r, sizeof(r)); } end(#name); } while (0)
/* r = f(a, shift) */
#define SHIFT(name, T) do { T (*f)(T, int) = sym(#name); EACH { T a = (T)wide(i); T r = f(a, i % (int)(8 * sizeof(T))); OUT(r, sizeof(r)); } end(#name); } while (0)
#define OVF(name, T) do { T (*f)(T, T, int *) = sym(#name); EACH { T a = (T)wide(i), b = (T)wide(i * 7 % 169 + (i >= 169 ? 169 : 0)); int o = 7; \
	T r = f(a, b, &o); OUT(r, sizeof(r)); OUT(o, sizeof(o)); } end(#name); } while (0)
#define DIVMOD(name, T) do { T (*f)(T, T, T *) = sym(#name); EACH { T a = (T)wide(i), b = (T)wide(i + 1), m = 0; if (b == 0) continue; \
	T r = f(a, b, &m); OUT(r, sizeof(r)); OUT(m, sizeof(m)); } end(#name); } while (0)

/* a floating value of magnitude below 2^max (the conversion to an integer is defined), negative only when sig */
static xf
real(int i, int max, int sig)
{
	static const xf edge[] = { 0.0L, 0.5L, 1.0L, 1.5L, 2.5L, 3.0L, 0.999999999L, 127.9L };
	xf v;

	if (i < 8)
		v = edge[i];
	else {
		v = (xf)(rnd() | 1ULL << 63) / 18446744073709551616.0L;	/* [0.5, 1) */
		for (int e = (int)(rnd() % (unsigned)(max + 1)); e > 0; e--)
			v *= 2;
	}
	return sig && (rnd() & 1) ? -v : v;
}
#define FIX(name, R, F, nbytes, max, sig) do { R (*f)(F) = sym(#name); EACH { F a = (F)real(i, max, sig); if (!sig && a < 0) continue; \
	R r = f(a); OUT(r, sizeof(r)); } end(#name); } while (0)
/* int to float: the bytes that carry the value (10 of an x87 extended) */
#define FLOAT(name, F, A, nbytes) do { F (*f)(A) = sym(#name); EACH { A a = (A)wide(i); F r = f(a); OUT(r, nbytes); } end(#name); } while (0)
#define CPLX(name, C, F, nbytes) do { C (*f)(F, F, F, F) = sym(#name); EACH { F v[4]; for (int k = 0; k < 4; k++) v[k] = (F)real(i < 8 ? (i + k) % 8 : i, 40, 1); \
	C r = f(v[0], v[1], v[2], v[3]); F re = __real__ r, im = __imag__ r; \
	if (re != re) puts("nan"); else OUT(re, nbytes); if (im != im) puts("nan"); else OUT(im, nbytes); } end(#name); } while (0)
#define POWI(name, F, nbytes) do { F (*f)(F, int) = sym(#name); EACH { F a = (F)real(i, 6, 1); F r = f(a, (int)(rnd() % 41) - 20); \
	if (r != r) continue; OUT(r, nbytes); } end(#name); } while (0)

static void
integers(void)
{
	SHIFT(__ashldi3, di); SHIFT(__ashrdi3, di); SHIFT(__lshrdi3, di);
	SHIFT(__ashlti3, ti); SHIFT(__ashrti3, ti); SHIFT(__lshrti3, ti);
	BIN(__muldi3, di, di, di, 0); BIN(__multi3, ti, ti, ti, 0);
	BIN(__divdi3, di, di, di, b == 0 || b == -1); BIN(__moddi3, di, di, di, b == 0 || b == -1);
	BIN(__udivdi3, du, du, du, b == 0); BIN(__umoddi3, du, du, du, b == 0);
	BIN(__divti3, ti, ti, ti, b == 0 || b == -1); BIN(__modti3, ti, ti, ti, b == 0 || b == -1);
	BIN(__udivti3, tu, tu, tu, b == 0); BIN(__umodti3, tu, tu, tu, b == 0);
	DIVMOD(__udivmoddi4, du); DIVMOD(__udivmodti4, tu);
	BIN(__cmpdi2, si, di, di, 0); BIN(__ucmpdi2, si, du, du, 0); BIN(__cmpti2, si, ti, ti, 0); BIN(__ucmpti2, si, tu, tu, 0);
	UN(__clzsi2, si, su, a == 0); UN(__clzdi2, si, du, a == 0); UN(__clzti2, si, tu, a == 0);
	UN(__ctzsi2, si, su, a == 0); UN(__ctzdi2, si, du, a == 0); UN(__ctzti2, si, tu, a == 0);
	UN(__ffsdi2, si, du, 0); UN(__ffsti2, si, tu, 0);
	UN(__paritysi2, si, su, 0); UN(__paritydi2, si, du, 0); UN(__parityti2, si, tu, 0);
	UN(__popcountsi2, si, su, 0); UN(__popcountdi2, si, du, 0); UN(__popcountti2, si, tu, 0);
	UN(__negdi2, di, di, 0); UN(__negti2, ti, ti, 0);
	/* the trapping helpers, only where they do not trap */
	UN(__negvsi2, si, si, a == INT32_MIN); UN(__negvdi2, di, di, a == INT64_MIN); UN(__negvti2, ti, ti, (tu)a == (tu)1 << 127);
	UN(__absvsi2, si, si, a == INT32_MIN); UN(__absvdi2, di, di, a == INT64_MIN); UN(__absvti2, ti, ti, (tu)a == (tu)1 << 127);
	BIN(__addvsi3, si, si, si, ({ si t; __builtin_add_overflow(a, b, &t); }));
	BIN(__addvdi3, di, di, di, ({ di t; __builtin_add_overflow(a, b, &t); }));
	BIN(__addvti3, ti, ti, ti, ({ ti t; __builtin_add_overflow(a, b, &t); }));
	BIN(__subvsi3, si, si, si, ({ si t; __builtin_sub_overflow(a, b, &t); }));
	BIN(__subvdi3, di, di, di, ({ di t; __builtin_sub_overflow(a, b, &t); }));
	BIN(__subvti3, ti, ti, ti, ({ ti t; __builtin_sub_overflow(a, b, &t); }));
	BIN(__mulvsi3, si, si, si, ({ si t; __builtin_mul_overflow(a, b, &t); }));
	BIN(__mulvdi3, di, di, di, ({ di t; __builtin_mul_overflow(a, b, &t); }));
	/* by magnitude: no overflow check of 128 bits without the helper under test */
	BIN(__mulvti3, ti, ti, ti, ((a >> 62) != 0 && (a >> 62) != -1) || ((b >> 62) != 0 && (b >> 62) != -1));
	OVF(__mulosi4, si); OVF(__mulodi4, di); OVF(__muloti4, ti);
}

static void
floats(void)
{
	FIX(__fixsfdi, di, float, 8, 62, 1); FIX(__fixdfdi, di, double, 8, 62, 1); FIX(__fixxfdi, di, xf, 8, 62, 1);
	FIX(__fixsfti, ti, float, 16, 126, 1); FIX(__fixdfti, ti, double, 16, 126, 1); FIX(__fixxfti, ti, xf, 16, 126, 1);
	FIX(__fixunssfsi, su, float, 4, 31, 0); FIX(__fixunsdfsi, su, double, 4, 31, 0); FIX(__fixunsxfsi, su, xf, 4, 31, 0);
	FIX(__fixunssfdi, du, float, 8, 63, 0); FIX(__fixunsdfdi, du, double, 8, 63, 0); FIX(__fixunsxfdi, du, xf, 8, 63, 0);
	FIX(__fixunssfti, tu, float, 16, 127, 0); FIX(__fixunsdfti, tu, double, 16, 127, 0); FIX(__fixunsxfti, tu, xf, 16, 127, 0);
	FLOAT(__floatdisf, float, di, 4); FLOAT(__floatdidf, double, di, 8); FLOAT(__floatdixf, xf, di, 10);
	FLOAT(__floattisf, float, ti, 4); FLOAT(__floattidf, double, ti, 8); FLOAT(__floattixf, xf, ti, 10);
	FLOAT(__floatundisf, float, du, 4); FLOAT(__floatundidf, double, du, 8); FLOAT(__floatundixf, xf, du, 10);
	FLOAT(__floatuntisf, float, tu, 4); FLOAT(__floatuntidf, double, tu, 8); FLOAT(__floatuntixf, xf, tu, 10);
	CPLX(__mulsc3, cfloat, float, 4); CPLX(__muldc3, cdouble, double, 8); CPLX(__mulxc3, cxf, xf, 10);
	CPLX(__divsc3, cfloat, float, 4); CPLX(__divdc3, cdouble, double, 8); CPLX(__divxc3, cxf, xf, 10);
	POWI(__powisf2, float, 4); POWI(__powidf2, double, 8); POWI(__powixf2, xf, 10);

	/* half precision: every 16 bit value widened, random values narrowed.  A half is a 16 bit integer in these calls on x86_64 Darwin
	 * (Apple's takes it in %edi and returns it in %ax), not a _Float16 */
	float (*ext)(uint16_t) = sym("__extendhfsf2");
	uint16_t (*sf)(float) = sym("__truncsfhf2");
	uint16_t (*df)(double) = sym("__truncdfhf2");
	float (*h2f)(uint16_t) = sym("__gnu_h2f_ieee");
	uint16_t (*f2h)(float) = sym("__gnu_f2h_ieee");
	begin();
	for (int i = 0; i < 0x10000; i++) {
		float a = ext((uint16_t)i), b = h2f((uint16_t)i);
		OUT(a, 4);
		OUT(b, 4);
	}
	end("__extendhfsf2 __gnu_h2f_ieee");
	begin();
	for (int i = 0; i < 20000; i++) {
		float a = (float)real(i, 20, 1) / (i & 1 ? 1 : 100000);
		uint16_t x = sf(a), y = df((double)a), z = f2h(a);
		OUT(x, 2);
		OUT(y, 2);
		OUT(z, 2);
	}
	end("__truncsfhf2 __truncdfhf2 __gnu_f2h_ieee");
}

/* the sized and the generic atomics, single threaded: the values left and returned */
#define ATOMIC(n, T) do { \
	T (*load)(T *, int) = sym("__atomic_load_" #n); \
	void (*store)(T *, T, int) = sym("__atomic_store_" #n); \
	T (*xchg)(T *, T, int) = sym("__atomic_exchange_" #n); \
	_Bool (*cas)(T *, T *, T, int, int) = sym("__atomic_compare_exchange_" #n); \
	T (*ops[5])(T *, T, int) = { sym("__atomic_fetch_add_" #n), sym("__atomic_fetch_sub_" #n), sym("__atomic_fetch_and_" #n), \
	    sym("__atomic_fetch_or_" #n), sym("__atomic_fetch_xor_" #n) }; \
	static T v; \
	EACH { T a = (T)wide(i), want = i & 1 ? v : (T)rnd(), r; \
		store(&v, a, 5); r = load(&v, 5); OUT(r, n); \
		r = xchg(&v, (T)rnd(), 5); OUT(r, n); \
		want = i & 1 ? v : (T)rnd(); \
		int ok = cas(&v, &want, a, 5, 5); OUT(ok, 4); OUT(want, n); \
		for (int k = 0; k < 5; k++) { r = ops[k](&v, (T)rnd(), 5); OUT(r, n); } \
		OUT(v, n); } \
	end("__atomic_*_" #n); } while (0)

static void
atomics(void)
{
	ATOMIC(1, uint8_t); ATOMIC(2, uint16_t); ATOMIC(4, uint32_t); ATOMIC(8, uint64_t);

	void (*load)(size_t, void *, void *, int) = sym("__atomic_load");
	void (*store)(size_t, void *, void *, int) = sym("__atomic_store");
	void (*xchg)(size_t, void *, void *, void *, int) = sym("__atomic_exchange");
	_Bool (*cas)(size_t, void *, void *, void *, int, int) = sym("__atomic_compare_exchange");
	static const size_t sizes[] = { 1, 3, 8, 16, 24, 200 };
	static unsigned char obj[200], in[200], out[200], want[200];
	begin();
	for (int i = 0; i < 600; i++) {
		size_t n = sizes[i % 6];
		for (size_t k = 0; k < n; k++) {
			in[k] = (unsigned char)rnd();
			want[k] = i & 1 ? obj[k] : (unsigned char)rnd();
		}
		xchg(n, obj, in, out, 5);
		OUT(out, n);
		memcpy(want, i & 1 ? obj : in + 0, n);
		if (!(i & 1))
			want[0] ^= 1;
		int ok = cas(n, obj, want, out, 5, 5);
		OUT(ok, 4);
		mix(want, n);
		store(n, obj, in, 5);
		load(n, obj, out, 5);
		mix(out, n);
	}
	end("__atomic generic");
	_Bool (*lockfree)(size_t, void *) = sym("__atomic_is_lock_free");
	printf("__atomic_is_lock_free %d %d %d %d %d\n", lockfree(1, obj), lockfree(2, 0), lockfree(4, 0), lockfree(8, 0), lockfree(200, 0));

	_Bool (*tas)(void *) = sym("atomic_flag_test_and_set");
	_Bool (*tasx)(void *, int) = sym("atomic_flag_test_and_set_explicit");
	void (*clear)(void *) = sym("atomic_flag_clear");
	void (*clearx)(void *, int) = sym("atomic_flag_clear_explicit");
	static _Bool flag;
	int a = tas(&flag), b = tas(&flag);
	clear(&flag);
	int c = tasx(&flag, 5), d = tasx(&flag, 5);
	clearx(&flag, 5);
	printf("atomic_flag %d %d %d %d %d\n", a, b, c, d, flag);
	((void (*)(int))sym("atomic_thread_fence"))(5);
	((void (*)(int))sym("atomic_signal_fence"))(5);
	((void (*)(void *, void *))sym("__clear_cache"))(obj, obj + sizeof(obj));
}

int
main(int argc, char **argv)
{
	setvbuf(stdout, NULL, _IONBF, 0);
	if (argc != 3 || (lib = dlopen(argv[2], RTLD_NOW | RTLD_LOCAL)) == NULL) {
		printf("cannot load %s\n", argc > 2 ? argv[2] : "(no library)");
		return 2;
	}
	integers();
	floats();
	atomics();
	/* only looked up: the unwinder's personality, the stack probe (not a C function), the trampoline's page protection */
	sym("__gcc_personality_v0");
	sym("__enable_execute_stack");
	sym("__chkstk_darwin");
	printf("done\n");
	return 0;
}
