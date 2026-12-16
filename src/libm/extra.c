/*
 * SPDX-License-Identifier: BSD-2-Clause
 * Entry points of macOS 26's libsystem_m that the open Libm (Libm-2026, x86_64) does not have: the out-of-line forms of the <math.h> macros,
 * sincos/sinpi/cospi/tanpi/exp10 and the _Float16 functions.  Ours, written from the documented behaviour (the headers of the SDK and the
 * man pages), not from Apple's binary.  Results are correctly rounded only where the formula is exact (sinpi and friends reduce the argument
 * exactly before calling sin/cos); they are not bit-for-bit Apple's in the last place.
 */
#include <math.h>
#include <stdint.h>
#include <string.h>

#define FP_NAN 1
#define FP_INFINITE 2
#define FP_ZERO 3
#define FP_NORMAL 4
#define FP_SUBNORMAL 5

/* math.h defines these as static inline functions of the same names: the C names differ, the symbols are the ones of Apple's library */
#define INL(sfx, T, FIN, INF, NAN_, NORM, SGN) \
	int pear_isfinite##sfx(T x) __asm__("___inline_isfinite" #sfx); int pear_isfinite##sfx(T x) { return x == x && FIN(x) != INF; } \
	int pear_isinf##sfx(T x) __asm__("___inline_isinf" #sfx); int pear_isinf##sfx(T x) { return FIN(x) == INF; } \
	int pear_isnan##sfx(T x) __asm__("___inline_isnan" #sfx); int pear_isnan##sfx(T x) { return x != x; } \
	int pear_isnormal##sfx(T x) __asm__("___inline_isnormal" #sfx); int pear_isnormal##sfx(T x) { return x == x && FIN(x) != INF && FIN(x) >= NORM; } \
	int pear_signbit##sfx(T x) __asm__("___inline_signbit" #sfx); int pear_signbit##sfx(T x) { return SGN(x); }
INL(f, float, __builtin_fabsf, __builtin_inff(), 0, 0x1p-126f, __builtin_signbitf)
INL(d, double, __builtin_fabs, __builtin_inf(), 0, 0x1p-1022, __builtin_signbit)
INL(l, long double, __builtin_fabsl, __builtin_infl(), 0, 0x1p-16382L, __builtin_signbitl)

int __isfinitel(long double x) { return pear_isfinitel(x); }
int __isinfl(long double x) { return pear_isinfl(x); }
int __isnanl(long double x) { return x != x; }
int __isnormall(long double x) { return pear_isnormall(x); }
int __signbit(double x) { return __builtin_signbit(x); }
int __fpclassifyl(long double x)
{
	if (x != x) return FP_NAN;
	long double a = __builtin_fabsl(x);
	if (a == __builtin_infl()) return FP_INFINITE;
	if (a == 0) return FP_ZERO;
	return a < 0x1p-16382L ? FP_SUBNORMAL : FP_NORMAL;
}
#undef isinf
#undef isnan
int isinf(double x) { return __builtin_fabs(x) == __builtin_inf(); }
int isnan(double x) { return x != x; }

/* sinpi, cospi, tanpi: x is reduced modulo 2 exactly (fmod is exact), then the exact cases are returned as exact values */
static double reduce(double x, int *quad)	/* x = (q + r) with r in [-0.25, 0.25], q mod 4 in *quad (units of one half) */
{
	double t = fmod(x, 2.0);			/* (-2, 2) */
	double h = rint(t * 2.0);			/* nearest half: -4..4 */
	double r = t - h * 0.5;
	*quad = (int)(((long)h % 4 + 4) % 4);
	return r;
}
double __sinpi(double x)
{
	if (x != x || __builtin_fabs(x) == __builtin_inf()) return __builtin_nan("");
	int q; double r = reduce(x, &q), p = r * M_PI;
	double v = (q == 0) ? sin(p) : (q == 1) ? cos(p) : (q == 2) ? -sin(p) : -cos(p);
	if (r == 0) v = (q & 1) ? ((q == 1) ? 1.0 : -1.0) : copysign(0.0, x);
	return v;
}
double __cospi(double x)
{
	if (x != x || __builtin_fabs(x) == __builtin_inf()) return __builtin_nan("");
	int q; double r = reduce(x, &q), p = r * M_PI;
	double v = (q == 0) ? cos(p) : (q == 1) ? -sin(p) : (q == 2) ? -cos(p) : sin(p);
	if (r == 0) v = (q & 1) ? 0.0 : ((q == 0) ? 1.0 : -1.0);
	return v;
}
double __tanpi(double x)
{
	if (x != x || __builtin_fabs(x) == __builtin_inf()) return __builtin_nan("");
	int q; double r = reduce(x, &q);
	if (r == 0) return (q & 1) ? ((q == 1) ? __builtin_inf() : -__builtin_inf()) : copysign(0.0, x);
	double t = tan(r * M_PI);
	return (q & 1) ? -1.0 / t : t;
}
float __sinpif(float x) { return (float)__sinpi(x); }
float __cospif(float x) { return (float)__cospi(x); }
float __tanpif(float x) { return (float)__tanpi(x); }

void __sincos(double x, double *s, double *c) { *s = sin(x); *c = cos(x); }
void __sincosf(float x, float *s, float *c) { *s = sinf(x); *c = cosf(x); }
void __sincospi(double x, double *s, double *c) { *s = __sinpi(x); *c = __cospi(x); }
void __sincospif(float x, float *s, float *c) { *s = __sinpif(x); *c = __cospif(x); }
/* the _stret forms return a pair in registers (SysV: two doubles in xmm0:xmm1, two floats packed in xmm0) */
struct sc_d { double sin, cos; };
struct sc_f { float sin, cos; };
struct sc_d __sincos_stret(double x) { struct sc_d r = { sin(x), cos(x) }; return r; }
struct sc_f __sincosf_stret(float x) { struct sc_f r = { sinf(x), cosf(x) }; return r; }
struct sc_d __sincospi_stret(double x) { struct sc_d r = { __sinpi(x), __cospi(x) }; return r; }
struct sc_f __sincospif_stret(float x) { struct sc_f r = { __sinpif(x), __cospif(x) }; return r; }

double __exp10(double x) { return pow(10.0, x); }
float __exp10f(float x) { return powf(10.0f, x); }

/* _Float16: widened to float (exact), computed there, rounded once to half (round to nearest even).  The conversions are done by hand on the bits:
 * the compiler would call __extendhfsf2 and __truncsfhf2 of compiler-rt, which is a library of its own on a Mac */
static float h2f(_Float16 h)
{
	uint16_t b; uint32_t s, e, m, f; float r;
	memcpy(&b, &h, 2); s = (b & 0x8000u) << 16; e = (b >> 10) & 0x1f; m = b & 0x3ff;
	if (e == 0x1f) f = s | 0x7f800000u | (m << 13);
	else if (e) f = s | ((e + 112) << 23) | (m << 13);
	else if (m) { int k = 0; while (!(m & 0x400)) { m <<= 1; k++; } f = s | ((113 - k) << 23) | ((m & 0x3ff) << 13); }
	else f = s;
	memcpy(&r, &f, 4); return r;
}
static _Float16 f2h(float x)
{
	uint32_t f; uint16_t h; _Float16 r; memcpy(&f, &x, 4);
	uint32_t s = (f >> 16) & 0x8000u, a = f & 0x7fffffffu;
	if (a > 0x7f800000u) h = s | 0x7e00 | ((a >> 13) & 0x3ff);			/* NaN keeps the top payload bits */
	else if (a >= 0x477ff000u) h = s | 0x7c00;						/* rounds to infinity (65520 and up) */
	else if (a < 0x33000001u) h = s;								/* rounds to zero (2^-25 and below: the tie goes to even, zero) */
	else if (a < 0x38800000u) {										/* half subnormal */
		uint32_t m = (a & 0x7fffffu) | 0x800000u; int sh = 126 - (int)(a >> 23);	/* 14..24 */
		uint32_t q = m >> (sh + 0), rem = m & ((1u << sh) - 1), half = 1u << (sh - 1);
		if (rem > half || (rem == half && (q & 1))) q++;
		h = s | q;
	} else {
		uint32_t v = a - 0x38000000u, q = v >> 13, rem = v & 0x1fff;	/* exponent rebias, then 13 bits go */
		if (rem > 0x1000 || (rem == 0x1000 && (q & 1))) q++;
		h = s | q;
	}
	memcpy(&r, &h, 2); return r;
}
/* the same on the bits, for matrix.c */
float pear_h2f_bits(uint16_t b) { _Float16 h; memcpy(&h, &b, 2); return h2f(h); }
uint16_t pear_f2h_bits(float x) { _Float16 h = f2h(x); uint16_t b; memcpy(&b, &h, 2); return b; }
#define H(f) h2f(f)
#define R(v) f2h(v)
_Float16 __ceilf16(_Float16 x) { return R(ceilf(H(x))); }
_Float16 __floorf16(_Float16 x) { return R(floorf(H(x))); }
_Float16 __truncf16(_Float16 x) { return R(truncf(H(x))); }
_Float16 __roundf16(_Float16 x) { return R(roundf(H(x))); }
_Float16 __rintf16(_Float16 x) { return R(rintf(H(x))); }
_Float16 __fabsf16(_Float16 x) { return R(fabsf(H(x))); }
_Float16 __copysignf16(_Float16 x, _Float16 y) { return R(copysignf(H(x), H(y))); }
_Float16 __sqrtf16(_Float16 x) { return R(sqrtf(H(x))); }
_Float16 __hypotf16(_Float16 x, _Float16 y) { return R(hypotf(H(x), H(y))); }
_Float16 __fmaxf16(_Float16 x, _Float16 y) { return R(fmaxf(H(x), H(y))); }
_Float16 __fminf16(_Float16 x, _Float16 y) { return R(fminf(H(x), H(y))); }
_Float16 __fmaf16(_Float16 x, _Float16 y, _Float16 z) { return R(fmaf(H(x), H(y), H(z))); }
_Float16 __nextafterf16(_Float16 x, _Float16 y)
{
	uint16_t b; float fx = H(x), fy = H(y); _Float16 r;
	if (fx != fx || fy != fy) return R(fx + fy);
	if (fx == fy) return y;
	if (fx == 0) { b = 1; if (fy < 0) b |= 0x8000; memcpy(&r, &b, 2); return r; }
	memcpy(&b, &x, 2);
	if ((fx < fy) == (fx > 0)) b++; else b--;
	memcpy(&r, &b, 2); return r;
}
