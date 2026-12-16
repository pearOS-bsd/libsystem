/*
 * SPDX-License-Identifier: BSD-2-Clause
 * The vector entry points of macOS 26's libsystem_m (_simd_<function>_<type>, <simd/math.h>), x86_64.  Ours: every lane goes through the scalar
 * function of the same library, so each lane has the scalar result (Apple's vector code is its own polynomial and may differ in the last place).
 * Built three times (tools/build-m.sh): SIMD_WIDTH 0 = 128 bit types (f4, d2), 1 = needs AVX (f8, d4), 2 = needs AVX-512F (f16, d8).
 */
#include <math.h>

typedef float float4 __attribute__((ext_vector_type(4)));
typedef float float8 __attribute__((ext_vector_type(8)));
typedef float float16 __attribute__((ext_vector_type(16)));
typedef double double2 __attribute__((ext_vector_type(2)));
typedef double double4 __attribute__((ext_vector_type(4)));
typedef double double8 __attribute__((ext_vector_type(8)));

double __sinpi(double), __cospi(double), __tanpi(double), __exp10(double);
float __sinpif(float), __cospif(float), __tanpif(float), __exp10f(float);
#define sinpi_d __sinpi
#define cospi_d __cospi
#define tanpi_d __tanpi
#define exp10_d __exp10
#define sinpi_f __sinpif
#define cospi_f __cospif
#define tanpi_f __tanpif
#define exp10_f __exp10f


#if SIMD_WIDTH == 0
#define F4 float4
#define D2 double2
#define GEN1(name, fd, ff) \
	float4 _simd_##name##_f4(float4 x) { float4 r; for (int i = 0; i < 4; i++) r[i] = ff(x[i]); return r; } \
	double2 _simd_##name##_d2(double2 x) { double2 r; for (int i = 0; i < 2; i++) r[i] = fd(x[i]); return r; }
#define GEN2(name, fd, ff) \
	float4 _simd_##name##_f4(float4 x, float4 y) { float4 r; for (int i = 0; i < 4; i++) r[i] = ff(x[i], y[i]); return r; } \
	double2 _simd_##name##_d2(double2 x, double2 y) { double2 r; for (int i = 0; i < 2; i++) r[i] = fd(x[i], y[i]); return r; }
#elif SIMD_WIDTH == 1
#define GEN1(name, fd, ff) \
	float8 _simd_##name##_f8(float8 x) { float8 r; for (int i = 0; i < 8; i++) r[i] = ff(x[i]); return r; } \
	double4 _simd_##name##_d4(double4 x) { double4 r; for (int i = 0; i < 4; i++) r[i] = fd(x[i]); return r; }
#define GEN2(name, fd, ff) \
	float8 _simd_##name##_f8(float8 x, float8 y) { float8 r; for (int i = 0; i < 8; i++) r[i] = ff(x[i], y[i]); return r; } \
	double4 _simd_##name##_d4(double4 x, double4 y) { double4 r; for (int i = 0; i < 4; i++) r[i] = fd(x[i], y[i]); return r; }
#else
#define GEN1(name, fd, ff) \
	float16 _simd_##name##_f16(float16 x) { float16 r; for (int i = 0; i < 16; i++) r[i] = ff(x[i]); return r; } \
	double8 _simd_##name##_d8(double8 x) { double8 r; for (int i = 0; i < 8; i++) r[i] = fd(x[i]); return r; }
#define GEN2(name, fd, ff) \
	float16 _simd_##name##_f16(float16 x, float16 y) { float16 r; for (int i = 0; i < 16; i++) r[i] = ff(x[i], y[i]); return r; } \
	double8 _simd_##name##_d8(double8 x, double8 y) { double8 r; for (int i = 0; i < 8; i++) r[i] = fd(x[i], y[i]); return r; }
#endif

#define U(name) GEN1(name, name, name##f)
#define B(name) GEN2(name, name, name##f)
U(acos) U(acosh) U(asin) U(asinh) U(atan) U(atanh) U(cbrt) U(cos) U(cosh) U(erf) U(erfc) U(exp) U(exp2) U(expm1)
U(lgamma) U(log) U(log10) U(log1p) U(log2) U(round) U(sin) U(sinh) U(tan) U(tanh) U(tgamma)
GEN1(sinpi, sinpi_d, sinpi_f) GEN1(cospi, cospi_d, cospi_f) GEN1(tanpi, tanpi_d, tanpi_f) GEN1(exp10, exp10_d, exp10_f)
B(atan2) B(fmod) B(hypot) B(nextafter) B(pow) B(remainder)

/* the vector forms of sin and cos that the compiler's vectoriser calls: __sin_f4, __sin_d2, ... (x86_64 libsystem_m exports four widths) */
#if SIMD_WIDTH == 0
float4 __sin_f4(float4 x) { return _simd_sin_f4(x); }
double2 __sin_d2(double2 x) { return _simd_sin_d2(x); }
float4 __cos_f4(float4 x) { return _simd_cos_f4(x); }
double2 __cos_d2(double2 x) { return _simd_cos_d2(x); }
#elif SIMD_WIDTH == 1
float8 __sin_f8(float8 x) { return _simd_sin_f8(x); }
double4 __sin_d4(double4 x) { return _simd_sin_d4(x); }
float8 __cos_f8(float8 x) { return _simd_cos_f8(x); }
double4 __cos_d4(double4 x) { return _simd_cos_d4(x); }
#endif

#if SIMD_WIDTH == 0
/* three operands, and the pair-returning sincos / sincospi (a struct of two vectors, returned in xmm0 and xmm1) */
float4 _simd_fma_f4(float4 x, float4 y, float4 z) { float4 r; for (int i = 0; i < 4; i++) r[i] = fmaf(x[i], y[i], z[i]); return r; }
double2 _simd_fma_d2(double2 x, double2 y, double2 z) { double2 r; for (int i = 0; i < 2; i++) r[i] = fma(x[i], y[i], z[i]); return r; }
struct sc_f4 { float4 s, c; };
struct sc_d2 { double2 s, c; };
struct sc_f4 _simd_sincos_f4(float4 x) { struct sc_f4 r; for (int i = 0; i < 4; i++) { r.s[i] = sinf(x[i]); r.c[i] = cosf(x[i]); } return r; }
struct sc_d2 _simd_sincos_d2(double2 x) { struct sc_d2 r; for (int i = 0; i < 2; i++) { r.s[i] = sin(x[i]); r.c[i] = cos(x[i]); } return r; }
struct sc_f4 _simd_sincospi_f4(float4 x) { struct sc_f4 r; for (int i = 0; i < 4; i++) { r.s[i] = sinpi_f(x[i]); r.c[i] = cospi_f(x[i]); } return r; }
struct sc_d2 _simd_sincospi_d2(double2 x) { struct sc_d2 r; for (int i = 0; i < 2; i++) { r.s[i] = sinpi_d(x[i]); r.c[i] = cospi_d(x[i]); } return r; }
#endif
