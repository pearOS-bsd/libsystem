/* SPDX-License-Identifier: BSD-2-Clause
 * libsystem_m: the same program is run with Apple's library and with ours (src/libm/mac.sh), and the result bits of every call are compared
 * (test/ulpdiff.py).  Prints one line per call: "<function> <argument bits...> <result bits>".  With "who" it prints which image holds sin().
 * Built with -fno-builtin: the compiler must not fold the calls. */
#include <dlfcn.h>
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

typedef float float4 __attribute__((ext_vector_type(4)));
typedef float float8 __attribute__((ext_vector_type(8)));
typedef double double2 __attribute__((ext_vector_type(2)));
typedef double double4 __attribute__((ext_vector_type(4)));
typedef struct { float4 columns[4]; } float4x4;

double __sinpi(double), __cospi(double), __tanpi(double), __exp10(double);
float __sinpif(float), __cospif(float), __tanpif(float), __exp10f(float);
int __fpclassifyd(double), __fpclassifyf(float), __isinff(float), __isnand(double);

static uint64_t bits(double d) { uint64_t u; memcpy(&u, &d, 8); return u; }
static uint32_t fbits(float f) { uint32_t u; memcpy(&u, &f, 4); return u; }

static double din[64]; static int nd;
static void inputs(void)
{
	static const double fixed[] = { 0, -0.0, 1, -1, 0.5, -0.5, 0.25, 0.75, 1.5, -1.5, 2, -2, 2.5, 3, 3.7, -3.7, 10, -10, 100, 1e5, 1e-5, -1e-5, 1e-310, 7.0e22, 1e300, 0.1, 0.3333333333333333 };
	for (unsigned i = 0; i < sizeof fixed / sizeof *fixed; i++) din[nd++] = fixed[i];
	uint64_t s = 88172645463325252ull;	/* xorshift: the same on every machine */
	while (nd < 64) { s ^= s << 13; s ^= s >> 7; s ^= s << 17; din[nd++] = ((double)(s >> 11) / 9007199254740992.0 - 0.5) * 40.0; }
}

#define U(f) do { for (int i = 0; i < nd; i++) { volatile double x = din[i]; printf("%s %016llx | %016llx\n", #f, (unsigned long long)bits(x), (unsigned long long)bits(f(x))); } } while (0)
#define UF(f) do { for (int i = 0; i < nd; i++) { volatile float x = (float)din[i]; printf("%s %08x | %08x\n", #f, fbits(x), fbits(f(x))); } } while (0)
#define B(f) do { for (int i = 0; i < nd; i++) for (int j = 0; j < nd; j += 5) { volatile double x = din[i], y = din[j]; printf("%s %016llx %016llx | %016llx\n", #f, (unsigned long long)bits(x), (unsigned long long)bits(y), (unsigned long long)bits(f(x, y))); } } while (0)
#define BF(f) do { for (int i = 0; i < nd; i++) for (int j = 0; j < nd; j += 5) { volatile float x = (float)din[i], y = (float)din[j]; printf("%s %08x %08x | %08x\n", #f, fbits(x), fbits(y), fbits(f(x, y))); } } while (0)

#define V4(f) do { for (int i = 0; i + 4 <= nd; i += 4) { volatile float a = (float)din[i]; float4 x = { a, (float)din[i+1], (float)din[i+2], (float)din[i+3] }; float4 r = f(x); \
	printf("%s", #f); for (int k = 0; k < 4; k++) printf(" %08x", fbits(x[k])); printf(" |"); for (int k = 0; k < 4; k++) printf(" %08x", fbits(r[k])); printf("\n"); } } while (0)
#define V2(f) do { for (int i = 0; i + 2 <= nd; i += 2) { volatile double a = din[i]; double2 x = { a, din[i+1] }; double2 r = f(x); \
	printf("%s", #f); for (int k = 0; k < 2; k++) printf(" %016llx", (unsigned long long)bits(x[k])); printf(" |"); for (int k = 0; k < 2; k++) printf(" %016llx", (unsigned long long)bits(r[k])); printf("\n"); } } while (0)
#define B4(f) do { for (int i = 0; i + 4 <= nd; i += 4) { float4 x = { (float)din[i], (float)din[i+1], (float)din[i+2], (float)din[i+3] }, y = { (float)din[i+4 < nd ? i+4 : 0], 2, 0.5f, -3 }; float4 r = f(x, y); \
	printf("%s", #f); for (int k = 0; k < 4; k++) printf(" %08x %08x", fbits(x[k]), fbits(y[k])); printf(" |"); for (int k = 0; k < 4; k++) printf(" %08x", fbits(r[k])); printf("\n"); } } while (0)

float4 _simd_sin_f4(float4), _simd_cos_f4(float4), _simd_tan_f4(float4), _simd_exp_f4(float4), _simd_log_f4(float4), _simd_atan_f4(float4), _simd_sinh_f4(float4), _simd_erf_f4(float4), _simd_sinpi_f4(float4), _simd_round_f4(float4), _simd_cbrt_f4(float4), _simd_exp2_f4(float4);
float4 _simd_pow_f4(float4, float4), _simd_atan2_f4(float4, float4), _simd_fmod_f4(float4, float4), _simd_hypot_f4(float4, float4);
double2 _simd_sin_d2(double2), _simd_cos_d2(double2), _simd_exp_d2(double2), _simd_log_d2(double2), _simd_tanh_d2(double2), _simd_round_d2(double2);
float4 __sin_f4(float4), __cos_f4(float4);
double2 __sin_d2(double2), __cos_d2(double2);
__attribute__((target("avx"))) float8 _simd_sin_f8(float8);
__attribute__((target("avx"))) double4 _simd_cos_d4(double4);
float4x4 __invert_f4(float4x4);
extern const float4x4 matrix_identity_float4x4;

__attribute__((target("avx"))) static void wide(void)
{
	for (int i = 0; i + 8 <= nd; i += 8) { float8 x; for (int k = 0; k < 8; k++) x[k] = (float)din[i + k]; float8 r = _simd_sin_f8(x);
		printf("_simd_sin_f8"); for (int k = 0; k < 8; k++) printf(" %08x", fbits(x[k])); printf(" |"); for (int k = 0; k < 8; k++) printf(" %08x", fbits(r[k])); printf("\n"); }
	for (int i = 0; i + 4 <= nd; i += 4) { double4 x; for (int k = 0; k < 4; k++) x[k] = din[i + k]; double4 r = _simd_cos_d4(x);
		printf("_simd_cos_d4"); for (int k = 0; k < 4; k++) printf(" %016llx", (unsigned long long)bits(x[k])); printf(" |"); for (int k = 0; k < 4; k++) printf(" %016llx", (unsigned long long)bits(r[k])); printf("\n"); }
}

/* <simd/geometry.h> predicates; points on a quarter grid so that the determinants are exact and Apple's and ours must agree to the bit (double3 by pointer, see src/libm/predicates.c) */
typedef float float2 __attribute__((ext_vector_type(2)));
typedef float float3 __attribute__((ext_vector_type(3)));
typedef double double3 __attribute__((ext_vector_type(3)));
float _simd_orient_pf2(float2, float2, float2), _simd_orient_vf2(float2, float2), _simd_incircle_pf2(float2, float2, float2, float2);
float _simd_orient_pf3(float3, float3, float3, float3), _simd_orient_vf3(float3, float3, float3), _simd_insphere_pf3(float3, float3, float3, float3, float3);
double _simd_orient_pd2(double2, double2, double2), _simd_orient_vd2(double2, double2), _simd_incircle_pd2(double2, double2, double2, double2);
double _simd_orient_pd3(const double3 *), _simd_orient_vd3(const double3 *), _simd_insphere_pd3(const double3 *);
static float q(int i) { return (float)((int)(din[27 + i % 37] * 4)) / 4; }	/* the random part of din, |x| < 20: a quarter grid, exact in float */
static void preds(void)
{
	for (int i = 0; i < 40; i++) {
		float v[15]; for (int k = 0; k < 15; k++) v[k] = q(i * 7 + k * 3 + 1);
		float2 a2 = { v[0], v[1] }, b2 = { v[2], v[3] }, c2 = { v[4], v[5] }, d2 = { v[6], v[7] };
		float3 a3 = { v[0], v[1], v[2] }, b3 = { v[3], v[4], v[5] }, c3 = { v[6], v[7], v[8] }, d3 = { v[9], v[10], v[11] }, e3 = { v[12], v[13], v[14] };
		double2 A2 = { v[0], v[1] }, B2 = { v[2], v[3] }, C2 = { v[4], v[5] }, D2 = { v[6], v[7] };
		double3 P[5] = { { v[0], v[1], v[2] }, { v[3], v[4], v[5] }, { v[6], v[7], v[8] }, { v[9], v[10], v[11] }, { v[12], v[13], v[14] } };
		printf("_simd_orient_pf2 %08x %08x %08x %08x %08x %08x | %08x\n", fbits(v[0]), fbits(v[1]), fbits(v[2]), fbits(v[3]), fbits(v[4]), fbits(v[5]), fbits(_simd_orient_pf2(a2, b2, c2)));
		printf("_simd_orient_vf2 %08x %08x %08x %08x | %08x\n", fbits(v[0]), fbits(v[1]), fbits(v[2]), fbits(v[3]), fbits(_simd_orient_vf2(a2, b2)));
		printf("_simd_incircle_pf2 %08x %08x %08x %08x %08x %08x %08x %08x | %08x\n", fbits(v[0]), fbits(v[1]), fbits(v[2]), fbits(v[3]), fbits(v[4]), fbits(v[5]), fbits(v[6]), fbits(v[7]), fbits(_simd_incircle_pf2(a2, b2, c2, d2)));
		printf("_simd_orient_pf3 %08x %08x %08x | %08x\n", fbits(v[0]), fbits(v[4]), fbits(v[8]), fbits(_simd_orient_pf3(a3, b3, c3, d3)));
		printf("_simd_orient_vf3 %08x %08x %08x | %08x\n", fbits(v[1]), fbits(v[5]), fbits(v[9]), fbits(_simd_orient_vf3(a3, b3, c3)));
		printf("_simd_insphere_pf3 %08x %08x %08x | %08x\n", fbits(v[2]), fbits(v[6]), fbits(v[10]), fbits(_simd_insphere_pf3(a3, b3, c3, d3, e3)));
		printf("_simd_orient_pd2 %08x %08x | %016llx\n", fbits(v[0]), fbits(v[5]), (unsigned long long)bits(_simd_orient_pd2(A2, B2, C2)));
		printf("_simd_orient_vd2 %08x %08x | %016llx\n", fbits(v[1]), fbits(v[4]), (unsigned long long)bits(_simd_orient_vd2(A2, B2)));
		printf("_simd_incircle_pd2 %08x %08x | %016llx\n", fbits(v[2]), fbits(v[7]), (unsigned long long)bits(_simd_incircle_pd2(A2, B2, C2, D2)));
		printf("_simd_orient_pd3 %08x %08x | %016llx\n", fbits(v[3]), fbits(v[9]), (unsigned long long)bits(_simd_orient_pd3(P)));
		printf("_simd_orient_vd3 %08x %08x | %016llx\n", fbits(v[4]), fbits(v[8]), (unsigned long long)bits(_simd_orient_vd3(P)));
		printf("_simd_insphere_pd3 %08x %08x | %016llx\n", fbits(v[5]), fbits(v[12]), (unsigned long long)bits(_simd_insphere_pd3(P)));
	}
}
int main(int argc, char **argv)
{
	if (argc > 1 && !strcmp(argv[1], "who")) { Dl_info d; double (*volatile f)(double) = sin; if (dladdr((void *)f, &d)) printf("sin from %s\n", d.dli_fname); return 0; }
	inputs();
	U(sin); U(cos); U(tan); U(asin); U(acos); U(atan); U(sinh); U(cosh); U(tanh); U(asinh); U(acosh); U(atanh);
	U(exp); U(exp2); U(expm1); U(log); U(log2); U(log10); U(log1p); U(logb); U(sqrt); U(cbrt); U(fabs);
	U(ceil); U(floor); U(trunc); U(round); U(rint); U(nearbyint); U(erf); U(erfc); U(tgamma); U(lgamma);
	U(__sinpi); U(__cospi); U(__tanpi); U(__exp10);
	UF(sinf); UF(cosf); UF(tanf); UF(asinf); UF(acosf); UF(atanf); UF(sinhf); UF(coshf); UF(tanhf); UF(expf); UF(exp2f); UF(expm1f); UF(logf); UF(log2f);
	UF(log10f); UF(log1pf); UF(sqrtf); UF(cbrtf); UF(ceilf); UF(floorf); UF(truncf); UF(roundf); UF(rintf); UF(nearbyintf); UF(erff); UF(tgammaf);
	UF(__sinpif); UF(__cospif); UF(__tanpif); UF(__exp10f);
	B(pow); B(atan2); B(fmod); B(hypot); B(remainder); B(copysign); B(nextafter); B(fmax); B(fmin); B(fdim);
	BF(powf); BF(atan2f); BF(fmodf); BF(hypotf); BF(remainderf); BF(copysignf); BF(nextafterf); BF(fmaxf); BF(fminf);
	V4(_simd_sin_f4); V4(_simd_cos_f4); V4(_simd_tan_f4); V4(_simd_exp_f4); V4(_simd_log_f4); V4(_simd_atan_f4); V4(_simd_sinh_f4); V4(_simd_erf_f4);
	V4(_simd_sinpi_f4); V4(_simd_round_f4); V4(_simd_cbrt_f4); V4(_simd_exp2_f4); V4(__sin_f4); V4(__cos_f4);
	V2(_simd_sin_d2); V2(_simd_cos_d2); V2(_simd_exp_d2); V2(_simd_log_d2); V2(_simd_tanh_d2); V2(_simd_round_d2); V2(__sin_d2); V2(__cos_d2);
	B4(_simd_pow_f4); B4(_simd_atan2_f4); B4(_simd_fmod_f4); B4(_simd_hypot_f4);
	preds();
	if (__builtin_cpu_supports("avx")) wide();
	{ float4x4 m = matrix_identity_float4x4; m.columns[0][1] = 0.5f; m.columns[2][0] = -2; m.columns[3][3] = 4; m.columns[1][2] = 3;
	  float4x4 r = __invert_f4(m); printf("__invert_f4"); for (int c = 0; c < 4; c++) for (int k = 0; k < 4; k++) printf(" %08x", fbits(m.columns[c][k])); printf(" |"); for (int c = 0; c < 4; c++) for (int k = 0; k < 4; k++) printf(" %08x", fbits(r.columns[c][k])); printf("\n"); }
	return 0;
}
