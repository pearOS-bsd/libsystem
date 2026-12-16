/*
 * SPDX-License-Identifier: BSD-2-Clause
 * <simd/matrix_types.h>: matrix_identity_* and the out-of-line inverses of macOS 26's libsystem_m (x86_64).  Ours, written from the public
 * header and the documented behaviour (inverse of a matrix; a singular matrix gives infinities, as a division by a zero determinant does).
 * A matrix is a struct of column vectors; a 3-element vector occupies the space of 4.
 */
typedef float float2 __attribute__((ext_vector_type(2)));
typedef float float3 __attribute__((ext_vector_type(3)));
typedef float float4 __attribute__((ext_vector_type(4)));
typedef double double2 __attribute__((ext_vector_type(2)));
typedef double double3 __attribute__((ext_vector_type(3)));
typedef double double4 __attribute__((ext_vector_type(4)));
/* a half is its 16 bits here (the compiler would call compiler-rt to convert); the layout is the same as _Float16's */
typedef unsigned short half2 __attribute__((ext_vector_type(2)));
typedef unsigned short half3 __attribute__((ext_vector_type(3)));
typedef unsigned short half4 __attribute__((ext_vector_type(4)));
float pear_h2f_bits(unsigned short);
unsigned short pear_f2h_bits(float);

#define MAT(T, N) typedef struct { T##N columns[N]; } T##N##x##N;
MAT(float, 2) MAT(float, 3) MAT(float, 4) MAT(double, 2) MAT(double, 3) MAT(double, 4) MAT(half, 2) MAT(half, 3) MAT(half, 4)

#define ID2(T) { { { 1, 0 }, { 0, 1 } } }
#define ID3(T) { { { 1, 0, 0 }, { 0, 1, 0 }, { 0, 0, 1 } } }
#define ID4(T) { { { 1, 0, 0, 0 }, { 0, 1, 0, 0 }, { 0, 0, 1, 0 }, { 0, 0, 0, 1 } } }
const float2x2 matrix_identity_float2x2 = ID2(float);
const float3x3 matrix_identity_float3x3 = ID3(float);
const float4x4 matrix_identity_float4x4 = ID4(float);
const double2x2 matrix_identity_double2x2 = ID2(double);
const double3x3 matrix_identity_double3x3 = ID3(double);
const double4x4 matrix_identity_double4x4 = ID4(double);
#define H1 0x3c00	/* 1.0 as a half */
const half2x2 matrix_identity_half2x2 = { { { H1, 0 }, { 0, H1 } } };
const half3x3 matrix_identity_half3x3 = { { { H1, 0, 0 }, { 0, H1, 0 }, { 0, 0, H1 } } };
const half4x4 matrix_identity_half4x4 = { { { H1, 0, 0, 0 }, { 0, H1, 0, 0 }, { 0, 0, H1, 0 }, { 0, 0, 0, H1 } } };

/* Gauss-Jordan with partial pivoting in double (exact enough for a float result); a zero pivot gives infinities */
static void inv(int n, double a[4][4])	/* in place: a = a^-1; a[col][row] */
{
	double m[4][8];
	for (int r = 0; r < n; r++) for (int c = 0; c < n; c++) { m[r][c] = a[c][r]; m[r][n + c] = r == c; }
	for (int c = 0; c < n; c++) {
		int p = c;
		for (int r = c + 1; r < n; r++) if (__builtin_fabs(m[r][c]) > __builtin_fabs(m[p][c])) p = r;
		for (int k = 0; k < 2 * n; k++) { double t = m[c][k]; m[c][k] = m[p][k]; m[p][k] = t; }
		double d = m[c][c];
		for (int k = 0; k < 2 * n; k++) m[c][k] /= d;
		for (int r = 0; r < n; r++) if (r != c) { double f = m[r][c]; for (int k = 0; k < 2 * n; k++) m[r][k] -= f * m[c][k]; }
	}
	for (int r = 0; r < n; r++) for (int c = 0; c < n; c++) a[c][r] = m[r][n + c];
}
#define INVERT_(name, M, V, N, IN, OUT) \
	M name(M x) { double a[4][4]; for (int c = 0; c < N; c++) for (int r = 0; r < N; r++) a[c][r] = IN(x.columns[c][r]); \
		inv(N, a); M y; for (int c = 0; c < N; c++) { y.columns[c] = (V){0}; for (int r = 0; r < N; r++) y.columns[c][r] = OUT(a[c][r]); } return y; }
#define ID_(v) (v)
#define INVERT(name, M, V, N) INVERT_(name, M, V, N, ID_, ID_)
#define INVERTH(name, M, V, N) INVERT_(name, M, V, N, pear_h2f_bits, pear_f2h_bits)
INVERT(__invert_f2, float2x2, float2, 2) INVERT(__invert_f3, float3x3, float3, 3) INVERT(__invert_f4, float4x4, float4, 4)
INVERT(__invert_d2, double2x2, double2, 2) INVERT(__invert_d3, double3x3, double3, 3) INVERT(__invert_d4, double4x4, double4, 4)
INVERTH(__invert_h2, half2x2, half2, 2) INVERTH(__invert_h3, half3x3, half3, 3) INVERTH(__invert_h4, half4x4, half4, 4)
