/*
 * SPDX-License-Identifier: BSD-2-Clause
 * <simd/geometry.h> predicates of macOS 26's libsystem_m (x86_64): _simd_orient_{p,v}{f,d,h}{2,3}, _simd_incircle_p{f,d,h}2, _simd_insphere_p{f,d,h}3.
 * Ours.  Written from what Apple's exports return for known points (src/libm/probe-simd.c run on a Mac, results in docs NO-MAC-ROADMAP.md) and the textbook
 * definitions of the predicates; nothing of Apple's code was read.  They return the value of the determinant, not only its sign:
 *   orient_p2(a,b,c)   = (a-c) x (b-c)                  orient_v2(x,y)   = x.x*y.y - x.y*y.x
 *   orient_p3(a,b,c,d) = det[a-d; b-d; c-d]             orient_v3(x,y,z) = det[x; y; z]
 *   incircle_p2(a,b,c,d)   = minus the 3x3 determinant of the rows (a-d, |a-d|^2), (b-d ...), (c-d ...)
 *   insphere_p3(a,b,c,d,e) = the 4x4 determinant of the rows (a-e, |a-e|^2), ... (d-e ...)
 * Calling convention seen in Apple's code: 2- and 3-vectors of float and half by value in xmm, double2 by value; double3 (32 bytes) as a pointer to the array of
 * the points (4, 3 or 5 of them), as the code reads (%rdi), 0x20(%rdi) ...
 * Not implemented: Apple's exact (adaptive) arithmetic.  These compute in long double (64-bit mantissa), which is exact for float and half inputs of ordinary
 * range and correct to about 1e-19 relative for double; a result that Shewchuk's expansions would resolve from a near-zero determinant may differ.
 */
typedef float f2 __attribute__((ext_vector_type(2)));
typedef float f3 __attribute__((ext_vector_type(3)));
typedef double d2 __attribute__((ext_vector_type(2)));
typedef double d3 __attribute__((ext_vector_type(3)));
/* a half vector is its bits here (same register class as _Float16 vectors; the compiler would call compiler-rt to convert) */
typedef unsigned short h2 __attribute__((ext_vector_type(2)));
typedef unsigned short h3 __attribute__((ext_vector_type(3)));
float pear_h2f_bits(unsigned short);
unsigned short pear_f2h_bits(float);
typedef long double L;

static L det3(L a, L b, L c, L d, L e, L f, L g, L h, L i) { return a * (e * i - f * h) - b * (d * i - f * g) + c * (d * h - e * g); }
static L o2(L ax, L ay, L bx, L by, L cx, L cy) { return (ax - cx) * (by - cy) - (ay - cy) * (bx - cx); }
static L o3(L ax, L ay, L az, L bx, L by, L bz, L cx, L cy, L cz, L dx, L dy, L dz) { return det3(ax - dx, ay - dy, az - dz, bx - dx, by - dy, bz - dz, cx - dx, cy - dy, cz - dz); }
static L ic(L ax, L ay, L bx, L by, L cx, L cy, L dx, L dy)
{
	L adx = ax - dx, ady = ay - dy, bdx = bx - dx, bdy = by - dy, cdx = cx - dx, cdy = cy - dy;
	return -(det3(adx, ady, adx * adx + ady * ady, bdx, bdy, bdx * bdx + bdy * bdy, cdx, cdy, cdx * cdx + cdy * cdy));
}
static L is(L ax, L ay, L az, L bx, L by, L bz, L cx, L cy, L cz, L dx, L dy, L dz, L ex, L ey, L ez)
{
	L aex = ax - ex, bex = bx - ex, cex = cx - ex, dex = dx - ex, aey = ay - ey, bey = by - ey, cey = cy - ey, dey = dy - ey, aez = az - ez, bez = bz - ez, cez = cz - ez, dez = dz - ez;
	L ab = aex * bey - bex * aey, bc = bex * cey - cex * bey, cd = cex * dey - dex * cey, da = dex * aey - aex * dey, ac = aex * cey - cex * aey, bd = bex * dey - dex * bey;
	L abc = aez * bc - bez * ac + cez * ab, bcd = bez * cd - cez * bd + dez * bc, cda = cez * da + dez * ac + aez * cd, dab = dez * ab + aez * bd + bez * da;
	L al = aex * aex + aey * aey + aez * aez, bl = bex * bex + bey * bey + bez * bez, cl = cex * cex + cey * cey + cez * cez, dl = dex * dex + dey * dey + dez * dez;
	return (dl * abc - cl * dab) + (bl * cda - al * bcd);
}

/* element readers: float and double as they are, half from its bits */
#define RF(x) ((L)(x))
#define RH(x) ((L)pear_h2f_bits(x))
#define X(v) v.x
#define Y(v) v.y
#define Z(v) v.z
#define P2(R, a) R(a.x), R(a.y)
#define P3(R, a) R(a.x), R(a.y), R(a.z)

#define FD(S, T, V2, V3, R, OUT) \
	T _simd_orient_p##S##2(V2 a, V2 b, V2 c) { return OUT(o2(P2(R, a), P2(R, b), P2(R, c))); } \
	T _simd_orient_v##S##2(V2 x, V2 y) { return OUT(R(x.x) * R(y.y) - R(x.y) * R(y.x)); } \
	T _simd_incircle_p##S##2(V2 a, V2 b, V2 c, V2 d) { return OUT(ic(P2(R, a), P2(R, b), P2(R, c), P2(R, d))); }
#define FS(S, T, V3, R, OUT) \
	T _simd_orient_p##S##3(V3 a, V3 b, V3 c, V3 d) { return OUT(o3(P3(R, a), P3(R, b), P3(R, c), P3(R, d))); } \
	T _simd_orient_v##S##3(V3 x, V3 y, V3 z) { return OUT(det3(P3(R, x), P3(R, y), P3(R, z))); } \
	T _simd_insphere_p##S##3(V3 a, V3 b, V3 c, V3 d, V3 e) { return OUT(is(P3(R, a), P3(R, b), P3(R, c), P3(R, d), P3(R, e))); }
#define OF(v) ((float)(v))
#define OD(v) ((double)(v))
FD(f, float, f2, f3, RF, OF) FS(f, float, f3, RF, OF)
FD(d, double, d2, d3, RF, OD)
/* double3: by pointer, as Apple's code reads it */
double _simd_orient_pd3(const d3 *p) { return (double)o3(P3(RF, p[0]), P3(RF, p[1]), P3(RF, p[2]), P3(RF, p[3])); }
double _simd_orient_vd3(const d3 *p) { return (double)det3(P3(RF, p[0]), P3(RF, p[1]), P3(RF, p[2])); }
double _simd_insphere_pd3(const d3 *p) { return (double)is(P3(RF, p[0]), P3(RF, p[1]), P3(RF, p[2]), P3(RF, p[3]), P3(RF, p[4])); }
/* half: the result is rounded once to half; _Float16 is returned in xmm0 like a float's low bits */
static _Float16 oh(L v) { unsigned short b = pear_f2h_bits((float)v); _Float16 r; __builtin_memcpy(&r, &b, 2); return r; }
FD(h, _Float16, h2, h3, RH, oh) FS(h, _Float16, h3, RH, oh)
