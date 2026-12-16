/* SPDX-License-Identifier: BSD-2-Clause: black-box probe of Apple's _simd_orient/incircle/insphere (libsystem_m) on a Mac: calls each export with known points and prints
 * what comes back in xmm0 and in eax, so that the semantics (determinant or sign, argument order, scale) are known without reading anything but the results.  */
#include <dlfcn.h>
#include <stdio.h>
#include <string.h>
typedef float f2 __attribute__((ext_vector_type(2))); typedef float f3 __attribute__((ext_vector_type(3)));
typedef double d2 __attribute__((ext_vector_type(2))); typedef double d3 __attribute__((ext_vector_type(3)));
typedef _Float16 h2 __attribute__((ext_vector_type(2))); typedef _Float16 h3 __attribute__((ext_vector_type(3)));
static void *H;
#define SYM(n) void *p = dlsym(H, n + 1); if (!p) { printf("%s: missing\n", n); return; }
/* Each shape: vectors/points listed as arguments; scale k scales all coordinates so that det(k) = k^dim * det(1) shows determinant vs sign. */
#define FN2(T,V,n,R,...) 
static void pf2(float k) { SYM("__simd_orient_pf2"); float (*f)(f2,f2,f2) = p; int (*g)(f2,f2,f2) = p;
	f2 a = {0,0}, b = {k,0}, c = {0,k}; printf("orient_pf2 k=%g ccw(a,b,c)=%g int=%d  cw(a,c,b)=%g  coll=%g\n", k, f(a,b,c), g(a,b,c), f(a,c,b), f(a,b,(f2){2*k,0})); }
static void vf2(float k) { SYM("__simd_orient_vf2"); float (*f)(f2,f2) = p; int (*g)(f2,f2) = p;
	printf("orient_vf2 k=%g (k,0),(0,k)=%g int=%d  swapped=%g  par=%g\n", k, f((f2){k,0},(f2){0,k}), g((f2){k,0},(f2){0,k}), f((f2){0,k},(f2){k,0}), f((f2){k,0},(f2){2*k,0})); }
static void pf3(float k) { SYM("__simd_orient_pf3"); float (*f)(f3,f3,f3,f3) = p; int (*g)(f3,f3,f3,f3) = p;
	f3 a = {0,0,0}, b = {k,0,0}, c = {0,k,0}, d = {0,0,k}; printf("orient_pf3 k=%g (a,b,c,d)=%g int=%d  (a,b,d,c)=%g  coplanar=%g\n", k, f(a,b,c,d), g(a,b,c,d), f(a,b,d,c), f(a,b,c,(f3){k,k,0})); }
static void vf3(float k) { SYM("__simd_orient_vf3"); float (*f)(f3,f3,f3) = p; int (*g)(f3,f3,f3) = p;
	printf("orient_vf3 k=%g (x,y,z)=%g int=%d  swapped=%g  dep=%g\n", k, f((f3){k,0,0},(f3){0,k,0},(f3){0,0,k}), g((f3){k,0,0},(f3){0,k,0},(f3){0,0,k}), f((f3){0,k,0},(f3){k,0,0},(f3){0,0,k}), f((f3){k,0,0},(f3){0,k,0},(f3){k,k,0})); }
static void icf(float k) { SYM("__simd_incircle_pf2"); float (*f)(f2,f2,f2,f2) = p; int (*g)(f2,f2,f2,f2) = p;
	f2 a = {k,0}, b = {0,k}, c = {-k,0}; printf("incircle_pf2 k=%g inside=%g int=%d  outside=%g  on=%g  cw-inside=%g\n", k, f(a,b,c,(f2){0,0}), g(a,b,c,(f2){0,0}), f(a,b,c,(f2){3*k,0}), f(a,b,c,(f2){0,-k}), f(a,c,b,(f2){0,0})); }
static void isf(float k) { SYM("__simd_insphere_pf3"); float (*f)(f3,f3,f3,f3,f3) = p; int (*g)(f3,f3,f3,f3,f3) = p;
	f3 a = {k,0,0}, b = {0,k,0}, c = {0,0,k}, d = {-k,0,0}; printf("insphere_pf3 k=%g inside=%g int=%d  outside=%g  on=%g  swapped=%g\n", k, f(a,b,c,d,(f3){0,0,0}), g(a,b,c,d,(f3){0,0,0}), f(a,b,c,d,(f3){5*k,0,0}), f(a,b,c,d,(f3){0,-k,0}), f(a,b,d,c,(f3){0,0,0})); }
static void pd2(double k) { SYM("__simd_orient_pd2"); double (*f)(d2,d2,d2) = p; d2 a = {0,0}, b = {k,0}, c = {0,k}; printf("orient_pd2 k=%g ccw=%g cw=%g\n", k, f(a,b,c), f(a,c,b)); }
static void pd3(double k) { SYM("__simd_orient_pd3"); double (*f)(const d3 *) = p; d3 x[4] = {{0,0,0},{k,0,0},{0,k,0},{0,0,k}}, y[4] = {{0,0,0},{k,0,0},{0,0,k},{0,k,0}}; printf("orient_pd3 k=%g (a,b,c,d)=%g swapped=%g\n", k, f(x), f(y)); }
static void vd2(double k) { SYM("__simd_orient_vd2"); double (*f)(d2,d2) = p; printf("orient_vd2 k=%g %g\n", k, f((d2){k,0},(d2){0,k})); }
static void vd3(double k) { SYM("__simd_orient_vd3"); double (*f)(const d3 *) = p; d3 x[3] = {{k,0,0},{0,k,0},{0,0,k}}, y[3] = {{0,k,0},{k,0,0},{0,0,k}}; printf("orient_vd3 k=%g %g swapped=%g\n", k, f(x), f(y)); }
static void icd(double k) { SYM("__simd_incircle_pd2"); double (*f)(d2,d2,d2,d2) = p; d2 a = {k,0}, b = {0,k}, c = {-k,0}; printf("incircle_pd2 k=%g inside=%g outside=%g\n", k, f(a,b,c,(d2){0,0}), f(a,b,c,(d2){3*k,0})); }
static void isd(double k) { SYM("__simd_insphere_pd3"); double (*f)(const d3 *) = p; d3 x[5] = {{k,0,0},{0,k,0},{0,0,k},{-k,0,0},{0,0,0}}, y[5] = {{k,0,0},{0,k,0},{0,0,k},{-k,0,0},{5*k,0,0}}; printf("insphere_pd3 k=%g inside=%g outside=%g\n", k, f(x), f(y)); }
static void half(float k) { void *p; _Float16 h = k;
	if ((p = dlsym(H, "_simd_orient_ph2"))) { _Float16 (*f)(h2,h2,h2) = p; printf("orient_ph2 k=%g ccw=%g cw=%g\n", k, (double)f((h2){0,0},(h2){h,0},(h2){0,h}), (double)f((h2){0,0},(h2){0,h},(h2){h,0})); } else puts("orient_ph2 missing");
	if ((p = dlsym(H, "_simd_orient_vh2"))) { _Float16 (*f)(h2,h2) = p; printf("orient_vh2 k=%g %g\n", k, (double)f((h2){h,0},(h2){0,h})); }
	if ((p = dlsym(H, "_simd_orient_ph3"))) { _Float16 (*f)(h3,h3,h3,h3) = p; printf("orient_ph3 k=%g %g\n", k, (double)f((h3){0,0,0},(h3){h,0,0},(h3){0,h,0},(h3){0,0,h})); }
	if ((p = dlsym(H, "_simd_orient_vh3"))) { _Float16 (*f)(h3,h3,h3) = p; printf("orient_vh3 k=%g %g\n", k, (double)f((h3){h,0,0},(h3){0,h,0},(h3){0,0,h})); }
	if ((p = dlsym(H, "_simd_incircle_ph2"))) { _Float16 (*f)(h2,h2,h2,h2) = p; printf("incircle_ph2 k=%g inside=%g outside=%g\n", k, (double)f((h2){h,0},(h2){0,h},(h2){-h,0},(h2){0,0}), (double)f((h2){h,0},(h2){0,h},(h2){-h,0},(h2){3*h,0})); }
	if ((p = dlsym(H, "_simd_insphere_ph3"))) { _Float16 (*f)(h3,h3,h3,h3,h3) = p; printf("insphere_ph3 k=%g inside=%g\n", k, (double)f((h3){h,0,0},(h3){0,h,0},(h3){0,0,h},(h3){-h,0,0},(h3){0,0,0})); }
}
int main(void) {
	setvbuf(stdout, NULL, _IONBF, 0);
	H = dlopen("/usr/lib/system/libsystem_m.dylib", RTLD_NOW); if (!H) H = RTLD_DEFAULT;
	float ks[] = {1, 2, 0.5f}; for (int i = 0; i < 3; i++) { pf2(ks[i]); vf2(ks[i]); pf3(ks[i]); vf3(ks[i]); icf(ks[i]); isf(ks[i]); pd2(ks[i]); pd3(ks[i]); vd2(ks[i]); vd3(ks[i]); icd(ks[i]); isd(ks[i]); half(ks[i]); }
	return 0;
}
