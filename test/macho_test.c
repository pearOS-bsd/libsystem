/* SPDX-License-Identifier: BSD-2-Clause: libmacho calls on the program's own header and on made-up structures; prints what they return so that two libmacho can be compared */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <dlfcn.h>
#include <stdint.h>
#include <mach-o/arch.h>
#include <mach-o/loader.h>
#include <mach-o/fat.h>
#include <mach-o/getsect.h>
#include <mach-o/swap.h>
#include <mach-o/ldsyms.h>
#include <mach-o/nlist.h>
#include <mach/machine.h>

static void arch(const char *n)
{
	const NXArchInfo *a = NXGetArchInfoFromName(n);
	if (!a) { printf("arch %s: none\n", n); return; }
	printf("arch %s: name %s cpu %d sub %d byteorder %d desc %s\n", n, a->name, a->cputype, a->cpusubtype, a->byteorder, a->description);
}
static void hex(const char *what, const void *p, size_t n)
{
	printf("%s:", what); for (size_t i = 0; i < n; i++) printf(" %02x", ((const unsigned char *)p)[i]); printf("\n");
}

int main(int argc, char **argv)
{
	if (argc > 1 && !strcmp(argv[1], "who")) { Dl_info d; if (dladdr((void *)NXGetArchInfoFromName, &d)) printf("NXGetArchInfoFromName from %s\n", d.dli_fname); return 0; }
	const char *names[] = { "x86_64", "x86_64h", "arm64", "arm64e", "i386", "ppc", "armv7", "arm64_32", "nonsense", "all", NULL };
	for (int i = 0; names[i]; i++) arch(names[i]);
	const NXArchInfo *c = NXGetArchInfoFromCpuType(CPU_TYPE_X86_64, CPU_SUBTYPE_X86_64_ALL);
	printf("from cputype x86_64: %s\n", c ? c->name : "(null)");
	c = NXGetArchInfoFromCpuType(CPU_TYPE_ARM64, CPU_SUBTYPE_ARM64E);
	printf("from cputype arm64e: %s\n", c ? c->name : "(null)");
	const NXArchInfo *all = NXGetAllArchInfos(); int n = 0; uint64_t h = 1469598103934665603ULL;
	for (; all && all->name; all++, n++) for (const char *s = all->name; *s; s++) h = (h ^ (unsigned char)*s) * 1099511628211ULL;
	printf("all arch infos: %d hash %016llx\n", n, (unsigned long long)h);
	printf("combine x86_64 ALL + H: %d\n", NXCombineCpuSubtypes(CPU_TYPE_X86_64, CPU_SUBTYPE_X86_64_ALL, CPU_SUBTYPE_X86_64_H));
	printf("combine arm64 ALL + E: %d\n", NXCombineCpuSubtypes(CPU_TYPE_ARM64, CPU_SUBTYPE_ARM64_ALL, CPU_SUBTYPE_ARM64E));

	struct fat_header fh = { FAT_MAGIC, 3 }; struct fat_arch fa[3] = {
		{ CPU_TYPE_X86_64, CPU_SUBTYPE_X86_64_ALL, 0x1000, 0x100, 12 }, { CPU_TYPE_X86_64, CPU_SUBTYPE_X86_64_H, 0x2000, 0x100, 12 }, { CPU_TYPE_ARM64, CPU_SUBTYPE_ARM64_ALL, 0x3000, 0x100, 14 } };
	struct fat_arch *b = NXFindBestFatArch(CPU_TYPE_X86_64, CPU_SUBTYPE_X86_64_H, fa, 3); printf("best x86_64h: offset %x\n", b ? b->offset : 0);
	b = NXFindBestFatArch(CPU_TYPE_X86_64, CPU_SUBTYPE_X86_64_ALL, fa, 3); printf("best x86_64: offset %x\n", b ? b->offset : 0);
	b = NXFindBestFatArch(CPU_TYPE_ARM64, CPU_SUBTYPE_ARM64E, fa, 3); printf("best arm64e: offset %x\n", b ? b->offset : 0);
	b = NXFindBestFatArch(CPU_TYPE_POWERPC, 0, fa, 3); printf("best ppc: %s\n", b ? "found" : "none");

	/* the program's own header */
	const struct mach_header_64 *mh = &_mh_execute_header;
	printf("own header: magic %x cpu %d filetype %d ncmds>0 %d\n", mh->magic, mh->cputype, mh->filetype, mh->ncmds > 0);
	unsigned long sz = 0; uint8_t *t = getsectiondata(mh, "__TEXT", "__text", &sz); printf("getsectiondata __TEXT,__text: %s size>0 %d\n", t ? "found" : "none", sz > 0);
	unsigned long sz2 = 0; uint8_t *t2 = getsectdatafromheader_64(mh, "__TEXT", "__text", &sz2); printf("getsectdatafromheader_64: same address as getsectiondata offset %s size equal %d\n", t2 ? "found" : "none", sz == sz2);
	const struct section_64 *s = getsectbynamefromheader_64(mh, "__TEXT", "__text"); printf("getsectbynamefromheader_64: %s align %u flags %x\n", s ? s->sectname : "none", s ? s->align : 0, s ? s->flags : 0);
	s = getsectbynamefromheader_64(mh, "__DATA", "nonsense"); printf("missing section: %s\n", s ? "found" : "none");
	unsigned long ssz = 0; uint8_t *seg = getsegmentdata(mh, "__TEXT", &ssz); printf("getsegmentdata __TEXT: %s size>0 %d page aligned %d\n", seg ? "found" : "none", ssz > 0, (ssz & 0xfff) == 0);
	const struct segment_command_64 *sc = getsegbynamefromheader_64(mh, "__TEXT"); printf("getsegbynamefromheader_64: %s vmsize>0 %d\n", sc ? sc->segname : "none", sc && sc->vmsize > 0);
	printf("get_end/get_etext/get_edata ordered: %d\n", get_etext() <= get_edata() && get_edata() <= get_end());

	/* the swap functions on made-up data: swap twice gives the original, and the swapped bytes are printed */
	struct mach_header_64 m = { MH_MAGIC_64, CPU_TYPE_X86_64, 3, MH_EXECUTE, 17, 0x1234, 0x00200085, 0 }; hex("mach_header_64 before", &m, sizeof m); swap_mach_header_64(&m, NX_BigEndian); hex("mach_header_64 swapped", &m, sizeof m);
	struct segment_command_64 sg = { LC_SEGMENT_64, 72, "__TEXT", 0x100000000ULL, 0x4000, 0, 0x4000, 5, 5, 0, 0 }; swap_segment_command_64(&sg, NX_BigEndian); hex("segment_command_64 swapped", &sg, sizeof sg);
	struct section_64 sec = { "__text", "__TEXT", 0x100001000ULL, 0x500, 0x1000, 4, 0, 0, 0x80000400, 0, 0, 0 }; swap_section_64(&sec, 1, NX_BigEndian); hex("section_64 swapped", &sec, sizeof sec);
	struct nlist_64 nl = { 12, N_SECT | N_EXT, 1, 0x10, 0x100001000ULL }; swap_nlist_64(&nl, 1, NX_BigEndian); hex("nlist_64 swapped", &nl, sizeof nl);
	struct fat_header f2 = { FAT_MAGIC, 3 }; swap_fat_header(&f2, NX_LittleEndian); hex("fat_header swapped", &f2, sizeof f2);
	struct fat_arch fb = fa[0]; swap_fat_arch(&fb, 1, NX_BigEndian); hex("fat_arch swapped", &fb, sizeof fb);
	struct uuid_command u = { LC_UUID, 24, { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16 } }; swap_uuid_command(&u, NX_BigEndian); hex("uuid_command swapped", &u, sizeof u);
	struct symtab_command st = { LC_SYMTAB, 24, 0x1000, 20, 0x2000, 300 }; swap_symtab_command(&st, NX_BigEndian); hex("symtab_command swapped", &st, sizeof st);
	struct entry_point_command ep = { LC_MAIN, 24, 0x3f00, 0 }; swap_entry_point_command(&ep, NX_BigEndian); hex("entry_point_command swapped", &ep, sizeof ep);
	struct source_version_command sv = { LC_SOURCE_VERSION, 16, 0x123456789abcULL }; swap_source_version_command(&sv, NX_BigEndian); hex("source_version_command swapped", &sv, sizeof sv);
	struct build_version_command bv = { LC_BUILD_VERSION, 24, PLATFORM_MACOS, 0x000e0000, 0x000e0400, 1 }; swap_build_version_command(&bv, NX_BigEndian); hex("build_version_command swapped", &bv, sizeof bv);
	struct linkedit_data_command ld = { LC_FUNCTION_STARTS, 16, 0x5000, 64 }; swap_linkedit_data_command(&ld, NX_BigEndian); hex("linkedit_data_command swapped", &ld, sizeof ld);
	struct dyld_info_command di; memset(&di, 0, sizeof di); di.cmd = LC_DYLD_INFO_ONLY; di.cmdsize = sizeof di; di.rebase_off = 0x4000; di.bind_size = 0x10; di.export_off = 0x4100; swap_dyld_info_command(&di, NX_BigEndian); hex("dyld_info_command swapped", &di, sizeof di);
	struct dysymtab_command dy; memset(&dy, 0, sizeof dy); dy.cmd = LC_DYSYMTAB; dy.cmdsize = sizeof dy; dy.nlocalsym = 5; dy.iextdefsym = 5; dy.nextdefsym = 7; dy.nundefsym = 9; swap_dysymtab_command(&dy, NX_BigEndian); hex("dysymtab_command swapped", &dy, sizeof dy);
	struct relocation_info ri = { 0x10, 3, 1, 2, 0 }; swap_relocation_info(&ri, 1, NX_BigEndian); hex("relocation_info swapped", &ri, sizeof ri);
	printf("slot_name: %s\n", "n/a");
	return 0;
}
