/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * The exports of libdyld that the published dyld does not define (the version data is in dyld_version.c): the two calls Rosetta
 * uses on a shared cache (the second written from the behaviour of the macOS 26.7.2 library; the first is Apple's shim without
 * Dyld.framework), and the allocation operators the introspection code asks for (Apple's libdyld does not link libc++ either).
 */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <string>
#include "ProcessAtlas.h"
#include "ChainedFixups.h"

extern "C" {

bool dyld_shared_cache_for_each_subcache4Rosetta(void *cache, void (^block)(const void *cacheBuffer, size_t size))
{
	return ((dyld4::Atlas::SharedCache *)cache)->forEachSubcache4Rosetta(block);
}

/*
 * A mapped cache (its header): the UUID, the unslid base, the four Rosetta fields, and the load addresses of the images that lie
 * between the base and the end of the last executable mapping.  *count is the room in addresses and becomes the number found.
 */
bool dyld_shared_subcache_get_info4Rosetta(const void *buffer, uint8_t uuid[16], size_t *count, uint64_t *addresses, uint64_t *base,
    uint64_t *roAddr, uint64_t *roSize, uint64_t *rwAddr, uint64_t *rwSize)
{
	const uint8_t *h = (const uint8_t *)buffer;
	auto u32 = [h](size_t off) { uint32_t v; memcpy(&v, h + off, 4); return v; };
	auto u64 = [h](size_t off) { uint64_t v; memcpy(&v, h + off, 8); return v; };
	if (strcmp((const char *)h, "dyld_v1  x86_64") != 0) {
		*count = 0;
		return false;
	}
	uint64_t start = u64(0xe0), slide = (uint64_t)(uintptr_t)h - start;
	memcpy(uuid, h + 0x58, 16);
	*base = start;
	*roAddr = u64(0x1a0);
	*roSize = u64(0x1a8);
	*rwAddr = u64(0x1b0);
	*rwSize = u64(0x1b8);
	/* imagesOffsetOld/imagesCountOld, or the new fields when the header reaches them */
	uint32_t images = u32(0x18), nimages = u32(0x1c);
	if (u32(0x10) >= 0x1c4) {
		images = u32(0x1c0);
		nimages = u32(0x1c4);
	}
	uint64_t end = 0;
	for (uint32_t i = 0, off = u32(0x138); i < u32(0x13c); i++) {	/* dyld_cache_mapping_and_slide_info, 0x38 bytes */
		uint64_t e = u64(off + i * 0x38) + u64(off + i * 0x38 + 8);
		if (e > end)
			end = e;
	}
	size_t n = 0;
	for (uint32_t i = 0; i < nimages; i++) {	/* dyld_cache_image_info, 32 bytes */
		uint64_t a = u64(images + i * 32) + slide;
		if (a < start + slide || a >= end + slide)
			continue;
		if (n < *count)
			addresses[n] = a;
		n++;
	}
	bool fits = n <= *count;
	*count = n;
	return fits;
}

}

/* what the C++ of libc++ would supply (nothing here may make libdyld load it) */
void *operator new(size_t n) { void *p = malloc(n ? n : 1); if (!p) abort(); return p; }
void operator delete(void *p) noexcept { free(p); }
void operator delete(void *p, size_t) noexcept { free(p); }
extern "C" void __cxa_pure_virtual(void) { abort(); }
template void std::string::__grow_by_and_replace(size_type, size_type, size_type, size_type, size_type, size_type, const char *);

/* the writer's base method, referenced by the format table mach_o/ChainedFixups.cpp builds; nothing in libdyld writes chains */
mach_o::Error
mach_o::ChainedFixups::PointerFormat::writeChainEntry(const Fixup &, const void *, uint64_t, std::span<const MappedSegment *>) const
{
	abort();
}
