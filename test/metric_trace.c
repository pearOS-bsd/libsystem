/* SPDX-License-Identifier: BSD-2-Clause
 * Inserted with DYLD_INSERT_LIBRARIES into metric_test: prints every metric tracepoint a library hands to libdispatch. */
#include <stdint.h>
#include <stdio.h>
#include <sys/uio.h>

extern uint64_t voucher_activity_trace_v_2(uint8_t stream, uint64_t ftid, uint64_t stamp, const struct iovec *iov,
    size_t publen, size_t privlen, uint32_t flags);

static uint64_t trace(uint8_t stream, uint64_t ftid, uint64_t stamp, const struct iovec *iov, size_t publen, size_t privlen,
    uint32_t flags)
{
	if ((ftid & 0xff) != 8) return voucher_activity_trace_v_2(stream, ftid, stamp, iov, publen, privlen, flags);
	/* the upper half of the id is an offset into the caller's image: not the same from one library to another */
	printf("  trace stream %u ns %u type %u flags %04x publen %zu privlen %zu f %u\n  ", stream, (unsigned)(ftid & 0xff),
	    (unsigned)(ftid >> 8 & 0xff), (unsigned)(ftid >> 16 & 0xffff), publen, privlen, flags);
	size_t left = publen + privlen, at = 0;
	for (int i = 0; left; i++) {
		for (size_t j = 0; j < iov[i].iov_len && left; j++, left--, at++)
			/* bytes 4 and 5: the subsystem's number, which counts what the process registered before */
			if (at == 4 || at == 5) printf("..");
			else printf("%s%02x", at % 8 ? "" : " ", ((const uint8_t *)iov[i].iov_base)[j]);
	}
	printf("\n");
	return voucher_activity_trace_v_2(stream, ftid, stamp, iov, publen, privlen, flags);
}

__attribute__((used, section("__DATA,__interpose"))) static const struct { const void *with, *what; } interpose[] = {
	{ (const void *)trace, (const void *)voucher_activity_trace_v_2 },
};
