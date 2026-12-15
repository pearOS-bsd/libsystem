/* pearOS shim (BSD-2-Clause) for the private <Kernel/sys/decmpfs.h>: the on-disk header of the com.apple.decmpfs
 * attribute, as in xnu bsd/sys/decmpfs.h (APSL-2.0, open source: apple-oss-distributions/xnu). */
#ifndef PEAR_DECMPFS_H
#define PEAR_DECMPFS_H
#include <stdint.h>
#define DECMPFS_MAGIC 0x636d7066 /* cmpf */
#define DECMPFS_XATTR_NAME "com.apple.decmpfs"
typedef struct __attribute__((packed)) {
	uint32_t compression_magic;
	uint32_t compression_type;
	union { uint64_t uncompressed_size; uint64_t _size; };
	unsigned char attr_bytes[0];
} decmpfs_disk_header;
#endif
