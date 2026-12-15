/* pearOS shim (BSD-2-Clause) for the private <System/sys/fsctl.h>, which the SDK does not ship.
 * Only what copyfile uses.  The definitions are those of xnu bsd/sys/fsctl.h (APSL-2.0, open source:
 * apple-oss-distributions/xnu). */
#ifndef PEAR_SYS_FSCTL_H
#define PEAR_SYS_FSCTL_H
#include <stdint.h>
#include <sys/ioccom.h>
#include <unistd.h>
struct fsioc_cas_bsdflags {
	uint32_t expected_flags;	/* [IN] expected flags */
	uint32_t new_flags;		/* [IN] new value to set */
	uint32_t actual_flags;		/* [OUT] the actual flags in inode */
};
#define FSIOC_CAS_BSDFLAGS	_IOWR('A', 20, struct fsioc_cas_bsdflags)
#endif
