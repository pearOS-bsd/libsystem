/* pearOS shim (BSD-2-Clause): the two APFS names removefile uses.  Apple's apfs_fsctl.h is not in the
 * public SDK.  Values are read from the system libremovefile by CI (see the workflow log, "probe"). */
#ifndef PEAR_APFS_FSCTL_H
#define PEAR_APFS_FSCTL_H
#include <stdint.h>
#include <sys/ioccom.h>
#ifndef APFS_CLEAR_PURGEABLE
#define APFS_CLEAR_PURGEABLE 0x2ULL
#endif
#ifndef APFSIOC_MARK_PURGEABLE
#define APFSIOC_MARK_PURGEABLE _IOW('J', 71, uint64_t)
#endif
#endif
