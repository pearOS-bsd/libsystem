/* pearOS shim (BSD-2-Clause): the two APFS names removefile uses.  Apple's apfs_fsctl.h is not in the
 * public SDK.  Values read from the system libremovefile on macOS 26 (CI probe): fsctl(path, 0xC0084A44 = _IOWR(J,68,8 bytes), &flags=0, 0).
#ifndef PEAR_APFS_FSCTL_H
#define PEAR_APFS_FSCTL_H
#include <stdint.h>
#include <sys/ioccom.h>
#ifndef APFS_CLEAR_PURGEABLE
#define APFS_CLEAR_PURGEABLE 0ULL
#endif
#ifndef APFSIOC_MARK_PURGEABLE
#define APFSIOC_MARK_PURGEABLE _IOWR('J', 68, uint64_t)
#endif
#endif
