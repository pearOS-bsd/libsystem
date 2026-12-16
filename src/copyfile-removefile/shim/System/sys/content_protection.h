/* pearOS shim (BSD-2-Clause) for the private <System/sys/content_protection.h> (xnu bsd/sys/content_protection.h, APSL-2.0). */
#include <sys/fcntl.h>
#ifndef F_GETPROTECTIONCLASS
#define F_GETPROTECTIONCLASS 63
#define F_SETPROTECTIONCLASS 64
#endif
#ifndef PROTECTION_CLASS_DEFAULT
#define PROTECTION_CLASS_DEFAULT (-1)
#endif
