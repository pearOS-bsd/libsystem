/* pearOS shim (BSD-2-Clause): content protection classes (values of the public <sys/fcntl.h>/<sys/content_protection.h> when present). */
#if __has_include(<sys/content_protection.h>)
#include <sys/content_protection.h>
#endif
#include <sys/fcntl.h>
#ifndef PROTECTION_CLASS_DEFAULT
#define PROTECTION_CLASS_DEFAULT (-1)
#endif
