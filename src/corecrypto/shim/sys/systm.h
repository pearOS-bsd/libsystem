#include <string.h>
#ifdef __APPLE__
#define explicit_bzero(p, n) __builtin_memset(p, 0, n)
#endif
