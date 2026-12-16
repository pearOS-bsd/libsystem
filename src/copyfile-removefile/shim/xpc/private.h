/* pearOS shim (BSD-2-Clause): the one private libxpc call xattr_flags.c uses; resolved from libSystem at load time. */
#include <stdbool.h>
extern bool _xpc_runtime_is_app_sandboxed(void);
