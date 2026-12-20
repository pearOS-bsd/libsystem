/* resolve.c: read symbol names (one per line, C names without the leading underscore) on stdin and print those that
 * dlsym cannot find in this process (a plain libSystem program).  Used to see which undefined symbols of the private
 * dylib are really missing at load time.  BSD-2-Clause, pearOS. */
#include <stdio.h>
#include <string.h>
#include <dlfcn.h>
int main(void) { char l[512]; while (fgets(l, sizeof l, stdin)) { l[strcspn(l, "\n")] = 0; if (!dlsym(RTLD_DEFAULT, l)) printf("MISSING %s\n", l); } return 0; }
