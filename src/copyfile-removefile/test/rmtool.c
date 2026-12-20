/* A normal program that links libSystem and calls removefile(3): rmtool [-r] PATH.  Used to show an interposed removefile. */
#include <stdio.h>
#include <string.h>
#include <removefile.h>
int main(int argc, char **argv) {
	int fl = 0, i = 1; if (argc > 1 && !strcmp(argv[1], "-r")) { fl = REMOVEFILE_RECURSIVE; i++; }
	if (i >= argc) return 2;
	int r = removefile(argv[i], NULL, fl); printf("removefile(%s) = %d\n", argv[i], r); return r ? 1 : 0;
}
