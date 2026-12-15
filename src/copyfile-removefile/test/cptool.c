/* A normal program that links libSystem and calls copyfile(3): cptool SRC DST.  Used to show an interposed copyfile. */
#include <stdio.h>
#include <copyfile.h>
int main(int argc, char **argv) {
	if (argc < 3) return 2;
	int r = copyfile(argv[1], argv[2], NULL, COPYFILE_ALL | COPYFILE_RECURSIVE); printf("copyfile(%s, %s) = %d\n", argv[1], argv[2], r); return r ? 1 : 0;
}
