// SPDX-License-Identifier: BSD-2-Clause
// Logs through the libsystem_trace given (ours or Apple's), for `log stream` to show:  stream_test LIBRARY [ROUNDS]
// clang -o stream_test test/stream_test.c; log stream --level debug --predicate 'process == "stream_test"'
#include <dlfcn.h>
#include <os/log.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

int main(int argc, char **argv)
{
	// the system's library sets up the buffer libdispatch writes tracepoints to (it calls the hooks of that one)
	os_log(OS_LOG_DEFAULT, "stream_test: start");
	void *lib = argc > 1 ? dlopen(argv[1], RTLD_NOW | RTLD_LOCAL) : NULL;
	if (!lib) { fprintf(stderr, "%s\n", argc > 1 ? dlerror() : "usage: stream_test LIBRARY [ROUNDS]"); return 2; }
	void (*impl)(void *, void *, uint8_t, const char *, uint8_t *, uint32_t) = dlsym(lib, "_os_log_impl");
	void *(*create)(const char *, const char *) = dlsym(lib, "os_log_create");
	void *(*activity)(void *, const char *, void *, uint32_t) = dlsym(lib, "_os_activity_create");
	void *def = dlsym(lib, "_os_log_default"), *sub = create("org.pearos.test", "emit");
	uint8_t none[2] = { 0, 0 };
	uint8_t one[8] = { 0, 1, 0, 4 };				// one public int
	for (int i = 0, n = argc > 2 ? atoi(argv[2]) : 3; i < n; i++) {
		int32_t v = i;
		__builtin_memcpy(one + 4, &v, 4);
		impl(&__dso_handle, def, 0, "stream default %{public}d", one, sizeof one);
		impl(&__dso_handle, sub, 0, "stream subsystem %{public}d", one, sizeof one);
		impl(&__dso_handle, sub, 1, "stream info", none, sizeof none);
		impl(&__dso_handle, sub, 2, "stream debug", none, sizeof none);
		impl(&__dso_handle, sub, 16, "stream error", none, sizeof none);
		impl(&__dso_handle, sub, 17, "stream fault", none, sizeof none);
		if (activity) activity(&__dso_handle, "stream activity", (void *)~(uintptr_t)2, 0);
		sleep(1);
	}
	return 0;
}
