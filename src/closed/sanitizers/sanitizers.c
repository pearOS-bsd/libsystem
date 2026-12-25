/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * libsystem_sanitizers as it behaves in a process where no sanitizer is switched on (no Sanitizers* environment
 * variable), written from the library of macOS 26.7.2 (x86_64, disassembled): there is no shadow memory, so the
 * checks of the ASan stable ABI do nothing, the mem* calls are libc's and there is never a report.
 * Not written: the ASan run time and allocation traces that SanitizersAddress / SanitizersAllocationTraces
 * switch on.
 */
#include <stddef.h>
#include <stdint.h>
#include <string.h>

/* libSystem's initializer: nothing to set up while no sanitizer is asked for */
void
_sanitizers_init(const char *envp[])
{
	(void)envp;
}

uintptr_t __asan_abi_address_is_poisoned(void) { return 0; }
uintptr_t __asan_abi_addr_is_in_fake_stack(void) { return 0; }
void __asan_abi_after_dynamic_init(void) {}
void __asan_abi_alloca_poison(void) {}
void __asan_abi_allocas_unpoison(void) {}
void __asan_abi_before_dynamic_init(void) {}
void __asan_abi_exp_load_n(void) {}
void __asan_abi_exp_store_n(void) {}
uintptr_t __asan_abi_get_current_fake_stack(void) { return 0; }
void __asan_abi_handle_no_return(void) {}
void __asan_abi_init(void) {}
uintptr_t __asan_abi_load_cxx_array_cookie(void) { return 0; }
void __asan_abi_load_n(void) {}
void *__asan_abi_memcpy(void *d, const void *s, size_t n) { return memcpy(d, s, n); }
void *__asan_abi_memmove(void *d, const void *s, size_t n) { return memmove(d, s, n); }
void *__asan_abi_memset(void *d, int c, size_t n) { return memset(d, c, n); }
void __asan_abi_poison_cxx_array_cookie(void) {}
void __asan_abi_poison_intra_object_redzone(void) {}
void __asan_abi_poison_memory_region(void) {}
void __asan_abi_poison_stack_memory(void) {}
uintptr_t __asan_abi_region_is_poisoned(void) { return 0; }
void __asan_abi_register_elf_globals(void) {}
void __asan_abi_register_globals(void) {}
void __asan_abi_register_image_globals(void) {}
void __asan_abi_report_exp_load_n(void *p, size_t n) { (void)p; (void)n; __builtin_trap(); }
void __asan_abi_report_exp_store_n(void *p, size_t n) { (void)p; (void)n; __builtin_trap(); }
void __asan_abi_report_load_n(void *p, size_t n) { (void)p; (void)n; __builtin_trap(); }
void __asan_abi_report_store_n(void *p, size_t n) { (void)p; (void)n; __builtin_trap(); }
void __asan_abi_set_shadow_xx_n(void) {}
void __asan_abi_stack_free_n(void) {}
uintptr_t __asan_abi_stack_malloc_always_n(void) { return 0; }
uintptr_t __asan_abi_stack_malloc_n(void) { return 0; }
void __asan_abi_store_n(void) {}
void __asan_abi_unpoison_intra_object_redzone(void) {}
void __asan_abi_unpoison_memory_region(void) {}
void __asan_abi_unpoison_stack_memory(void) {}
void __asan_abi_unregister_elf_globals(void) {}
void __asan_abi_unregister_globals(void) {}
void __asan_abi_unregister_image_globals(void) {}
uintptr_t __asan_get_alloc_stack(void) { return 0; }
uintptr_t __asan_get_free_stack(void) { return 0; }
uintptr_t __asan_get_report_access_size(void) { return 0; }
uintptr_t __asan_get_report_access_type(void) { return 0; }
uintptr_t __asan_get_report_address(void) { return 0; }
uintptr_t __asan_get_report_bp(void) { return 0; }
uintptr_t __asan_get_report_description(void) { return 0; }
uintptr_t __asan_get_report_pc(void) { return 0; }
uintptr_t __asan_get_report_sp(void) { return 0; }
void __asan_get_shadow_mapping(size_t *scale, size_t *offset) { *scale = 0; *offset = 0; }
uintptr_t __asan_locate_address(void) { return 0; }
uintptr_t __asan_report_present(void) { return 0; }
void sanitizers_address_on_report(const void *p) { (void)p; }
uintptr_t sanitizers_diagnose_memory_error(void) { return 0; }
void sanitizers_report_globals(void) {}
uintptr_t sanitizers_testonly_diagnose_error(void) { return 0; }
uintptr_t sanitizers_testonly_get_shadow_address(void) { return 0; }
