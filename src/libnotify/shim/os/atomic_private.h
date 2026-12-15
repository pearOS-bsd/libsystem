/* pearOS shim (BSD-2-Clause) for <os/atomic_private.h>: the os_atomic_* macros of libplatform, written with the compiler's
 * __atomic builtins.  Semantics as used by Libnotify: load/store/xchg/or/inc/dec with an ordering name (relaxed, acquire,
 * release); inc, dec and or return the NEW value, xchg the old one. */
#ifndef PEAR_OS_ATOMIC_PRIVATE_H
#define PEAR_OS_ATOMIC_PRIVATE_H
#define _OA_relaxed __ATOMIC_RELAXED
#define _OA_acquire __ATOMIC_ACQUIRE
#define _OA_release __ATOMIC_RELEASE
#define _OA_acq_rel __ATOMIC_ACQ_REL
#define _OA_seq_cst __ATOMIC_SEQ_CST
#define os_atomic_load(p, m)       __atomic_load_n((p), _OA_##m)
#define os_atomic_store(p, v, m)   __atomic_store_n((p), (v), _OA_##m)
#define os_atomic_xchg(p, v, m)    __atomic_exchange_n((p), (v), _OA_##m)
#define os_atomic_or(p, v, m)      __atomic_or_fetch((p), (v), _OA_##m)
#define os_atomic_inc(p, m)        __atomic_add_fetch((p), 1, _OA_##m)
#define os_atomic_dec(p, m)        __atomic_sub_fetch((p), 1, _OA_##m)
#define os_atomic_thread_fence(m)  __atomic_thread_fence(_OA_##m)
#endif
