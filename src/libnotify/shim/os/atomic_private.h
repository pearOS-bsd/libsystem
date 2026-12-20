/* pearOS shim (BSD-2-Clause) for <os/atomic_private.h>: the os_atomic_* macros of libplatform, written with C11
 * <stdatomic.h> (the fields Libnotify uses are _Atomic).  Semantics as used by Libnotify: load/store/xchg/or/inc/dec with
 * an ordering name (relaxed, acquire, release); inc, dec and or return the NEW value, xchg the old one. */
#ifndef PEAR_OS_ATOMIC_PRIVATE_H
#define PEAR_OS_ATOMIC_PRIVATE_H
#include <stdatomic.h>
#define _OA_relaxed memory_order_relaxed
#define _OA_acquire memory_order_acquire
#define _OA_release memory_order_release
#define _OA_acq_rel memory_order_acq_rel
#define _OA_seq_cst memory_order_seq_cst
#define os_atomic_load(p, m)       atomic_load_explicit((p), _OA_##m)
#define os_atomic_store(p, v, m)   atomic_store_explicit((p), (v), _OA_##m)
#define os_atomic_xchg(p, v, m)    atomic_exchange_explicit((p), (v), _OA_##m)
#define os_atomic_or(p, v, m)      (atomic_fetch_or_explicit((p), (v), _OA_##m) | (v))
#define os_atomic_inc(p, m)        (atomic_fetch_add_explicit((p), 1, _OA_##m) + 1)
#define os_atomic_dec(p, m)        (atomic_fetch_sub_explicit((p), 1, _OA_##m) - 1)
#define os_atomic_thread_fence(m)  atomic_thread_fence(_OA_##m)
#endif
