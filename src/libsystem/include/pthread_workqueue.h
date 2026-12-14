/* SPDX-License-Identifier: BSD-2-Clause: the one call Libc abort() makes; our libpthread has no workqueue kill */
int __pthread_workqueue_setkill(int);
