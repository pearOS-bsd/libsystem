/* SPDX-License-Identifier: BSD-2-Clause: the part of libdispatch/libxpc's private <os/transaction_private.h> that libdarwin uses. */
#pragma once
#include <os/object.h>
typedef void *os_transaction_t;
os_transaction_t os_transaction_create(const char *description);
