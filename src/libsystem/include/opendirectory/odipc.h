/*
 * SPDX-License-Identifier: BSD-2-Clause
 * The names and keys of the XPC pipe between Libinfo and opendirectoryd, written for pearOS from the wire as observed on macOS 26.7.2
 * (research/docs/OPENDIRECTORY-DISTNOTED-WIRE.md; pearOS's own opendirectoryd, d/darwin/opendirectoryd, serves exactly these).  No Apple header is used.
 * The two *Debug names are what Libinfo uses when its debug switch is on; they are not observed.
 */
#pragma once
#define kODMachLibinfoPortName "com.apple.system.opendirectoryd.libinfo"
#define kODMachLibinfoPortNameDebug "com.apple.system.opendirectoryd.libinfo.debug"
#define kODMachMembershipPortName "com.apple.system.opendirectoryd.membership"
#define kODMachMembershipPortNameDebug "com.apple.system.opendirectoryd.membership.debug"
#define OD_RPC_NAME "rpc_name"
#define OD_RPC_VERSION "rpc_version"
#define OD_RPC_RESULT "result"
#define OD_RPC_ERROR "error"
