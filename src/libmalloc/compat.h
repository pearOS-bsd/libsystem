/* SPDX-License-Identifier: BSD-2-Clause: constants of xnu's private <sys/event_private.h> and dyld's private version macro that libmalloc's sources use; the values are those of the open sources of xnu and dyld */
#define NOTE_MEMORYSTATUS_PRESSURE_NORMAL 0x00000001
#define NOTE_MEMORYSTATUS_PRESSURE_WARN 0x00000002
#define NOTE_MEMORYSTATUS_PRESSURE_CRITICAL 0x00000004
#define NOTE_MEMORYSTATUS_LOW_SWAP 0x00000008
#define NOTE_MEMORYSTATUS_PROC_LIMIT_WARN 0x00000010
#define NOTE_MEMORYSTATUS_PROC_LIMIT_CRITICAL 0x00000020
#define NOTE_MEMORYSTATUS_MSL_STATUS 0xf0000000
#define dyld_platform_version_macOS_13_0 ((dyld_build_version_t){0xffffffff, 0x000D0000})
