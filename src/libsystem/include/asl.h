/* SPDX-License-Identifier: BSD-2-Clause: the one call of Apple's <asl.h> that Libinfo makes (libsystem_asl is not built) */
#ifndef PEAR_ASL_H
#define PEAR_ASL_H
typedef struct __asl_object_s *aslclient, *aslmsg;
#define ASL_LEVEL_ERR 3
#define ASL_LEVEL_NOTICE 5
#define ASL_LEVEL_DEBUG 7
#define ASL_TYPE_MSG 0
extern aslmsg asl_new(unsigned int);
extern int asl_set(aslmsg, const char *, const char *);
extern void asl_free(aslmsg);
extern int asl_log(aslclient, aslmsg, int, const char *, ...);
#endif
