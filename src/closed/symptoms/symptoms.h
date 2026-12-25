/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * The messages between libsystem_symptoms and usymptomsd, as macOS 26.7.2 sends them.
 *
 * XPC dictionary { "payload": data } on the mach service com.apple.usymptomsd.  The data is one envelope of nested
 * type-length-value records, little endian; a record is { uint16 type, uint16 length of what follows }.
 *   envelope (1)          holds the records below
 *   symptom (2, 0x58)     struct sym_body, then one record per additional qualifier (8: key, size, bytes)
 *   sender (3, 0x24)      struct sym_sender
 *   status (7, 0x30)      struct sym_status
 *   read (11, 0xc)        daemon: give me the status and the queued symptoms; the third word is its request number
 *   filter (12, 16 * n)   daemon: n of struct sym_filter_entry
 *   ack request (40, 4)   client: serial number of a message with symptoms
 *   ack (41, 4)           daemon: that serial number arrived
 * A message without an ack request ends with an empty record (four zero bytes).
 */
#ifndef PEAR_SYMPTOMS_H
#define PEAR_SYMPTOMS_H

#include <stdint.h>

#define SYMPTOMS_SERVICE	"com.apple.usymptomsd"
#define SYMPTOMS_MANAGED	"com.apple.symptoms.symptomsd.managed_events"

enum { TLV_ENVELOPE = 1, TLV_SYMPTOM = 2, TLV_SENDER = 3, TLV_STATUS = 7, TLV_QUALIFIER = 8, TLV_READ = 11,
    TLV_FILTER = 12, TLV_ACK_REQUEST = 40, TLV_ACK = 41 };

struct tlv { uint16_t type, length; };

struct sym_sender {
	uint8_t version, id;
	uint16_t pad;
	char name[32];
};

struct sym_status {
	uint8_t version;		/* 3 */
	uint8_t id;
	uint8_t flags;			/* 1: answers a read; 2: symptoms are waiting */
	uint8_t pad;
	uint32_t request;
	uint32_t waiting_kinds;
	uint32_t waiting;
	char name[32];
};

struct sym_body {
	uint8_t version;		/* 1 */
	uint8_t mode;			/* 4: send at once */
	uint16_t pad;
	uint32_t qualifiers_set;	/* bit n: qualifier[n]; bit 30: additional qualifiers follow */
	uint32_t seconds, nanoseconds;
	uint32_t ident;			/* reporter id << 20 | symptom */
	uint32_t seqno;
	uint64_t qualifier[8];
};

struct sym_filter {
	uint32_t max_age;		/* seconds; 0: symptoms do not expire */
	uint32_t alert_at;		/* queued symptoms of one kind that make an alert */
	uint32_t limit;			/* queued symptoms of one kind; 0: drop all */
	uint32_t generation;
};

struct sym_filter_entry {
	uint32_t unused;
	uint32_t ident;			/* 0: the reporter's default */
	uint16_t alert_at, limit;
	uint32_t max_age;
};

_Static_assert(sizeof(struct sym_sender) == 0x24 && sizeof(struct sym_status) == 0x30 &&
    sizeof(struct sym_body) == 0x58 && sizeof(struct sym_filter_entry) == 16, "wire layout");

#endif
