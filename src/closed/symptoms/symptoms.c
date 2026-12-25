/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * libsystem_symptoms, written from the library of macOS 26.7.2: programs report "symptoms", the library keeps them in
 * one queue per kind, filtered as usymptomsd asks, and hands them over when the daemon reads them.
 * The messages are in symptoms.h.  Apple's library also prints its queues when a debug word is set, which nothing sets;
 * that printing is not here.
 */
#include <Block.h>
#include <dispatch/dispatch.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/queue.h>
#include <sys/time.h>
#include "pear_closed.h"
#include "symptoms.h"

#define EXPORT		__attribute__((visibility("default")))
#define MESSAGE_SIZE	0x28a0
#define MAX_ADDITIONAL	20
#define QUALIFIERS_END	10000

typedef void *xpc_connection_t;
extern xpc_connection_t xpc_connection_create_mach_service(const char *, dispatch_queue_t, uint64_t);
extern void xpc_connection_set_target_queue(xpc_connection_t, dispatch_queue_t);
extern void xpc_connection_set_event_handler(xpc_connection_t, void (^)(xpc_object_t));
extern void xpc_connection_resume(xpc_connection_t);
extern void xpc_connection_cancel(xpc_connection_t);
extern void xpc_connection_send_message(xpc_connection_t, xpc_object_t);
extern void xpc_connection_send_message_with_reply(xpc_connection_t, xpc_object_t, dispatch_queue_t,
    void (^)(xpc_object_t));
extern void xpc_dictionary_set_uuid(xpc_object_t, const char *, const unsigned char *);
extern const struct _xpc_type_s _xpc_type_array, _xpc_type_error, _xpc_type_connection;
extern const struct _xpc_dictionary_s _xpc_error_connection_interrupted, _xpc_error_connection_invalid,
    _xpc_error_termination_imminent;
extern bool _dispatch_is_multithreaded(void);
extern bool _dispatch_is_fork_of_multithreaded_parent(void);

struct qualifier {
	struct qualifier *next;
	struct tlv header;		/* from here on: as sent */
	uint32_t key, size;
	uint8_t data[];
};

struct reporter;

struct symptom {
	STAILQ_ENTRY(symptom) link;
	struct sym_body body;
	struct qualifier *more;
	struct reporter *reporter;
};
STAILQ_HEAD(symptom_list, symptom);

/* the queue of one kind of symptom */
struct kind {
	SLIST_ENTRY(kind) link;
	TAILQ_ENTRY(kind) waiting_link;
	uint32_t ident;
	bool waiting;
	struct sym_filter filter;
	size_t count;
	struct symptom_list symptoms;
};

struct reporter {
	STAILQ_ENTRY(reporter) link;
	uint32_t id;
	int version;			/* 1: the daemon is told and reads; 2: symptoms are pushed and acknowledged */
	char *name;
	size_t name_length;
	SLIST_HEAD(, kind) kinds;
	TAILQ_HEAD(, kind) waiting;	/* kinds that wait for the daemon */
	size_t waiting_count, total;
	struct sym_filter filter;	/* for kinds the daemon said nothing about */
	uint32_t generation;		/* of the filters: a kind's own filter counts only when it is current */
	uint32_t serial;
	bool await_ack, connected, alerted, disabled, connecting, multithreaded;
	dispatch_queue_t queue;
	xpc_connection_t connection;
	time_t connect_time, drop_time;
	uint64_t failures, delay, jitter;
	unsigned seed, invalid;
};

static STAILQ_HEAD(, reporter) reporters = STAILQ_HEAD_INITIALIZER(reporters);

static void handle_symptom(struct reporter *, struct kind *, struct symptom *);
static void connect_reporter(struct reporter *);
static void ensure_alert(struct reporter *);

/* --- symptoms --- */

static void
free_symptom(struct symptom *s)
{
	struct qualifier *q;
	while ((q = s->more) != NULL) {
		s->more = q->next;
		free(q);
	}
	free(s);
}

EXPORT struct symptom *
symptom_new(struct reporter *r, uint32_t ident)
{
	static int seqno = 1;
	if (r == NULL || ident >= 0x100000) return NULL;
	struct symptom *s = calloc(1, sizeof(*s));
	if (s == NULL) return NULL;
	s->body.version = 1;
	s->body.seqno = __sync_fetch_and_add(&seqno, 1);
	struct timeval tv;
	gettimeofday(&tv, NULL);
	s->body.seconds = (uint32_t)tv.tv_sec;
	s->body.nanoseconds = tv.tv_usec * 1000;
	s->body.ident = r->id << 20 | ident;
	s->reporter = r;
	return s;
}

EXPORT int
symptom_set_qualifier(struct symptom *s, uint64_t value, uint32_t index)
{
	if (s == NULL || index >= 8) return -1;
	s->body.qualifier[index] = value;
	s->body.qualifiers_set |= 1u << index;
	return 0;
}

EXPORT int
symptom_set_additional_qualifier(struct symptom *s, uint32_t key, size_t size, const void *data)
{
	if (s == NULL) return -1;
	size_t padded = (size + 3) & ~(size_t)3, used = 0;
	unsigned count = 0;
	for (struct qualifier *q = s->more; q != NULL; q = q->next) {
		used += q->header.length + 4;
		if (!(q->key & 0x40000000)) count++;
	}
	if (used + padded + 8 > QUALIFIERS_END || count >= MAX_ADDITIONAL) return -1;
	struct qualifier *q = calloc(1, sizeof(*q) + size + 3);
	if (q == NULL) return -1;
	q->header.type = TLV_QUALIFIER;
	q->header.length = padded + 8;
	q->key = key;
	q->size = (uint32_t)size;
	if (data != NULL && size != 0) memcpy(q->data, data, size);
	q->next = s->more;
	s->more = q;
	s->body.qualifiers_set |= 0x40000000;
	return 0;
}

/* --- the messages --- */

static uint8_t *
put(uint8_t *p, uint16_t type, const void *value, uint16_t length)
{
	struct tlv h = { type, length };
	memcpy(p, &h, sizeof(h));
	if (length != 0) memcpy(p + sizeof(h), value, length);
	return p + sizeof(h) + length;
}

/* writes the envelope's header and hands the message to the connection */
static void
send_message(struct reporter *r, uint8_t *message, uint8_t *end)
{
	struct tlv h = { TLV_ENVELOPE, (uint16_t)(end - message - sizeof(struct tlv)) };
	memcpy(message, &h, sizeof(h));
	xpc_object_t dictionary = xpc_dictionary_create(NULL, NULL, 0);
	if (dictionary == NULL) return;
	xpc_dictionary_set_data(dictionary, "payload", message, end - message);
	if (r->multithreaded) xpc_connection_send_message(r->connection, dictionary);
	xpc_release(dictionary);
}

/* the symptom's record at p; p unchanged when it does not fit into *space */
static uint8_t *
put_symptom(struct symptom *s, uint8_t *p, size_t *space)
{
	size_t need = sizeof(struct tlv) + sizeof(struct sym_body);
	for (struct qualifier *q = s->more; q != NULL; q = q->next) need += q->header.length + 4;
	if (need > *space) return p;
	p = put(p, TLV_SYMPTOM, &s->body, sizeof(s->body));
	for (struct qualifier *q = s->more; q != NULL; q = q->next) {
		memcpy(p, &q->header, q->header.length + 4);
		p += q->header.length + 4;
	}
	*space -= need;
	return p;
}

static void
fill_name(char *to, const char *name)
{
	strncpy(to, name, 31);
	to[31] = 0;
}

static uint8_t *
put_sender(struct reporter *r, uint8_t *p)
{
	struct sym_sender sender = { .version = r->version, .id = r->id };
	fill_name(sender.name, r->name);
	return put(p, TLV_SENDER, &sender, sizeof(sender));
}

static uint8_t *
put_status(struct reporter *r, uint8_t *p, uint32_t request, uint8_t flags)
{
	struct sym_status status = { .version = 3, .id = r->id, .flags = flags, .request = request,
	    .waiting_kinds = (uint32_t)r->waiting_count, .waiting = (uint32_t)r->total };
	if (r->waiting_count != 0) status.flags |= 2;
	r->alerted = r->waiting_count != 0;
	fill_name(status.name, r->name);
	return put(p, TLV_STATUS, &status, sizeof(status));
}

/* --- the queues --- */

static void
queue_kind(struct reporter *r, struct kind *k)
{
	if (k->waiting) return;
	k->waiting = true;
	TAILQ_INSERT_TAIL(&r->waiting, k, waiting_link);
	r->waiting_count++;
}

static void
dequeue_kind(struct reporter *r, struct kind *k)
{
	TAILQ_REMOVE(&r->waiting, k, waiting_link);
	k->waiting = false;
	r->waiting_count--;
}

/* moves the waiting symptoms that fit into the message; the kinds with symptoms left go on waiting */
static uint8_t *
read_symptoms(struct reporter *r, uint8_t *p, size_t space)
{
	TAILQ_HEAD(, kind) left = TAILQ_HEAD_INITIALIZER(left);
	struct kind *k;
	while ((k = TAILQ_FIRST(&r->waiting)) != NULL) {
		dequeue_kind(r, k);
		struct symptom *s;
		while ((s = STAILQ_FIRST(&k->symptoms)) != NULL) {
			uint8_t *end = put_symptom(s, p, &space);
			if (end == p) break;
			p = end;
			STAILQ_REMOVE_HEAD(&k->symptoms, link);
			k->count--;
			r->total--;
			free_symptom(s);
		}
		if (k->count != 0) TAILQ_INSERT_TAIL(&left, k, waiting_link);
	}
	while ((k = TAILQ_FIRST(&left)) != NULL) {
		TAILQ_REMOVE(&left, k, waiting_link);
		queue_kind(r, k);
	}
	return p;
}

/* version 2: push what waits, then wait for the acknowledgement */
static void
send_current(struct reporter *r)
{
	r->serial += 1 + (r->serial == UINT32_MAX);
	uint8_t *message = malloc(MESSAGE_SIZE);
	if (message == NULL) return;
	uint8_t *p = put_sender(r, message + sizeof(struct tlv));
	p = read_symptoms(r, p, 0x2868);
	p = put(p, TLV_ACK_REQUEST, &r->serial, sizeof(r->serial));
	send_message(r, message, p);
	r->await_ack = true;
	free(message);
}

/* --- the connection --- */

static void
ensure_connect(struct reporter *r)
{
	r->connecting = true;
	struct timeval now;
	gettimeofday(&now, NULL);
	uint64_t since = now.tv_sec < r->connect_time ? 0 : now.tv_sec - r->connect_time;
	if (since <= 600) {
		/* the connection did not last: wait longer each time, at most ten minutes */
		if (r->delay >> 12 < 0x8bb2c97) {
			r->delay *= 2;
			r->jitter *= 2;
		}
		if (r->delay > 600 * NSEC_PER_SEC) r->delay = 600 * NSEC_PER_SEC;
		if (r->jitter > 3 * NSEC_PER_SEC) r->jitter = 3 * NSEC_PER_SEC;
	} else {
		r->delay = r->jitter = 100 * NSEC_PER_MSEC;
	}
	uint64_t wait = r->delay + (uint64_t)(int64_t)rand_r(&r->seed) % r->jitter;
	uint64_t passed = (uint64_t)(now.tv_sec - r->drop_time) * NSEC_PER_SEC;
	if (wait > passed)
		dispatch_after(dispatch_time(DISPATCH_TIME_NOW, wait - passed), r->queue, ^{ connect_reporter(r); });
	else
		connect_reporter(r);
}

static void
reevaluate(struct reporter *r)
{
	struct kind *k;
	SLIST_FOREACH(k, &r->kinds, link) {
		struct symptom_list was = STAILQ_HEAD_INITIALIZER(was);
		if (k->waiting) dequeue_kind(r, k);
		STAILQ_CONCAT(&was, &k->symptoms);
		k->count = 0;
		struct symptom *s;
		while ((s = STAILQ_FIRST(&was)) != NULL) {
			STAILQ_REMOVE_HEAD(&was, link);
			r->total--;
			handle_symptom(r, k, s);
		}
	}
}

static void
transport_dropped(struct reporter *r)
{
	struct timeval now;
	gettimeofday(&now, NULL);
	r->drop_time = now.tv_sec;
	r->generation++;
	reevaluate(r);
	if (r->waiting_count != 0 && !r->connecting) ensure_connect(r);
}

static struct kind *
get_kind(struct reporter *r, uint32_t ident)
{
	struct kind *k;
	SLIST_FOREACH(k, &r->kinds, link)
		if (k->ident == ident) return k;
	if ((k = calloc(1, sizeof(*k))) == NULL) return NULL;
	k->ident = ident;
	STAILQ_INIT(&k->symptoms);
	SLIST_INSERT_HEAD(&r->kinds, k, link);
	return k;
}

static void
answer_read(struct reporter *r, uint32_t request)
{
	uint8_t *message = malloc(MESSAGE_SIZE);
	if (message == NULL) return;
	uint8_t *symptoms = message + sizeof(struct tlv) + sizeof(struct tlv) + sizeof(struct sym_status);
	uint8_t *end = read_symptoms(r, symptoms, 0x2864);
	put_status(r, message + sizeof(struct tlv), request, 1);
	end = put(end, 0, NULL, 0);
	send_message(r, message, end);
	free(message);
}

static void
incoming(struct reporter *r, const uint8_t *p, size_t size)
{
	while (size >= sizeof(struct tlv)) {
		struct tlv h;
		memcpy(&h, p, sizeof(h));
		if (h.type == TLV_ENVELOPE) {
			p += sizeof(h);
			size -= sizeof(h);
			continue;
		}
		if (h.type == TLV_READ) {
			uint32_t request;
			if (size < 16 || h.length != 12) return;
			memcpy(&request, p + 12, sizeof(request));
			answer_read(r, request);
		} else if (h.type == TLV_FILTER) {
			if (size < 20 || h.length < 16 || (h.length & 15) != 0 || size < sizeof(h) + h.length) return;
			r->generation++;
			for (unsigned i = 0; i < h.length / 16u; i++) {
				struct sym_filter_entry e;
				memcpy(&e, p + sizeof(h) + i * sizeof(e), sizeof(e));
				struct sym_filter *f = &r->filter;
				if (e.ident != 0) {
					struct kind *k = get_kind(r, e.ident);
					if (k == NULL) continue;
					f = &k->filter;
				}
				*f = (struct sym_filter){ e.max_age, e.alert_at, e.limit, r->generation };
			}
			reevaluate(r);
		} else if (h.type == TLV_ACK) {
			uint32_t serial;
			if (size < 8 || h.length != 4) return;
			memcpy(&serial, p + sizeof(h), sizeof(serial));
			if (serial == r->serial) {
				r->await_ack = false;
				if (r->waiting_count != 0) send_current(r);
			}
			return;
		} else {
			return;
		}
		if (size < sizeof(h) + h.length) return;
		size -= sizeof(h) + h.length;
		p += sizeof(h) + h.length;
	}
}

static void
handle_event(struct reporter *r, xpc_object_t event)
{
	if (xpc_get_type(event) == &_xpc_type_dictionary) {
		r->failures = 0;
		size_t size = 0;
		const void *data = xpc_dictionary_get_data(event, "payload", &size);
		if (data != NULL) incoming(r, data, size);
		return;
	}
	if (xpc_get_type(event) != &_xpc_type_error) return;
	if (event == (xpc_object_t)&_xpc_error_connection_interrupted) {
		r->connected = false;
		transport_dropped(r);
	} else if (event == (xpc_object_t)&_xpc_error_connection_invalid) {
		if (r->connection != NULL) xpc_release(r->connection);
		r->connection = NULL;
		r->connected = false;
		if (++r->invalid < 2) {
			connect_reporter(r);		/* once more, at once */
			return;
		}
		r->invalid = 0;
		if (++r->failures < 4) {
			if (r->delay >> 11 < 0x1bf08eb) r->delay = 60 * NSEC_PER_SEC;
			transport_dropped(r);
		} else {
			r->disabled = true;
		}
	}
}

static void
connect_reporter(struct reporter *r)
{
	if (r->connection == NULL) {
		r->connection = xpc_connection_create_mach_service(SYMPTOMS_SERVICE, r->queue, 2);
		if (r->connection == NULL) {
			r->connecting = false;
			ensure_connect(r);
			return;
		}
		struct timeval now;
		gettimeofday(&now, NULL);
		r->connect_time = now.tv_sec;
		xpc_connection_set_target_queue(r->connection, r->queue);
		xpc_connection_set_event_handler(r->connection, ^(xpc_object_t event) { handle_event(r, event); });
		xpc_connection_resume(r->connection);
	}
	r->connected = true;
	r->alerted = false;
	r->connecting = false;
	if (r->waiting_count != 0) ensure_alert(r);
}

/* symptoms wait: tell the daemon (version 1) or send them (version 2) */
static void
ensure_alert(struct reporter *r)
{
	if (!r->connected) {
		if (!r->connecting) ensure_connect(r);
		return;
	}
	if (r->version == 2) {
		if (!r->await_ack) send_current(r);
	} else if (r->version == 1 && !r->alerted) {
		uint8_t message[sizeof(struct tlv) * 3 + sizeof(struct sym_status)];
		uint8_t *end = put_status(r, message + sizeof(struct tlv), 0, 2);
		end = put(end, 0, NULL, 0);
		send_message(r, message, end);
		r->alerted = true;
	}
}

/* --- reporting --- */

static void
send_at_once(struct reporter *r, struct symptom *s)
{
	uint8_t *message = malloc(MESSAGE_SIZE);
	if (message == NULL) return;
	size_t space = 0x286c;
	uint8_t *p = put_sender(r, message + sizeof(struct tlv));
	p = put_symptom(s, p, &space);
	p = put(p, 0, NULL, 0);
	if (!r->connected) connect_reporter(r);
	if (r->connected) send_message(r, message, p);
	free(message);
}

static void
handle_symptom(struct reporter *r, struct kind *k, struct symptom *s)
{
	const struct sym_filter *f = k->filter.generation == r->generation ? &k->filter : &r->filter;
	bool drop = false, alert = false;
	if (f->limit == 0) {
		drop = true;
	} else if (f->max_age != 0) {
		struct timeval now;
		gettimeofday(&now, NULL);
		struct symptom *old;
		while ((old = STAILQ_FIRST(&k->symptoms)) != NULL &&
		    (long)f->max_age < (long)(now.tv_sec - (uint64_t)old->body.seconds)) {
			STAILQ_REMOVE_HEAD(&k->symptoms, link);
			k->count--;
			r->total--;
			free_symptom(old);
		}
		if ((long)f->max_age < (long)(now.tv_sec - (uint64_t)s->body.seconds)) drop = true;
	}
	if (!drop) {
		if (k->count >= f->limit) {
			struct symptom *old = STAILQ_FIRST(&k->symptoms);
			STAILQ_REMOVE_HEAD(&k->symptoms, link);
			k->count--;
			r->total--;
			free_symptom(old);
		}
		if (s->body.mode == 4) {
			send_at_once(r, s);
			free_symptom(s);
			return;
		}
		STAILQ_INSERT_TAIL(&k->symptoms, s, link);
		k->count++;
		r->total++;
		alert = k->count >= f->alert_at;
	}
	if (alert) {
		queue_kind(r, k);
		ensure_alert(r);
	}
	if (drop) free_symptom(s);
}

static void
post(void *context)
{
	struct symptom *s = context;
	struct reporter *r = s->reporter;
	struct kind *k;
	if (r->disabled || !r->multithreaded || (k = get_kind(r, s->body.ident)) == NULL) {
		free_symptom(s);
		return;
	}
	handle_symptom(r, k, s);
}

static int
send_symptom(struct symptom *s)
{
	static bool multithreaded;
	struct reporter *r = s->reporter;
	if (!multithreaded && !_dispatch_is_fork_of_multithreaded_parent() && !_dispatch_is_multithreaded()) {
		r->multithreaded = false;
		free_symptom(s);
		return 0;
	}
	multithreaded = true;
	r->multithreaded = true;
	dispatch_async_f(r->queue, s, post);
	return 0;
}

EXPORT int
symptom_send(struct symptom *s)
{
	return s == NULL ? -1 : send_symptom(s);
}

EXPORT int
symptom_send_immediate(struct symptom *s)
{
	if (s == NULL) return -1;
	s->body.mode = 4;
	return send_symptom(s);
}

/* --- reporters --- */

static struct reporter *
find_reporter(uint32_t id, const char *name, size_t length)
{
	struct reporter *r;
	STAILQ_FOREACH(r, &reporters, link)
		if (r->id == id && r->name_length == length && strncmp(r->name, name, length) == 0) return r;
	return NULL;
}

static void
create_reporter(uint32_t id, const char *name, size_t length)
{
	struct reporter *r = calloc(1, sizeof(*r));
	if (r == NULL) return;
	char *label = NULL;
	if ((r->name = strndup(name, length)) != NULL && asprintf(&label, "%s symptoms", r->name) > 0)
		r->queue = dispatch_queue_create(label, NULL);
	free(label);
	if (r->queue == NULL) {
		free(r->name);
		free(r);
		return;
	}
	r->id = id;
	r->name_length = length;
	r->version = 1;
	SLIST_INIT(&r->kinds);
	TAILQ_INIT(&r->waiting);
	r->delay = r->jitter = 100 * NSEC_PER_MSEC;
	r->filter = (struct sym_filter){ .max_age = 0, .alert_at = 1, .limit = 20, .generation = 1 };
	r->generation = 1;
	struct timeval tv;
	gettimeofday(&tv, NULL);
	r->seed = (unsigned)tv.tv_usec ^ (unsigned)tv.tv_sec;
	STAILQ_INSERT_HEAD(&reporters, r, link);
}

EXPORT struct reporter *
symptom_framework_init(uint32_t id, const char *name)
{
	static dispatch_once_t once;
	static dispatch_queue_t creation;
	size_t length = strlen(name);
	if (id > 0xff || length > 0x400) return NULL;
	struct reporter *r = find_reporter(id, name, length);
	if (r != NULL) return r;
	dispatch_once(&once, ^{ creation = dispatch_queue_create("symptom_init_queue", NULL); });
	dispatch_sync(creation, ^{
		if (find_reporter(id, name, length) == NULL) create_reporter(id, name, length);
	});
	return find_reporter(id, name, length);
}

EXPORT void
symptom_framework_set_version(struct reporter *r, int version)
{
	if (r != NULL && (version == 1 || version == 2)) r->version = version;
}
