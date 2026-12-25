/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * The client side of nesessionmanager.  A handle (ne_session_t) is one user of a session; users of the same
 * configuration and type share one session, with one connection to the daemon.  All of it runs on one serial queue.
 */
#include <sys/queue.h>
#include <Block.h>
#include <notify.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <uuid/uuid.h>
#include "ne.h"

#define MANAGER		"com.apple.nesessionmanager"
#define MANAGER_DIVERT	"com.apple.nesessionmanager.flow-divert-token"

/* the states, those of NEVPNStatus */
enum { INVALID, DISCONNECTED, CONNECTING, CONNECTED, REASSERTING, DISCONNECTING };
/* what a handler is told */
enum { STATUS_CHANGED = 1, CANCELLED = 2, CONFIGURATION_CHANGED = 3 };

struct ne_session {
	uuid_t id;
	int type;
	LIST_HEAD(, ne_client) clients;
	int status;
	xpc_connection_t connection;
	LIST_ENTRY(ne_session) link;
	bool cancelled;
};

struct ne_client {
	struct ne_session *session;
	LIST_ENTRY(ne_client) link;
	void (^handler)(int, void *);
	dispatch_queue_t queue;
	int references;
};

static LIST_HEAD(, ne_session) sessions = LIST_HEAD_INITIALIZER(sessions);

extern unsigned int bootstrap_port;
extern unsigned int audit_session_self(void);
extern int sandbox_check(pid_t, const char *, int, ...);

static void fetch_status(struct ne_session *, ne_session_t, dispatch_queue_t, void (^)(int));

static bool
listed(struct ne_session *s)
{
	struct ne_session *i;

	LIST_FOREACH(i, &sessions, link)
		if (i == s)
			return true;
	return false;
}

static void
drop_session(struct ne_session *s)
{
	LIST_REMOVE(s, link);
	free(s);
}

/* call the handler of a handle on its own queue */
static void
notify_client(ne_session_t c, int event)
{
	if (c->handler == NULL || c->queue == NULL)
		return;
	__sync_add_and_fetch(&c->references, 1);
	dispatch_async(c->queue, ^{
		__block void (^handler)(int, void *) = NULL;
		dispatch_sync(nehelper_queue(), ^{
			if (c->handler != NULL)
				handler = Block_copy(c->handler);
		});
		if (handler != NULL) {
			handler(event, NULL);
			Block_release(handler);
		}
		ne_session_release(c);
	});
}

static void
notify_all(struct ne_session *s, int event, ne_session_t except)
{
	ne_session_t c;

	LIST_FOREACH(c, &s->clients, link)
		if (c != except)
			notify_client(c, event);
}

static void
set_status(struct ne_session *s, int status)
{
	if (s->status != status) {
		s->status = status;
		notify_all(s, STATUS_CHANGED, NULL);
	}
}

/* the process of nesessionmanager, 0 when it is not running; a new one is asked for every status */
static uint64_t
manager_pid(void)
{
	static int token = -1;
	static uint64_t pid;

	if (token < 0) {
		if (notify_register_dispatch(MANAGER, &token, nehelper_queue(), ^(int t) {
			if (notify_get_state(t, &pid) != 0)
				pid = 0;
			else if (pid != 0) {
				struct ne_session *s;
				LIST_FOREACH(s, &sessions, link)
					fetch_status(s, NULL, NULL, NULL);
			}
		}) == 0 && notify_get_state(token, &pid) != 0)
			pid = 0;
	}
	return pid;
}

/* a sandboxed program may only be allowed the second name */
static const char *
manager_name(void)
{
	pid_t pid = getpid();

	if (sandbox_check(pid, "mach-lookup", 2, MANAGER) != 0 && sandbox_check(pid, "mach-lookup", 2, MANAGER_DIVERT) == 0)
		return MANAGER_DIVERT;
	return MANAGER;
}

static void
event(struct ne_session *s, xpc_object_t e)
{
	if (!listed(s) || e == NULL)
		return;
	if (xpc_get_type(e) == XPC_TYPE_ERROR) {
		if (s->connection != NULL) {
			xpc_connection_cancel(s->connection);
			xpc_release(s->connection);
			s->connection = NULL;
		}
		if (LIST_EMPTY(&s->clients))
			drop_session(s);
		else
			set_status(s, DISCONNECTED);
		return;
	}
	if (xpc_get_type(e) != XPC_TYPE_DICTIONARY)
		return;
	switch (xpc_dictionary_get_int64(e, "SessionNotificationType")) {
	case 1:
		fetch_status(s, NULL, NULL, NULL);
		break;
	case 2:
		notify_all(s, STATUS_CHANGED, NULL);
		break;
	case 3:
		notify_all(s, CONFIGURATION_CHANGED, NULL);
		break;
	}
}

/* the connection of a session, made and introduced at first use */
static xpc_connection_t
connection_of(struct ne_session *s)
{
	if (s == NULL || !listed(s) || s->cancelled)
		return NULL;
	if (s->connection == NULL) {
		xpc_object_t hello = xpc_dictionary_create(NULL, NULL, 0);
		s->connection = xpc_connection_create_mach_service(manager_name(), nehelper_queue(),
		    XPC_CONNECTION_MACH_SERVICE_PRIVILEGED);
		xpc_connection_set_event_handler(s->connection, ^(xpc_object_t e) {
			event(s, e);
		});
		xpc_connection_resume(s->connection);
		xpc_dictionary_set_int64(hello, "SessionClientType", 1);
		xpc_dictionary_set_uuid(hello, "SessionIdentifier", s->id);
		xpc_dictionary_set_int64(hello, "SessionConfigType", s->type);
		xpc_connection_send_message(s->connection, hello);
		xpc_release(hello);
	}
	return s->connection;
}

static xpc_object_t
command(int64_t number)
{
	xpc_object_t m = xpc_dictionary_create(NULL, NULL, 0);

	xpc_dictionary_set_int64(m, "SessionCommandType", number);
	return m;
}

static void
send_command(xpc_connection_t c, xpc_object_t m)
{
	xpc_connection_send_message(c, m);
	xpc_release(m);
}

/* ---- handles ---- */

ne_session_t
ne_session_create(const uuid_t id, int type)
{
	__block ne_session_t c = NULL;

	dispatch_sync(nehelper_queue(), ^{
		struct ne_session *s;
		LIST_FOREACH(s, &sessions, link)
			if (uuid_compare(id, s->id) == 0 && s->type == type && !s->cancelled)
				break;
		if (s == NULL) {
			s = calloc(1, sizeof(*s));
			if (s == NULL)
				return;
			uuid_copy(s->id, id);
			s->type = type;
			s->status = DISCONNECTED;
			LIST_INSERT_HEAD(&sessions, s, link);
		}
		c = calloc(1, sizeof(*c));
		if (c == NULL)
			return;
		c->session = s;
		c->references = 1;
		LIST_INSERT_HEAD(&s->clients, c, link);
	});
	return c;
}

void
ne_session_retain(ne_session_t c)
{
	__sync_add_and_fetch(&c->references, 1);
}

/* take the handler away; a cancelled one is called a last time */
static void
clear_handler(ne_session_t c, bool cancelled)
{
	void (^handler)(int, void *) = c->handler;
	dispatch_queue_t queue = c->queue;

	c->handler = NULL;
	c->queue = NULL;
	if (queue == NULL)
		return;
	if (handler == NULL) {
		dispatch_release(queue);
		return;
	}
	dispatch_async(queue, ^{
		if (cancelled)
			handler(CANCELLED, NULL);
		Block_release(handler);
		dispatch_release(queue);
	});
}

void
ne_session_release(ne_session_t c)
{
	if (__sync_sub_and_fetch(&c->references, 1) != 0)
		return;
	dispatch_sync(nehelper_queue(), ^{
		struct ne_session *s = c->session;
		LIST_REMOVE(c, link);
		if (LIST_EMPTY(&s->clients)) {
			s->cancelled = true;
			if (s->connection != NULL)
				xpc_connection_cancel(s->connection);	/* freed at its last event */
			else
				drop_session(s);
		}
		c->session = NULL;
		clear_handler(c, false);
		free(c);
	});
}

void
ne_session_cancel(ne_session_t c)
{
	dispatch_sync(nehelper_queue(), ^{
		if (c != NULL)
			clear_handler(c, true);
	});
}

void
ne_session_set_event_handler(ne_session_t c, dispatch_queue_t queue, void (^handler)(int, void *))
{
	dispatch_sync(nehelper_queue(), ^{
		if (c != NULL) {
			clear_handler(c, false);
			c->handler = handler != NULL ? Block_copy(handler) : NULL;
			c->queue = queue;
			if (queue != NULL)
				dispatch_retain(queue);
		}
		if (manager_pid() != 0) {
			struct ne_session *s;
			LIST_FOREACH(s, &sessions, link)
				fetch_status(s, NULL, NULL, NULL);
		}
	});
}

int
ne_session_get_type(ne_session_t c)
{
	__block int type = 0;

	dispatch_sync(nehelper_queue(), ^{
		type = c->session->type;
	});
	return type;
}

void
ne_session_get_configuration_id(ne_session_t c, uuid_t id)
{
	uuid_copy(id, c->session->id);
}

/* ---- the status ---- */

/* ask the daemon; the other handles of the session are told when it changed */
static void
fetch_status(struct ne_session *s, ne_session_t asker, dispatch_queue_t queue, void (^handler)(int))
{
	xpc_connection_t connection = connection_of(s);

	if (connection == NULL) {
		if (handler != NULL && queue != NULL)
			dispatch_async(queue, ^{
				handler(INVALID);
			});
		return;
	}
	xpc_object_t m = command(1);
	int before = s->status;
	void (^copy)(int) = handler != NULL ? Block_copy(handler) : NULL;
	if (queue != NULL)
		dispatch_retain(queue);
	xpc_connection_send_message_with_reply(connection, m, nehelper_queue(), ^(xpc_object_t reply) {
		int status = DISCONNECTED;
		if (reply != NULL && xpc_get_type(reply) == XPC_TYPE_DICTIONARY) {
			status = (int)xpc_dictionary_get_int64(reply, "SessionStatus");
			if (listed(s) && !s->cancelled && status != before && status != s->status) {
				s->status = status;
				notify_all(s, STATUS_CHANGED, asker);
			}
		}
		if (copy != NULL && queue != NULL)
			dispatch_async(queue, ^{
				copy(status);
				Block_release(copy);
				dispatch_release(queue);
			});
	});
	xpc_release(m);
}

void
ne_session_get_status(ne_session_t c, dispatch_queue_t queue, void (^handler)(int))
{
	dispatch_sync(nehelper_queue(), ^{
		dispatch_retain(queue);
		void (^user)(int) = Block_copy(handler);
		__sync_add_and_fetch(&c->references, 1);
		void (^done)(int) = ^(int status) {
			user(status);
			Block_release(user);
			dispatch_release(queue);
			ne_session_release(c);
		};
		struct ne_session *s = c->session;
		bool known = s != NULL && listed(s) && !s->cancelled && s->connection != NULL;
		if (!known && manager_pid() != 0)
			fetch_status(s, c, queue, done);
		else {
			int status = known ? s->status : DISCONNECTED;
			dispatch_async(queue, ^{
				done(status);
			});
		}
	});
}

/* ---- information from the daemon ---- */

/*
 * A request that is answered with a dictionary, given to the handler on its queue (NULL when there is none).
 * The handle lives until then.
 */
static void
ask(ne_session_t c, xpc_object_t m, const char *answer, dispatch_queue_t queue, void (^handler)(xpc_object_t))
{
	xpc_connection_t connection = m != NULL ? connection_of(c->session) : NULL;

	void (^done)(xpc_object_t) = ^(xpc_object_t result) {
		handler(result);
		if (result != NULL)
			xpc_release(result);
		Block_release(handler);
		dispatch_release(queue);
		ne_session_release(c);
	};
	if (connection == NULL) {
		dispatch_async(queue, ^{
			done(NULL);
		});
		return;
	}
	xpc_connection_send_message_with_reply(connection, m, nehelper_queue(), ^(xpc_object_t reply) {
		xpc_object_t result = NULL;
		if (reply != NULL && xpc_get_type(reply) == XPC_TYPE_DICTIONARY) {
			xpc_object_t v = xpc_dictionary_get_value(reply, answer);
			if (v != NULL && (xpc_get_type(v) == XPC_TYPE_DICTIONARY || xpc_get_type(v) == XPC_TYPE_ENDPOINT))
				result = xpc_retain(v);
		}
		dispatch_async(queue, ^{
			done(result);
		});
	});
}

/* force: ask even when the daemon is not running, which starts it */
void
ne_session_get_info_with_parameters(ne_session_t c, int type, xpc_object_t options, bool force,
    dispatch_queue_t queue, void (^handler)(xpc_object_t))
{
	dispatch_retain(queue);
	void (^copy)(xpc_object_t) = Block_copy(handler);
	__sync_add_and_fetch(&c->references, 1);
	dispatch_sync(nehelper_queue(), ^{
		xpc_object_t m = NULL;
		if (manager_pid() != 0 || force) {
			m = command(6);
			xpc_dictionary_set_int64(m, "SessionInfoType", type);
			if (options != NULL)
				xpc_dictionary_set_value(m, "SessionOptions", options);
		}
		ask(c, m, "SessionInfo", queue, copy);
		if (m != NULL)
			xpc_release(m);
	});
}

void
ne_session_get_info2(ne_session_t c, int type, bool force, dispatch_queue_t queue, void (^handler)(xpc_object_t))
{
	ne_session_get_info_with_parameters(c, type, NULL, force, queue, handler);
}

void
ne_session_get_info(ne_session_t c, int type, dispatch_queue_t queue, void (^handler)(xpc_object_t))
{
	ne_session_get_info2(c, type, false, queue, handler);
}

void
ne_session_local_communication_send_info(ne_session_t c, int type, xpc_object_t info, dispatch_queue_t queue,
    void (^handler)(xpc_object_t))
{
	dispatch_retain(queue);
	void (^copy)(xpc_object_t) = Block_copy(handler);
	__sync_add_and_fetch(&c->references, 1);
	dispatch_sync(nehelper_queue(), ^{
		xpc_object_t m = NULL;
		if (manager_pid() != 0) {
			m = command(7);
			xpc_dictionary_set_int64(m, "SessionInfoType", type);
			if (info != NULL)
				xpc_dictionary_set_value(m, "SessionAppPushCallInfo", info);
		}
		ask(c, m, "SessionAppPushSendMessageResult", queue, copy);
		if (m != NULL)
			xpc_release(m);
	});
}

/* the endpoint of the plug-in that runs the session */
void
ne_session_establish_ipc(ne_session_t c, dispatch_queue_t queue, void (^handler)(xpc_object_t))
{
	dispatch_sync(nehelper_queue(), ^{
		void (^copy)(xpc_object_t) = Block_copy(handler);
		dispatch_retain(queue);
		__sync_add_and_fetch(&c->references, 1);
		xpc_object_t m = command(4);
		ask(c, m, "SessionPrimaryPluginEndpoint", queue, copy);
		xpc_release(m);
	});
}

/* wait, a second at most, until what was sent is on its way */
void
ne_session_send_barrier(ne_session_t c)
{
	__block xpc_connection_t connection = NULL;

	dispatch_sync(nehelper_queue(), ^{
		connection = connection_of(c->session);
		if (connection != NULL)
			xpc_retain(connection);
	});
	if (connection == NULL)
		return;
	dispatch_semaphore_t sent = dispatch_semaphore_create(0);
	dispatch_time_t limit = dispatch_time(DISPATCH_TIME_NOW, 1000000000);
	dispatch_retain(sent);
	xpc_connection_send_barrier(connection, ^{
		dispatch_semaphore_signal(sent);
		dispatch_release(sent);
	});
	dispatch_semaphore_wait(sent, limit);
	dispatch_release(sent);
	xpc_release(connection);
}

/* the ports of the audit session the daemon runs the session in */
bool
ne_session_copy_security_session_info(ne_session_t c, unsigned int *bootstrap, unsigned int *audit)
{
	__block xpc_connection_t connection = NULL;
	bool ok = false;

	*bootstrap = 0;
	*audit = 0;
	dispatch_sync(nehelper_queue(), ^{
		connection = connection_of(c->session);
		if (connection != NULL)
			xpc_retain(connection);
	});
	if (connection == NULL)
		return false;
	xpc_object_t m = command(5);
	xpc_object_t reply = xpc_connection_send_message_with_reply_sync(connection, m);
	ok = true;
	if (reply != NULL) {
		if (xpc_get_type(reply) == XPC_TYPE_DICTIONARY) {
			*bootstrap = xpc_dictionary_copy_mach_send(reply, "SessionBootstrapPort");
			*audit = xpc_dictionary_copy_mach_send(reply, "SessionAuditSessionPort");
		} else if (xpc_get_type(reply) == XPC_TYPE_ERROR)
			ok = false;
		xpc_release(reply);
	}
	xpc_release(m);
	xpc_release(connection);
	return ok;
}

/* ---- start, stop ---- */

void
ne_session_start_on_behalf_of(ne_session_t c, xpc_object_t options, unsigned int bootstrap, unsigned int audit,
    uid_t uid, gid_t gid, pid_t pid)
{
	dispatch_sync(nehelper_queue(), ^{
		xpc_connection_t connection = connection_of(c->session);
		if (connection == NULL) {
			set_status(c->session, INVALID);
			return;
		}
		xpc_object_t m = command(2);
		xpc_dictionary_set_mach_send(m, "SessionBootstrapPort", bootstrap);
		xpc_dictionary_set_mach_send(m, "SessionAuditSessionPort", audit);
		xpc_dictionary_set_int64(m, "SessionGroupID", gid);
		xpc_dictionary_set_int64(m, "SessionUserID", uid);
		xpc_dictionary_set_int64(m, "SessionPID", pid);
		if (options != NULL)
			xpc_dictionary_set_value(m, "SessionOptions", options);
		send_command(connection, m);
		set_status(c->session, CONNECTING);
	});
}

void
ne_session_start_with_options(ne_session_t c, xpc_object_t options)
{
	ne_session_start_on_behalf_of(c, options, bootstrap_port, audit_session_self(), geteuid(), getegid(),
	    getpid());
}

void
ne_session_start(ne_session_t c)
{
	ne_session_start_with_options(c, NULL);
}

void
ne_session_stop(ne_session_t c)
{
	dispatch_sync(nehelper_queue(), ^{
		if (manager_pid() == 0)
			return;
		xpc_connection_t connection = connection_of(c->session);
		if (connection == NULL) {
			set_status(c->session, INVALID);
			return;
		}
		xpc_object_t m = command(3);
		xpc_dictionary_set_int64(m, "SessionStopReason", 1);
		send_command(connection, m);
		set_status(c->session, DISCONNECTING);
	});
}

static void
simple_command(ne_session_t c, int number)
{
	dispatch_sync(nehelper_queue(), ^{
		xpc_connection_t connection = connection_of(c->session);
		if (connection != NULL)
			send_command(connection, command(number));
	});
}

void
ne_session_fetch_server_parameters(ne_session_t c)
{
	simple_command(c, 8);
}

void
ne_session_reset_cache(ne_session_t c)
{
	simple_command(c, 9);
}

/* there is nothing to stop here: only the completion is called */
void
ne_session_stop_all_with_plugin_type(const char *plugin, dispatch_queue_t queue, void (^handler)(void))
{
	if (queue != NULL && handler != NULL)
		dispatch_async(queue, handler);
}

/* ---- the daemon itself ---- */

bool
ne_session_manager_is_running(void)
{
	return manager_pid() != 0;
}

uint64_t
ne_session_manager_get_pid(void)
{
	return manager_pid();
}

bool
ne_session_manager_has_active_sessions(void)
{
	static struct ne_notify active = NE_NOTIFY;

	return ne_notify_state(&active, "com.apple.nesessionmanager.info") & 1;
}

/* a short-lived connection for one question */
static xpc_connection_t
one_question(int64_t client_type, xpc_object_t *m)
{
	xpc_connection_t c = xpc_connection_create_mach_service(manager_name(), nehelper_queue(),
	    XPC_CONNECTION_MACH_SERVICE_PRIVILEGED);

	if (c == NULL)
		return NULL;
	xpc_connection_set_event_handler(c, ^(xpc_object_t e) { });
	*m = xpc_dictionary_create(NULL, NULL, 0);
	xpc_dictionary_set_int64(*m, "SessionClientType", client_type);
	return c;
}

bool
ne_session_map_interface_to_provider_uuid(const char *interface, uuid_t out)
{
	xpc_object_t m;
	bool ok = false;

	uuid_clear(out);
	if (interface == NULL)
		return false;
	xpc_connection_t c = one_question(3, &m);
	if (c == NULL)
		return false;
	xpc_dictionary_set_string(m, "InterfaceMapInfo", interface);
	xpc_connection_resume(c);
	xpc_object_t reply = xpc_connection_send_message_with_reply_sync(c, m);
	if (reply != NULL) {
		if (xpc_get_type(reply) == XPC_TYPE_DICTIONARY) {
			const uint8_t *id = xpc_dictionary_get_uuid(reply, "MachOUUID");
			if (id != NULL) {
				uuid_copy(out, id);
				ok = true;
			}
		}
		xpc_release(reply);
	}
	xpc_release(m);
	xpc_connection_cancel(c);
	xpc_release(c);
	return ok;
}

bool
ne_session_set_device_communication_exception(bool enable)
{
	xpc_object_t m;
	bool ok = false;
	xpc_connection_t c = one_question(4, &m);

	if (c == NULL)
		return false;
	xpc_dictionary_set_bool(m, "DeviceCommunicationExceptionEnable", enable);
	xpc_connection_resume(c);
	xpc_object_t reply = xpc_connection_send_message_with_reply_sync(c, m);
	if (reply != NULL) {
		if (xpc_get_type(reply) == XPC_TYPE_DICTIONARY)
			ok = xpc_dictionary_get_bool(reply, "DeviceCommunicationExceptionResult");
		xpc_release(reply);
	}
	xpc_release(m);
	xpc_connection_cancel(c);
	xpc_release(c);
	return ok;
}

/* whether this is the only handle of its session */
__private_extern__ bool
ne_session_only_handle(ne_session_t c)
{
	__block bool only = false;

	dispatch_sync(nehelper_queue(), ^{
		ne_session_t first = LIST_FIRST(&c->session->clients);
		only = first != NULL && LIST_NEXT(first, link) == NULL;
	});
	return only;
}
