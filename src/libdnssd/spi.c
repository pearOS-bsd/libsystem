/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * The SPI of Apple's libsystem_dnssd that the published client stub lacks, written from the library of macOS 26.7.2.  Included by the
 * patched dnssd_clientstub.c (patch.py).
 */
#include <os/lock.h>

static os_unfair_lock pear_defaults_lock = OS_UNFAIR_LOCK_INIT;
static xpc_object_t pear_defaults;	/* "require_privacy", "resolver_config_plist_data" */

static xpc_object_t
pear_resolver_defaults(void)
{
	os_unfair_lock_lock(&pear_defaults_lock);
	xpc_object_t d = pear_defaults ? xpc_retain(pear_defaults) : NULL;
	os_unfair_lock_unlock(&pear_defaults_lock);
	return d;
}

/* attribute TLVs, then validation TLVs; then the process's resolver defaults */
static size_t
pear_extra_len(const DNSServiceAttribute *attr, xpc_object_t defaults, bool full)
{
	size_t n = 0;
	if (attr) {
		n = (full ? get_required_length_for_attribute_tlvs(attr) : 0) + get_required_tlv_uint32_length();
		if (attr->validation_data)
			n += get_required_tlv_length((uint16_t)attr->validation_len);
	}
	if (defaults) {
		size_t plist = 0;
		if (xpc_dictionary_get_data(defaults, "resolver_config_plist_data", &plist))
			n += get_required_tlv_length((uint16_t)plist);
		n += get_required_tlv_uint8_length();
	}
	return n;
}

static void
pear_put_extra(const DNSServiceAttribute *attr, xpc_object_t defaults, bool full, ipc_msg_hdr *hdr, uint8_t **ptr, const uint8_t *limit)
{
	if (attr) {
		if (full)
			put_attribute_tlvs(attr, hdr, ptr, limit);
		if (attr->validation_data)
			put_tlv(IPC_TLV_TYPE_SERVICE_ATTR_VALIDATION_DATA, (uint16_t)attr->validation_len, attr->validation_data, ptr, limit);
		put_tlv_uint32(IPC_TLV_TYPE_SERVICE_ATTR_VALIDATION_POLICY, attr->validation_policy, ptr, limit);
		hdr->ipc_flags |= IPC_FLAGS_TRAILING_TLVS;
	}
	if (defaults) {
		size_t n = 0;
		const void *plist = xpc_dictionary_get_data(defaults, "resolver_config_plist_data", &n);
		if (plist)
			put_tlv(IPC_TLV_TYPE_RESOLVER_CONFIG_PLIST_DATA, (uint16_t)n, plist, ptr, limit);
		put_tlv_uint8(IPC_TLV_TYPE_REQUIRE_PRIVACY, xpc_dictionary_get_bool(defaults, "require_privacy"), ptr, limit);
		hdr->ipc_flags |= IPC_FLAGS_TRAILING_TLVS;
		xpc_release(defaults);
	}
}

/* ======== attributes ======== */

const DNSServiceAttribute kDNSServiceAttrAllowFailover = { .failover_policy = 1 };
const DNSServiceAttribute kDNSServiceAttrValidationRequired = { .validation_policy = 1 };

DNSServiceAttributeRef DNSSD_API DNSServiceAttrCreate(void) { return DNSServiceAttributeCreate(); }
void DNSSD_API DNSServiceAttrFree(DNSServiceAttributeRef attr) { DNSServiceAttributeDeallocate(attr); }

DNSServiceErrorType DNSSD_API
DNSServiceAttrSetFailoverPolicy(DNSServiceAttributeRef attr, uint32_t policy)
{
	attr->failover_policy = policy;
	return kDNSServiceErr_NoError;
}

DNSServiceErrorType DNSSD_API
DNSServiceAttrSetValidationPolicy(DNSServiceAttributeRef attr, uint32_t policy)
{
	attr->validation_policy = policy;
	return kDNSServiceErr_NoError;
}

/* data of up to 64 KiB (copied); setting some also sets the validation policy */
DNSServiceErrorType DNSSD_API
DNSServiceAttrSetValidationData(DNSServiceAttributeRef attr, const void *data, size_t len)
{
	if (len > 0xffff)
		return kDNSServiceErr_Invalid;
	free(attr->validation_data);
	attr->validation_data = NULL;
	attr->validation_len = 0;
	if (data && len) {
		if (!(attr->validation_data = malloc(len)))
			abort();
		memcpy(attr->validation_data, data, len);
		attr->validation_len = len;
		attr->validation_policy = 1;
	}
	return kDNSServiceErr_NoError;
}

DNSServiceErrorType DNSSD_API
DNSServiceAttributeSetResolverOverride(DNSServiceAttributeRef attr, const unsigned char uuid[16])
{
	free(attr->resolver_override);
	attr->resolver_override = NULL;
	if (uuid) {
		if (!(attr->resolver_override = malloc(16)))
			abort();
		memcpy(attr->resolver_override, uuid, 16);
	}
	return kDNSServiceErr_NoError;
}

/* the validation data of the answer whose callback is running */
const void *DNSSD_API
DNSServiceGetValidationData(DNSServiceRef ref, size_t *len)
{
	if (!ref || !len) {
		if (len)
			*len = 0;
		return NULL;
	}
	*len = ref->validation_len;
	return ref->validation_data;
}

/* ======== the ...Ex calls ======== */

DNSServiceErrorType DNSSD_API
DNSServiceBrowseEx(DNSServiceRef *ref, DNSServiceFlags flags, uint32_t ifindex, const char *regtype, const char *domain,
    const DNSServiceAttribute *attr, DNSServiceBrowseReply cb, void *ctx)
{
	return DNSServiceBrowseInternal(ref, flags, ifindex, regtype, domain, attr, cb, ctx);
}

DNSServiceErrorType DNSSD_API
DNSServiceResolveEx(DNSServiceRef *ref, DNSServiceFlags flags, uint32_t ifindex, const char *name, const char *regtype,
    const char *domain, const DNSServiceAttribute *attr, DNSServiceResolveReply cb, void *ctx)
{
	return DNSServiceResolveInternal(ref, flags, ifindex, name, regtype, domain, attr, cb, ctx);
}

DNSServiceErrorType DNSSD_API
DNSServiceQueryRecordEx(DNSServiceRef *ref, DNSServiceFlags flags, uint32_t ifindex, const char *name, uint16_t rrtype,
    uint16_t rrclass, const DNSServiceAttribute *attr, DNSServiceQueryRecordReply cb, void *ctx)
{
	return DNSServiceQueryRecordInternal(ref, flags, ifindex, name, rrtype, rrclass, attr, cb, ctx);
}

DNSServiceErrorType DNSSD_API
DNSServiceGetAddrInfoEx(DNSServiceRef *ref, DNSServiceFlags flags, uint32_t ifindex, uint32_t protocol, const char *host,
    const DNSServiceAttribute *attr, DNSServiceGetAddrInfoReply cb, void *ctx)
{
	return DNSServiceGetAddrInfoInternal(ref, flags, ifindex, protocol, host, attr, cb, ctx);
}

/* ======== connections ======== */

/* a shared connection on behalf of another program (by process id, else by UUID) */
DNSServiceErrorType DNSSD_API
DNSServiceCreateDelegateConnection(DNSServiceRef *ref, int32_t pid, unsigned char uuid[16])
{
	uint8_t *ptr;
	size_t len = sizeof(int32_t);
	if (!ref)
		return kDNSServiceErr_BadParam;
	DNSServiceErrorType err = ConnectToServer(ref, 0, connection_delegate_request, ConnectionResponse, NULL, NULL);
	if (err)
		return err;
	ipc_msg_hdr *hdr = create_hdr(connection_delegate_request, &len, &ptr, 0, *ref);
	int32_t who = pid;
	/* SO_DELEGATED 0x1107, SO_DELEGATED_UUID 0x1108 */
	if ((pid && setsockopt((*ref)->sockfd, SOL_SOCKET, 0x1107, &who, sizeof who) == -1)
	    || (!who && setsockopt((*ref)->sockfd, SOL_SOCKET, 0x1108, uuid, 16) == -1)) {
		free(hdr);
		err = kDNSServiceErr_NoAuth;
	} else {
		put_uint32((uint32_t)who, &ptr);
		err = deliver_request(hdr, *ref);
	}
	if (err) {
		DNSServiceRefDeallocate(*ref);
		*ref = NULL;
	}
	return err;
}

DNSServiceErrorType DNSSD_API
PeerConnectionRelease(DNSServiceFlags flags, const char *name, const char *regtype, const char *domain)
{
	DNSServiceRef ref;
	uint8_t *ptr;
	if (!name || !regtype || !domain)
		return kDNSServiceErr_BadParam;
	DNSServiceErrorType err = ConnectToServer(&ref, flags, release_request, NULL, NULL, NULL);
	if (err)
		return err;
	size_t len = sizeof flags + strlen(name) + 1 + strlen(regtype) + 1 + strlen(domain) + 1;
	ipc_msg_hdr *hdr = create_hdr(release_request, &len, &ptr, 0, ref);
	if (!hdr) {
		DNSServiceRefDeallocate(ref);
		return kDNSServiceErr_NoMemory;
	}
	put_flags(flags, &ptr);
	put_string(name, &ptr);
	put_string(regtype, &ptr);
	put_string(domain, &ptr);
	err = deliver_request(hdr, ref);
	DNSServiceRefDeallocate(ref);
	return err;
}

/* sent with every later browse, resolve, query and address request of this process */
DNSServiceErrorType DNSSD_API
DNSServiceSetResolverDefaults(const void *plist, size_t len, bool require_privacy)
{
	if (len > 0x8000)
		return kDNSServiceErr_Invalid;
	xpc_object_t d = xpc_dictionary_create(NULL, NULL, 0);
	if (!d)
		return kDNSServiceErr_NoMemory;
	xpc_dictionary_set_bool(d, "require_privacy", require_privacy);
	if (plist && len)
		xpc_dictionary_set_data(d, "resolver_config_plist_data", plist, len);
	os_unfair_lock_lock(&pear_defaults_lock);
	xpc_object_t old = pear_defaults;
	pear_defaults = d;
	os_unfair_lock_unlock(&pear_defaults_lock);
	if (old)
		xpc_release(old);
	return kDNSServiceErr_NoError;
}
