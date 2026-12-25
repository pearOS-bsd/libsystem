#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause
# patch.py IN OUT: the published mDNSShared/dnssd_clientstub.c with what Apple's libsystem_dnssd adds to it (the attribute fields and
# TLVs of 26.7.2 in every browse, resolve, query and address request, the validation data of answers); spi.c, included at the end,
# holds the new calls.  The source stays Apple's: every edit must match exactly the expected number of times.
import sys

s = open(sys.argv[1]).read()

def edit(old, new, count=1):
    global s
    if s.count(old) != count:
        sys.exit('dnssd patch: %d matches, %d expected: %s' % (s.count(old), count, old))
    s = s.replace(old, new)

# the attribute (0x30 bytes), as Apple's
edit('''    bool hostkeyhash_is_set;
    bool timestamp_is_set;
};''', '''    bool hostkeyhash_is_set;
    bool timestamp_is_set;
    uint32_t failover_policy;
    uint32_t validation_policy;
    size_t validation_len;
    uint8_t *validation_data;
    uint8_t *resolver_override;     // a UUID
};''')
# the order of Apple's: AAAA, failover, resolver override, time stamp, host key hash
edit('''    if (attr->timestamp_is_set)
    {
        required_len''', '''    required_len += put_tlv_uint32(IPC_TLV_TYPE_SERVICE_ATTR_FAILOVER_POLICY, attr->failover_policy, ptr, limit);
    if (attr->resolver_override)
    {
        required_len += put_tlv_uuid(IPC_TLV_TYPE_RESOLVER_OVERRIDE, attr->resolver_override, ptr, limit);
    }
    if (attr->timestamp_is_set)
    {
        required_len''')
edit('    mdns_free(tmp);\n}\n\nstatic bool\nvalidate_attribute_tlvs', '''    if (tmp)
    {
        free(tmp->validation_data);
        free(tmp->resolver_override);
    }
    mdns_free(tmp);
}

static bool
validate_attribute_tlvs''')
# validation data of an answer, kept while its callback runs
edit('struct _DNSServiceRef_t\n{\n', 'struct _DNSServiceRef_t\n{\n    const void *validation_data;\n    size_t validation_len;\n')
edit('''static void handle_query_response(''', '''static void pear_validation(DNSServiceOp *const sdr, const CallbackHeader *const cbh, const uint8_t *const data,
    const uint8_t *const end)
{
    size_t n = 0;
    const uint8_t *p = data && (cbh->ipc_hdr.ipc_flags & IPC_FLAGS_TRAILING_TLVS)
        ? get_tlv(data, end, IPC_TLV_TYPE_SERVICE_ATTR_VALIDATION_DATA, &n) : NULL;
    sdr->validation_data = p;
    sdr->validation_len = p ? n : 0;
}

static void handle_query_response(''')
edit('''    ttl     = get_uint32(&data, end);

    if (!data) syslog(LOG_WARNING, "dnssd_clientstub handle_query_response''', '''    ttl     = get_uint32(&data, end);
    pear_validation(sdr, cbh, data, end);

    if (!data) syslog(LOG_WARNING, "dnssd_clientstub handle_query_response''')
# the requests: room for the TLVs, then the TLVs.  As Apple's: every one sends the validation TLVs of its attribute, only a query
# the attribute's other TLVs, only a query and an address request the process's resolver defaults
if s.count('    (void)attr;\n') != 4:
    sys.exit('dnssd patch: 4 requests with an attribute expected')
send = '    err = deliver_request(hdr, *sdRef);     // Will free hdr for us\n'
for _ in range(4):
    at = s.index('    (void)attr;\n')
    name = s[:at].rsplit('\nDNSServiceErrorType DNSService', 1)[1].split('Internal')[0]
    full = 'true' if name == 'QueryRecord' else 'false'
    defaults = 'pear_resolver_defaults()' if name in ('QueryRecord', 'GetAddrInfo') else 'NULL'
    s = s[:at] + '''    xpc_object_t defaults = %s;
    const size_t extra = pear_extra_len(attr, defaults, %s);
    len += extra;
''' % (defaults, full) + s[at + len('    (void)attr;\n'):]
    d = s.index(send, at)
    s = s[:d] + '    pear_put_extra(attr, defaults, %s, hdr, &ptr, ptr + extra);\n' % full + s[d:]
# declarations the requests need
edit('typedef struct _DNSServiceRef_t DNSServiceOp;', '''typedef struct _DNSServiceRef_t DNSServiceOp;
#include <xpc/xpc.h>
static xpc_object_t pear_resolver_defaults(void);
static size_t pear_extra_len(const DNSServiceAttribute *attr, xpc_object_t defaults, bool full);
static void pear_put_extra(const DNSServiceAttribute *attr, xpc_object_t defaults, bool full, ipc_msg_hdr *hdr, uint8_t **ptr, const uint8_t *limit);''')
open(sys.argv[2], 'w').write(s + '\n#include "spi.c"\n')
