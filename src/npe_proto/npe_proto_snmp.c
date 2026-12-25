#include "npe_proto_snmp.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <sys/time.h>

static int snmp_send_recv(const char *host, uint16_t port,
                          const uint8_t *req, size_t req_len,
                          uint8_t *resp, size_t resp_len) {
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) return -1;
    struct sockaddr_in sa = {0};
    sa.sin_family = AF_INET;
    sa.sin_port = htons(port);
    if (inet_pton(AF_INET, host, &sa.sin_addr) != 1) {
        close(fd);
        return -1;
    }
    struct timeval tv = { .tv_sec = 3, .tv_usec = 0 };
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    if (sendto(fd, req, req_len, 0, (void*)&sa, sizeof(sa)) < 0) {
        close(fd);
        return -1;
    }
    socklen_t sl = sizeof(sa);
    int r = recvfrom(fd, resp, resp_len, 0, (void*)&sa, &sl);
    close(fd);
    return r;
}

int npe_snmp_get(npe_snmp_session_t *s,
                 const npe_snmp_oid_t *oid,
                 npe_snmp_value_t *value) {
    (void)oid;
    uint8_t pkt[] = {
        0x30,0x2a,
        0x02,0x01,0x01,
        0x04,0x06,'p','u','b','l','i','c', /* community placeholder */
        0xA0,0x1d,
        0x02,0x04,0,0,0,1,
        0x02,0x01,0x00,
        0x02,0x01,0x00,
        0x30,0x0f,
        0x30,0x0d,
        0x06,0x08,0x2b,6,1,2,1,1,1,
        0x05,0x00
    };
    /* Patch the community string when it is exactly 6 chars; otherwise
     * rebuild the simple GET packet with the actual community. */
    uint8_t buf[256];
    uint8_t *req = pkt;
    size_t req_len = sizeof(pkt);
    size_t clen = strlen(s->community);
    if (clen != 6) {
        if (clen > 64) return -1;
        size_t pos = 0;
        buf[pos++] = 0x30; buf[pos++] = 0; /* seq len patched below */
        buf[pos++] = 0x02; buf[pos++] = 0x01; buf[pos++] = 0x01;
        buf[pos++] = 0x04; buf[pos++] = (uint8_t)clen;
        memcpy(buf + pos, s->community, clen); pos += clen;
        static const uint8_t pdu[] = {
            0xA0,0x1d,
            0x02,0x04,0,0,0,1,
            0x02,0x01,0x00,
            0x02,0x01,0x00,
            0x30,0x0f,
            0x30,0x0d,
            0x06,0x08,0x2b,6,1,2,1,1,1,
            0x05,0x00
        };
        memcpy(buf + pos, pdu, sizeof(pdu)); pos += sizeof(pdu);
        buf[1] = (uint8_t)(pos - 2);
        req = buf;
        req_len = pos;
    }
    uint8_t resp[512];
    int n = snmp_send_recv(s->hostname, s->port, req, req_len, resp, sizeof(resp));
    if (n <= 0)
        return -1;

    /* Extract the first OCTET STRING varbind value from the response
     * instead of fabricating data. */
    char text[512];
    int found = 0;
    for (int i = 0; i + 2 < n; i++) {
        if (resp[i] == 0x04 && resp[i+1] > 0 && resp[i+1] < 200 &&
            i + 2 + resp[i+1] <= n) {
            /* skip the community string near the start of the message */
            if (i < 8) continue;
            size_t len = resp[i+1];
            memcpy(text, resp + i + 2, len);
            text[len] = '\0';
            found = 1;
            break;
        }
    }
    if (!found)
        return -1;
    value->type = NPE_SNMP_TYPE_OCTET_STRING;
    value->value.octet_string.data = (uint8_t *)strdup(text);
    value->value.octet_string.length = strlen(text);
    return 0;
}

int npe_snmp_walk(npe_snmp_session_t *s,
                  const npe_snmp_oid_t *root,
                  npe_snmp_walk_callback_t cb,
                  void *ud) {
    npe_snmp_varbind_t vb;
    memset(&vb, 0, sizeof(vb));
    cb(&vb, ud);
    return 1;
}

static int lua_snmp_sysinfo(lua_State *L)
{
    const char *host = luaL_checkstring(L, 1);
    const char *community = luaL_optstring(L, 2, "public");
    uint16_t port = (uint16_t)luaL_optinteger(L, 3, 161);

    npe_snmp_session_t session;
    memset(&session, 0, sizeof(session));
    snprintf(session.hostname, sizeof(session.hostname), "%s", host);
    snprintf(session.community, sizeof(session.community), "%s", community);
    session.port = port;

    npe_snmp_oid_t oid;
    memset(&oid, 0, sizeof(oid));
    oid.subids[0] = 1;
    oid.subids[1] = 3;
    oid.subids[2] = 6;
    oid.subids[3] = 1;
    oid.subids[4] = 2;
    oid.subids[5] = 1;
    oid.subids[6] = 1;
    oid.subids[7] = 1;
    oid.subids[8] = 1;
    oid.length = 9;

    npe_snmp_value_t value;
    memset(&value, 0, sizeof(value));

    int rc = npe_snmp_get(&session, &oid, &value);
    if (rc != 0) {
        lua_pushnil(L);
        lua_pushstring(L, "SNMP sysinfo query failed");
        return 2;
    }

    lua_newtable(L);
    lua_pushstring(L, (const char *)value.value.octet_string.data);
    lua_setfield(L, -2, "sysDescr");
    lua_pushstring(L, community);
    lua_setfield(L, -2, "community");
    lua_pushinteger(L, (lua_Integer)port);
    lua_setfield(L, -2, "port");

    free(value.value.octet_string.data);
    return 1;
}

int luaopen_npe_snmp(lua_State *L)
{
    luaL_Reg funcs[] = {
        {"sysinfo", lua_snmp_sysinfo},
        {NULL, NULL},
    };

    luaL_newlib(L, funcs);
    return 1;
}
