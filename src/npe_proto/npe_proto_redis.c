#include "npe_proto_redis.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <netdb.h>
#include <sys/socket.h>
#include <sys/time.h>

static void redis_set_timeout(int fd, int timeout_ms) {
    struct timeval tv;
    tv.tv_sec = timeout_ms / 1000;
    tv.tv_usec = (timeout_ms % 1000) * 1000;
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
}

static int redis_connect(const char *host, uint16_t port, int timeout_ms) {
    struct addrinfo hints = {0}, *res;
    char portbuf[16];
    int fd = -1;

    snprintf(portbuf, sizeof(portbuf), "%u", port);
    hints.ai_socktype = SOCK_STREAM;
    if (getaddrinfo(host, portbuf, &hints, &res) != 0 || !res)
        return -1;

    for (struct addrinfo *rp = res; rp; rp = rp->ai_next) {
        fd = socket(rp->ai_family, rp->ai_socktype, rp->ai_protocol);
        if (fd < 0) continue;
        redis_set_timeout(fd, timeout_ms);
        if (connect(fd, rp->ai_addr, rp->ai_addrlen) == 0) break;
        close(fd);
        fd = -1;
    }
    freeaddrinfo(res);
    return fd;
}

static int redis_send(int fd, const char *buf, size_t len) {
    return write(fd, buf, len) == (ssize_t)len ? 0 : -1;
}

static int redis_readline(int fd, char *buf, size_t max) {
    size_t i = 0;
    while (i < max - 1) {
        if (read(fd, &buf[i], 1) != 1) break;
        if (buf[i++] == '\n') break;
    }
    buf[i] = 0;
    return (int)i;
}

static int redis_simple_cmd(const char *host, uint16_t port,
                            const char *cmd, char *out, size_t outlen) {
    int fd = redis_connect(host, port, NPE_REDIS_DEFAULT_TIMEOUT_MS);
    out[0] = 0;
    if (fd < 0)
        return -1;
    if (redis_send(fd, cmd, strlen(cmd)) < 0) {
        close(fd);
        return -1;
    }
    int n = redis_readline(fd, out, outlen);
    if (n <= 0) {
        close(fd);
        return -1;
    }
    /* RESP bulk string: "$<len>\r\n<payload>" — read the payload too. */
    if (out[0] == '$') {
        long blen = strtol(out + 1, NULL, 10);
        if (blen <= 0 || (size_t)blen >= outlen) {
            close(fd);
            return blen <= 0 ? 0 : -1;
        }
        size_t got = 0;
        while (got < (size_t)blen) {
            ssize_t r = read(fd, out + got, (size_t)blen - got);
            if (r <= 0) break;
            got += (size_t)r;
        }
        out[got] = '\0';
        close(fd);
        return got > 0 ? 0 : -1;
    }
    close(fd);
    return 0;
}

int npe_lua_redis_ping(lua_State *L) {
    const char *host = luaL_checkstring(L, 1);
    int port = luaL_optinteger(L, 2, 6379);
    char resp[1024];

    if (redis_simple_cmd(host, port, "*1\r\n$4\r\nPING\r\n",
                         resp, sizeof(resp)) < 0) {
        lua_pushnil(L);
        lua_pushstring(L, "Redis PING failed (connect or I/O error)");
        return 2;
    }
    lua_pushstring(L, resp + 1);
    return 1;
}

int npe_lua_redis_info(lua_State *L) {
    const char *host = luaL_checkstring(L, 1);
    int port = luaL_optinteger(L, 2, 6379);
    char resp[NPE_REDIS_MAX_INFO_LEN];

    if (redis_simple_cmd(host, port, "*1\r\n$4\r\nINFO\r\n",
                         resp, sizeof(resp)) < 0) {
        lua_pushnil(L);
        lua_pushstring(L, "Redis INFO failed (connect or I/O error)");
        return 2;
    }
    lua_newtable(L);

    char *line = strtok(resp, "\r\n");
    while (line) {
        /* Skip RESP bulk header like "$1234" */
        if (line[0] == '$' || line[0] == '+' || line[0] == '-') {
            line = strtok(NULL, "\r\n");
            continue;
        }
        if (line[0] != '#' && strchr(line, ':')) {
            char *sep = strchr(line, ':');
            *sep = 0;
            lua_pushstring(L, sep + 1);
            lua_setfield(L, -2, line);
        }
        line = strtok(NULL, "\r\n");
    }
    return 1;
}

int npe_lua_redis_auth(lua_State *L) {
    const char *host = luaL_checkstring(L, 1);
    int port = luaL_checkinteger(L, 2);
    const char *pass = luaL_checkstring(L, 3);
    char cmd[512], resp[512];

    snprintf(cmd, sizeof(cmd),
             "*2\r\n$4\r\nAUTH\r\n$%zu\r\n%s\r\n",
             strlen(pass), pass);

    if (redis_simple_cmd(host, port, cmd, resp, sizeof(resp)) < 0) {
        lua_pushnil(L);
        lua_pushstring(L, "Redis AUTH failed (connect or I/O error)");
        return 2;
    }
    if (resp[0] == '-') {
        lua_pushnil(L);
        lua_pushstring(L, resp);
        return 2;
    }
    lua_pushboolean(L, 1);
    return 1;
}

int npe_lua_redis_auth_user(lua_State *L) {
    const char *host = luaL_checkstring(L, 1);
    int port = luaL_checkinteger(L, 2);
    const char *user = luaL_checkstring(L, 3);
    const char *pass = luaL_checkstring(L, 4);
    char cmd[768], resp[512];

    snprintf(cmd, sizeof(cmd),
             "*3\r\n$4\r\nAUTH\r\n$%zu\r\n%s\r\n$%zu\r\n%s\r\n",
             strlen(user), user, strlen(pass), pass);

    if (redis_simple_cmd(host, port, cmd, resp, sizeof(resp)) < 0) {
        lua_pushnil(L);
        lua_pushstring(L, "Redis AUTH failed (connect or I/O error)");
        return 2;
    }
    if (resp[0] == '-') {
        lua_pushnil(L);
        lua_pushstring(L, resp);
        return 2;
    }

    lua_pushboolean(L, 1);
    return 1;
}

int npe_lua_redis_close(lua_State *L) {
    lua_pushboolean(L, 1);
    return 1;
}

int luaopen_npe_redis(lua_State *L)
{
    luaL_Reg funcs[] = {
        {"ping", npe_lua_redis_ping},
        {"info", npe_lua_redis_info},
        {"auth", npe_lua_redis_auth},
        {"auth_user", npe_lua_redis_auth_user},
        {"close", npe_lua_redis_close},
        {NULL, NULL},
    };

    luaL_newlib(L, funcs);
    return 1;
}
