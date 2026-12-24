// src/npe/npe_socket.c
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include <lua.h>
#include <lauxlib.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <netdb.h>
#include <poll.h>
#include <unistd.h>
#include <fcntl.h>
#include <errno.h>
#include <string.h>
#include <stdlib.h>
#include <stdio.h>

#define NPE_SOCK_DEFAULT_TIMEOUT_MS 5000

static int set_nonblocking(int sock, int enable)
{
    int flags = fcntl(sock, F_GETFL, 0);
    if (flags < 0)
        return -1;
    if (enable)
        flags |= O_NONBLOCK;
    else
        flags &= ~O_NONBLOCK;
    return fcntl(sock, F_SETFL, flags);
}

static int wait_fd(int sock, short events, int timeout_ms)
{
    struct pollfd pfd;
    pfd.fd = sock;
    pfd.events = events;
    pfd.revents = 0;

    for (;;)
    {
        int r = poll(&pfd, 1, timeout_ms);
        if (r < 0 && errno == EINTR)
            continue;
        return r;
    }
}

static void apply_sock_timeout(int sock, int timeout_ms)
{
    if (timeout_ms < 0)
        timeout_ms = 0;

    struct timeval tv;
    tv.tv_sec = timeout_ms / 1000;
    tv.tv_usec = (timeout_ms % 1000) * 1000;

    setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
}

static int l_connect(lua_State *L)
{
    const char *host = luaL_checkstring(L, 1);
    int port = (int)luaL_checkinteger(L, 2);
    int timeout_ms = (int)luaL_optinteger(L, 3, NPE_SOCK_DEFAULT_TIMEOUT_MS);

    if (port <= 0 || port > 65535)
    {
        lua_pushnil(L);
        lua_pushstring(L, "invalid port");
        return 2;
    }

    char portstr[16];
    snprintf(portstr, sizeof(portstr), "%d", port);

    struct addrinfo hints;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;

    struct addrinfo *res = NULL;
    int gai = getaddrinfo(host, portstr, &hints, &res);
    if (gai != 0 || !res)
    {
        lua_pushnil(L);
        lua_pushstring(L, gai_strerror(gai));
        return 2;
    }

    int sock = -1;
    int last_err = 0;

    for (struct addrinfo *ai = res; ai != NULL; ai = ai->ai_next)
    {
        int s = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
        if (s < 0)
        {
            last_err = errno;
            continue;
        }

        if (set_nonblocking(s, 1) != 0)
        {
            last_err = errno;
            close(s);
            continue;
        }

        int rc = connect(s, ai->ai_addr, ai->ai_addrlen);
        if (rc == 0)
        {
            sock = s;
            break;
        }

        if (errno == EINPROGRESS)
        {
            int w = wait_fd(s, POLLOUT, timeout_ms);
            if (w > 0)
            {
                int soerr = 0;
                socklen_t slen = sizeof(soerr);
                if (getsockopt(s, SOL_SOCKET, SO_ERROR, &soerr, &slen) == 0 && soerr == 0)
                {
                    sock = s;
                    break;
                }
                last_err = soerr ? soerr : ECONNREFUSED;
            }
            else if (w == 0)
            {
                last_err = ETIMEDOUT;
            }
            else
            {
                last_err = errno;
            }
        }
        else
        {
            last_err = errno;
        }

        close(s);
    }

    freeaddrinfo(res);

    if (sock < 0)
    {
        lua_pushnil(L);
        lua_pushstring(L, strerror(last_err ? last_err : ECONNREFUSED));
        return 2;
    }

    /* Restore blocking mode so SO_RCVTIMEO / SO_SNDTIMEO are honored. */
    set_nonblocking(sock, 0);
    apply_sock_timeout(sock, timeout_ms);

    lua_pushinteger(L, sock);
    return 1;
}

static int l_recv(lua_State *L)
{
    int sock = (int)luaL_checkinteger(L, 1);
    int max_bytes = (int)luaL_optinteger(L, 2, 4096);
    if (max_bytes <= 0)
        max_bytes = 4096;
    if (max_bytes > 65536)
        max_bytes = 65536;

    char *buf = (char *)malloc((size_t)max_bytes + 1);
    if (!buf)
    {
        lua_pushnil(L);
        return 1;
    }

    ssize_t n;
    do
    {
        n = recv(sock, buf, (size_t)max_bytes, 0);
    } while (n < 0 && errno == EINTR);

    if (n <= 0)
    {
        free(buf);
        lua_pushnil(L);
        return 1;
    }

    buf[n] = '\0';
    lua_pushlstring(L, buf, (size_t)n);
    free(buf);
    return 1;
}

static int l_close(lua_State *L)
{
    int sock = (int)luaL_checkinteger(L, 1);
    close(sock);
    return 0;
}

static int l_set_timeout(lua_State *L)
{
    int sock = (int)luaL_checkinteger(L, 1);
    int timeout_ms = (int)luaL_optinteger(L, 2, NPE_SOCK_DEFAULT_TIMEOUT_MS);

    if (timeout_ms < 0)
        timeout_ms = 0;

    struct timeval tv;
    tv.tv_sec = timeout_ms / 1000;
    tv.tv_usec = (timeout_ms % 1000) * 1000;

    int rc = setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    if (rc == 0)
        rc = setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    lua_pushboolean(L, rc == 0);
    return 1;
}

static int l_send(lua_State *L)
{
    int sock = (int)luaL_checkinteger(L, 1);
    size_t len = 0;
    const char *data = luaL_checklstring(L, 2, &len);

    size_t sent = 0;
    int last_err = 0;

    while (sent < len)
    {
        ssize_t n = send(sock, data + sent, len - sent, 0);
        if (n < 0)
        {
            if (errno == EINTR)
                continue;
            last_err = errno;
            break;
        }
        if (n == 0)
            break;
        sent += (size_t)n;
    }

    if (sent == len)
    {
        lua_pushboolean(L, 1);
        return 1;
    }

    lua_pushboolean(L, 0);
    lua_pushstring(L, last_err ? strerror(last_err) : "short write");
    return 2;
}

int luaopen_npe_socket(lua_State *L)
{
    lua_newtable(L);

    lua_pushcfunction(L, l_connect);
    lua_setfield(L, -2, "connect");

    lua_pushcfunction(L, l_recv);
    lua_setfield(L, -2, "recv");

    lua_pushcfunction(L, l_close);
    lua_setfield(L, -2, "close");

    lua_pushcfunction(L, l_set_timeout);
    lua_setfield(L, -2, "set_timeout");

    lua_pushcfunction(L, l_send);
    lua_setfield(L, -2, "send");

    return 1;
}
