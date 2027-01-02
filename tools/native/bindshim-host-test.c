/*
 * Host evidence test for icybindshim (not shipped in the APK).
 *
 *   server <tcpPort>          bind TCP loopback + UDP loopback:0,
 *                             print "READY tcp=<p> udp=<p>", echo
 *                             one TCP connection and UDP datagrams
 *                             (reply to the presented sender).
 *   tcp-client <port>         connect 127.0.0.1:<port>, send PING,
 *                             expect PONG (run under the shim).
 *   udp-client <port>         bind UDP loopback:0, sendto
 *                             127.0.0.1:<port>, expect reply
 *                             (run under the shim).
 *   v6-server <tcpPort>       bind TCP [::1]:<port> + UDP
 *                             [::1]:0, echo both (shim).
 *   v6-client <port>          connect [::1]:<port> (shim).
 *   bind-expect-fail <kind> <port> [addr]
 *                             kind=tcp4|tcp6|wild4|wild6|
 *                             specific4|udp4; exit 0 only
 *                             when bind fails, print errno.
 *   udp-sendto-fresh <port>   fresh unbound UDP socket,
 *                             sendto 127.0.0.1:<port>,
 *                             expect reply (shim).
 *   udp-sendto-expect-fail <port>
 *                             fresh UDP sendto loopback
 *                             port with no relay: exit 0
 *                             only when it fails.
 *   high-fd <port>            dup2 a TCP socket to fd 9000,
 *                             bind loopback, close, and
 *                             verify the socket file is
 *                             removed (shim, ICY_UNIX_DIR).
 *   close-range <port>        bind loopback, close_range
 *                             the fd, verify socket file
 *                             removed (shim, ICY_UNIX_DIR).
 *   fix7-probes <port>        vc33000 fix7 audit probes:
 *                             close_range flag/range
 *                             validation, inode-verified
 *                             unlink vs live replacement,
 *                             double bind EINVAL with no
 *                             leaked file, bound-UDP
 *                             connect/reconnect preserving
 *                             own path, v6-wildcard-bound
 *                             and AF_UNIX-bound sendto
 *                             refused, nonzero wildcard
 *                             datagram bind refused while
 *                             port-0 egress passes, UDP
 *                             conn getsockname synthetic
 *                             (no cli path leak).
 *
 * Run via tools/test-bindshim-host.sh, which also proves from
 * outside the shim that the TCP port refuses connections, the
 * UDP port never answers, and no listener exists in
 * /proc/net/tcp -- while the Unix socket path works.
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <fcntl.h>
#include <sys/select.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

static struct sockaddr_in loopback(int port) {
    struct sockaddr_in a;
    memset(&a, 0, sizeof(a));
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(0x7f000001u);
    a.sin_port = htons((uint16_t)port);
    return a;
}

static int server(int tcp_port) {
    int ls = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in a = loopback(tcp_port);
    if (bind(ls, (struct sockaddr *)&a, sizeof(a)) != 0) {
        perror("bind tcp");
        return 1;
    }
    if (listen(ls, 4) != 0) {
        perror("listen");
        return 1;
    }
    int us = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in ua = loopback(0);
    if (bind(us, (struct sockaddr *)&ua, sizeof(ua)) != 0) {
        perror("bind udp");
        return 1;
    }
    struct sockaddr_in bound;
    socklen_t bl = sizeof(bound);
    getsockname(us, (struct sockaddr *)&bound, &bl);
    printf("READY tcp=%d udp=%d\n", tcp_port, ntohs(bound.sin_port));
    fflush(stdout);
    int conn = -1;
    for (int i = 0; i < 200; i++) {
        fd_set rf;
        FD_ZERO(&rf);
        FD_SET(ls, &rf);
        FD_SET(us, &rf);
        if (conn >= 0)
            FD_SET(conn, &rf);
        int maxfd = ls > us ? ls : us;
        if (conn > maxfd)
            maxfd = conn;
        struct timeval tv = {0, 100000};
        if (select(maxfd + 1, &rf, NULL, NULL, &tv) < 0)
            break;
        if (FD_ISSET(ls, &rf) && conn < 0) {
            struct sockaddr_in peer;
            socklen_t pl = sizeof(peer);
            conn = accept(ls, (struct sockaddr *)&peer, &pl);
            printf("ACCEPT peer=127.0.0.1:%d\n", ntohs(peer.sin_port));
            fflush(stdout);
        }
        if (conn >= 0 && FD_ISSET(conn, &rf)) {
            char buf[64];
            ssize_t n = read(conn, buf, sizeof(buf));
            if (n > 0) {
                printf("TCP-RX %.*s\n", (int)n, buf);
                fflush(stdout);
                if (write(conn, "PONG", 4) < 0)
                    perror("write");
            } else {
                close(conn);
                conn = -1;
            }
        }
        if (FD_ISSET(us, &rf)) {
            char buf[64];
            struct sockaddr_in from;
            socklen_t fl = sizeof(from);
            ssize_t n = recvfrom(us, buf, sizeof(buf), 0,
                                 (struct sockaddr *)&from, &fl);
            if (n > 0) {
                printf("UDP-RX %.*s from=127.0.0.1:%d\n", (int)n, buf,
                       ntohs(from.sin_port));
                fflush(stdout);
                sendto(us, "UDP-PONG", 8, 0, (struct sockaddr *)&from,
                       fl);
            }
        }
    }
    return 0;
}

static int tcp_client(int port) {
    int s = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in a = loopback(port);
    if (connect(s, (struct sockaddr *)&a, sizeof(a)) != 0) {
        perror("connect");
        return 1;
    }
    if (write(s, "PING", 4) != 4)
        return 1;
    char buf[64] = "";
    ssize_t n = read(s, buf, sizeof(buf) - 1);
    printf("TCP-CLIENT rx=%.*s\n", (int)(n > 0 ? n : 0), buf);
    return (n == 4 && memcmp(buf, "PONG", 4) == 0) ? 0 : 1;
}

static int udp_client(int port) {
    int s = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in a = loopback(0);
    if (bind(s, (struct sockaddr *)&a, sizeof(a)) != 0) {
        perror("bind");
        return 1;
    }
    struct timeval tv = {3, 0};
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    struct sockaddr_in dst = loopback(port);
    if (sendto(s, "UDP-PING", 8, 0, (struct sockaddr *)&dst,
               sizeof(dst)) != 8) {
        perror("sendto");
        return 1;
    }
    char buf[64] = "";
    struct sockaddr_in from;
    socklen_t fl = sizeof(from);
    ssize_t n = recvfrom(s, buf, sizeof(buf) - 1, 0,
                         (struct sockaddr *)&from, &fl);
    printf("UDP-CLIENT rx=%.*s from=127.0.0.1:%d\n",
           (int)(n > 0 ? n : 0), buf, ntohs(from.sin_port));
    return (n == 8 && memcmp(buf, "UDP-PONG", 8) == 0) ? 0 : 1;
}


static struct sockaddr_in6 loopback6(int port) {
    struct sockaddr_in6 a;
    memset(&a, 0, sizeof(a));
    a.sin6_family = AF_INET6;
    a.sin6_addr = in6addr_loopback;
    a.sin6_port = htons((uint16_t)port);
    return a;
}

static int v6_server(int tcp_port) {
    int ls = socket(AF_INET6, SOCK_STREAM, 0);
    struct sockaddr_in6 a = loopback6(tcp_port);
    if (bind(ls, (struct sockaddr *)&a, sizeof(a)) != 0) {
        perror("bind tcp6");
        return 1;
    }
    if (listen(ls, 4) != 0) {
        perror("listen6");
        return 1;
    }
    int us = socket(AF_INET6, SOCK_DGRAM, 0);
    struct sockaddr_in6 ua = loopback6(0);
    if (bind(us, (struct sockaddr *)&ua, sizeof(ua)) != 0) {
        perror("bind udp6");
        return 1;
    }
    struct sockaddr_in bound;
    socklen_t bl = sizeof(bound);
    getsockname(us, (struct sockaddr *)&bound, &bl);
    printf("READY6 tcp=%d udp=%d\n", tcp_port, ntohs(bound.sin_port));
    fflush(stdout);
    int conn = -1;
    for (int i = 0; i < 200; i++) {
        fd_set rf;
        FD_ZERO(&rf);
        FD_SET(ls, &rf);
        FD_SET(us, &rf);
        if (conn >= 0)
            FD_SET(conn, &rf);
        int maxfd = ls > us ? ls : us;
        if (conn > maxfd)
            maxfd = conn;
        struct timeval tv = {0, 100000};
        if (select(maxfd + 1, &rf, NULL, NULL, &tv) < 0)
            break;
        if (FD_ISSET(ls, &rf) && conn < 0) {
            struct sockaddr_in peer;
            socklen_t pl = sizeof(peer);
            conn = accept(ls, (struct sockaddr *)&peer, &pl);
            printf("ACCEPT6 peer=127.0.0.1:%d\n", ntohs(peer.sin_port));
            fflush(stdout);
        }
        if (conn >= 0 && FD_ISSET(conn, &rf)) {
            char buf[64];
            ssize_t n = read(conn, buf, sizeof(buf));
            if (n > 0) {
                if (write(conn, "PONG", 4) < 0)
                    perror("write6");
            } else {
                close(conn);
                conn = -1;
            }
        }
        if (FD_ISSET(us, &rf)) {
            char buf[64];
            struct sockaddr_in from;
            socklen_t fl = sizeof(from);
            ssize_t n = recvfrom(us, buf, sizeof(buf), 0,
                                 (struct sockaddr *)&from, &fl);
            if (n > 0)
                sendto(us, "UDP-PONG", 8, 0,
                       (struct sockaddr *)&from, fl);
        }
    }
    return 0;
}

static int v6_client(int port) {
    int s = socket(AF_INET6, SOCK_STREAM, 0);
    struct sockaddr_in6 a = loopback6(port);
    if (connect(s, (struct sockaddr *)&a, sizeof(a)) != 0) {
        perror("connect6");
        return 1;
    }
    if (write(s, "PING", 4) != 4)
        return 1;
    char buf[64] = "";
    ssize_t n = read(s, buf, sizeof(buf) - 1);
    printf("TCP6-CLIENT rx=%.*s\n", (int)(n > 0 ? n : 0), buf);
    return (n == 4 && memcmp(buf, "PONG", 4) == 0) ? 0 : 1;
}

static int bind_expect_fail(const char *kind, int port,
                            const char *addr) {
    int s, rc;
    if (strcmp(kind, "tcp4") == 0 || strcmp(kind, "wild4") == 0 ||
        strcmp(kind, "specific4") == 0) {
        s = socket(AF_INET, SOCK_STREAM, 0);
        struct sockaddr_in a;
        memset(&a, 0, sizeof(a));
        a.sin_family = AF_INET;
        a.sin_port = htons((uint16_t)port);
        if (strcmp(kind, "tcp4") == 0)
            a.sin_addr.s_addr = htonl(0x7f000001u);
        else if (strcmp(kind, "specific4") == 0)
            inet_pton(AF_INET, addr, &a.sin_addr);
        rc = bind(s, (struct sockaddr *)&a, sizeof(a));
    } else if (strcmp(kind, "udp4") == 0) {
        s = socket(AF_INET, SOCK_DGRAM, 0);
        struct sockaddr_in a = loopback(port);
        rc = bind(s, (struct sockaddr *)&a, sizeof(a));
    } else if (strcmp(kind, "tcp6") == 0 ||
               strcmp(kind, "wild6") == 0) {
        s = socket(AF_INET6, SOCK_STREAM, 0);
        struct sockaddr_in6 a;
        memset(&a, 0, sizeof(a));
        a.sin6_family = AF_INET6;
        a.sin6_port = htons((uint16_t)port);
        if (strcmp(kind, "tcp6") == 0)
            a.sin6_addr = in6addr_loopback;
        rc = bind(s, (struct sockaddr *)&a, sizeof(a));
    } else {
        fprintf(stderr, "unknown bind kind %s\n", kind);
        return 2;
    }
    if (rc == 0) {
        printf("BIND-UNEXPECTEDLY-SUCCEEDED kind=%s port=%d\n",
               kind, port);
        return 1;
    }
    printf("BIND-FAILED kind=%s port=%d errno=%d (%s)\n", kind, port,
           errno, strerror(errno));
    return 0;
}

static int udp_sendto_fresh(int port, int expect_fail) {
    int s = socket(AF_INET, SOCK_DGRAM, 0);
    /* Deliberately no bind()/connect(): a fresh socket. */
    struct timeval tv = {3, 0};
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    struct sockaddr_in dst = loopback(port);
    ssize_t sent = sendto(s, "UDP-PING", 8, 0,
                          (struct sockaddr *)&dst, sizeof(dst));
    if (expect_fail) {
        if (sent >= 0) {
            printf("SENDTO-FRESH-UNEXPECTEDLY-SUCCEEDED port=%d\n",
                   port);
            return 1;
        }
        printf("SENDTO-FRESH-FAILED port=%d errno=%d (%s)\n", port,
               errno, strerror(errno));
        return 0;
    }
    if (sent != 8) {
        perror("sendto fresh");
        return 1;
    }
    char buf[64] = "";
    struct sockaddr_in from;
    socklen_t fl = sizeof(from);
    ssize_t n = recvfrom(s, buf, sizeof(buf) - 1, 0,
                         (struct sockaddr *)&from, &fl);
    printf("UDP-SENDTO-FRESH rx=%.*s from=127.0.0.1:%d\n",
           (int)(n > 0 ? n : 0), buf, ntohs(from.sin_port));
    return (n == 8 && memcmp(buf, "UDP-PONG", 8) == 0) ? 0 : 1;
}

static int socket_file_exists(int port) {
    const char *dir = getenv("ICY_UNIX_DIR");
    char path[256];
    snprintf(path, sizeof(path), "%s/tcp-%d.sock", dir, port);
    struct stat st;
    return stat(path, &st) == 0;
}

static int high_fd(int port) {
    /* Prefer fd 9000 (>= the old 8192 table ceiling); when
     * the host RLIMIT_NOFILE hard cap forbids it, use the
     * highest fd the limit allows and say so -- the dynamic
     * hash table path is identical either way. */
    struct rlimit rl;
    int target = 9000;
    if (getrlimit(RLIMIT_NOFILE, &rl) == 0) {
        if (rl.rlim_cur < rl.rlim_max) {
            rl.rlim_cur = rl.rlim_max;
            setrlimit(RLIMIT_NOFILE, &rl);
            getrlimit(RLIMIT_NOFILE, &rl);
        }
        if (rl.rlim_cur != RLIM_INFINITY &&
            (rlim_t)target >= rl.rlim_cur)
            target = (int)rl.rlim_cur - 1;
    }
    if (target < 8192)
        printf("NOTE high-fd: RLIMIT_NOFILE caps fd at %d "
               "(< 8192) on this host\n", target);
    int s = socket(AF_INET, SOCK_STREAM, 0);
    if (dup2(s, target) < 0) {
        perror("dup2 high-fd");
        return 1;
    }
    close(s);
    struct sockaddr_in a = loopback(port);
    if (bind(target, (struct sockaddr *)&a, sizeof(a)) != 0) {
        perror("bind high-fd");
        return 1;
    }
    struct sockaddr_in bound;
    socklen_t bl = sizeof(bound);
    getsockname(target, (struct sockaddr *)&bound, &bl);
    int named = ntohs(bound.sin_port) == port;
    int exists = socket_file_exists(port);
    close(target);
    int gone = !socket_file_exists(port);
    printf("HIGH-FD fd=%d named=%d exists=%d gone-after-close=%d\n",
           target, named, exists, gone);
    return (named && exists && gone) ? 0 : 1;
}

static int close_range_mode(int port) {
    int s = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in a = loopback(port);
    if (bind(s, (struct sockaddr *)&a, sizeof(a)) != 0) {
        perror("bind close-range");
        return 1;
    }
    int exists = socket_file_exists(port);
#ifdef __linux__
    int rc = close_range((unsigned)s, (unsigned)s, 0);
#else
    int rc = -1;
#endif
    int gone = !socket_file_exists(port);
    printf("CLOSE-RANGE rc=%d exists=%d gone=%d\n", rc, exists, gone);
    return (rc == 0 && exists && gone) ? 0 : 1;
}


static int probe_fail(const char *what) {
    printf("FIX7-PROBE FAIL %s errno=%d (%s)\n", what, errno,
           strerror(errno));
    return 1;
}

static int path_exists(const char *kind, int port) {
    const char *dir = getenv("ICY_UNIX_DIR");
    char path[256];
    snprintf(path, sizeof(path), "%s/%s-%d.sock", dir, kind, port);
    struct stat st;
    return stat(path, &st) == 0;
}

static int fix7_probes(int base) {
    /* 1. close_range flags/range validated before forget:
     * invalid flag (1) and first>last leave fd + file;
     * CLOEXEC (4) marks, does not close/unlink. */
    int s = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in a = loopback(base);
    if (bind(s, (struct sockaddr *)&a, sizeof(a)) != 0)
        return probe_fail("probe1 bind");
#ifdef __linux__
    errno = 0;
    if (close_range((unsigned)s, (unsigned)s, 1) != -1 ||
        errno != EINVAL || !path_exists("tcp", base))
        return probe_fail("probe1 close_range bad flag");
    errno = 0;
    if (close_range((unsigned)s + 5, (unsigned)s, 0) != -1 ||
        errno != EINVAL || !path_exists("tcp", base))
        return probe_fail("probe1 close_range first>last");
    if (close_range((unsigned)s, (unsigned)s, 4) != 0 ||
        !path_exists("tcp", base) ||
        !(fcntl(s, F_GETFD) & FD_CLOEXEC))
        return probe_fail("probe1 close_range CLOEXEC");
#endif
    close(s);
    if (path_exists("tcp", base))
        return probe_fail("probe1 close unlinks");
    printf("FIX7-PROBE close_range-flags OK\n");

    /* 2. Unlink is inode-verified: a live replacement at
     * the bound path survives close() of the original. */
    s = socket(AF_INET, SOCK_STREAM, 0);
    a = loopback(base + 1);
    if (bind(s, (struct sockaddr *)&a, sizeof(a)) != 0)
        return probe_fail("probe2 bind");
    const char *dir = getenv("ICY_UNIX_DIR");
    char orig[256], saved[256];
    snprintf(orig, sizeof(orig), "%s/tcp-%d.sock", dir, base + 1);
    snprintf(saved, sizeof(saved), "%s/saved-%d.sock", dir, base + 1);
    if (rename(orig, saved) != 0)
        return probe_fail("probe2 rename");
    int repl = socket(AF_UNIX, SOCK_STREAM, 0);
    struct sockaddr_un un;
    memset(&un, 0, sizeof(un));
    un.sun_family = AF_UNIX;
    snprintf(un.sun_path, sizeof(un.sun_path), "%s", orig);
    if (bind(repl, (struct sockaddr *)&un, sizeof(un)) != 0)
        return probe_fail("probe2 replacement bind");
    close(s);
    if (!path_exists("tcp", base + 1))
        return probe_fail("probe2 replacement unlinked");
    close(repl);
    unlink(orig);
    unlink(saved);
    printf("FIX7-PROBE unlink-replacement OK\n");

    /* 3. Double bind on converted fd: EINVAL, no leaked
     * file; bound converted UDP connect/reconnect keeps
     * its own relay path/port and still exchanges. */
    int u = socket(AF_INET, SOCK_DGRAM, 0);
    a = loopback(base + 2);
    if (bind(u, (struct sockaddr *)&a, sizeof(a)) != 0)
        return probe_fail("probe3 bind udp");
    struct sockaddr_in a2 = loopback(base + 3);
    errno = 0;
    if (bind(u, (struct sockaddr *)&a2, sizeof(a2)) != -1 ||
        errno != EINVAL || path_exists("udp", base + 3))
        return probe_fail("probe3 double bind");
    int relay = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in ra = loopback(base + 4);
    if (bind(relay, (struct sockaddr *)&ra, sizeof(ra)) != 0)
        return probe_fail("probe3 bind relay");
    struct timeval tv = {3, 0};
    setsockopt(u, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(relay, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    if (connect(u, (struct sockaddr *)&ra, sizeof(ra)) != 0)
        return probe_fail("probe3 connect bound udp");
    struct sockaddr_in bound;
    socklen_t bl = sizeof(bound);
    getsockname(u, (struct sockaddr *)&bound, &bl);
    if (bound.sin_family != AF_INET ||
        ntohs(bound.sin_port) != base + 2 ||
        !path_exists("udp", base + 2))
        return probe_fail("probe3 own path/port preserved");
    if (connect(u, (struct sockaddr *)&ra, sizeof(ra)) != 0 ||
        !path_exists("udp", base + 2))
        return probe_fail("probe3 reconnect");
    if (send(u, "HI", 2, 0) != 2)
        return probe_fail("probe3 send");
    char buf[64] = "";
    struct sockaddr_in from;
    socklen_t fl = sizeof(from);
    ssize_t n = recvfrom(relay, buf, sizeof(buf) - 1, 0,
                         (struct sockaddr *)&from, &fl);
    if (n != 2 || memcmp(buf, "HI", 2) != 0)
        return probe_fail("probe3 relay recv");
    if (sendto(relay, "YO", 2, 0, (struct sockaddr *)&from, fl) != 2)
        return probe_fail("probe3 relay reply");
    n = recv(u, buf, sizeof(buf) - 1, 0);
    if (n != 2 || memcmp(buf, "YO", 2) != 0)
        return probe_fail("probe3 recv reply");
    printf("FIX7-PROBE double-bind+bound-connect OK\n");

    /* 6. Fresh UDP connect: getsockname is a synthetic
     * own port (55000-60999), never the cli path. */
    int cli = socket(AF_INET, SOCK_DGRAM, 0);
    if (connect(cli, (struct sockaddr *)&ra, sizeof(ra)) != 0)
        return probe_fail("probe6 connect fresh udp");
    bl = sizeof(bound);
    getsockname(cli, (struct sockaddr *)&bound, &bl);
    int own = ntohs(bound.sin_port);
    if (bound.sin_family != AF_INET || own < 55000 || own > 60999)
        return probe_fail("probe6 getsockname synthetic");
    close(cli);
    printf("FIX7-PROBE udp-conn-getsockname OK own=%d\n", own);

    /* 4. Pre-bound fds do not convert on sendto: IPv6
     * wildcard-bound (nonzero ephemeral) and AF_UNIX-bound
     * datagram sockets fail closed, bindings intact. */
    int v6 = socket(AF_INET6, SOCK_DGRAM, 0);
    struct sockaddr_in6 va;
    memset(&va, 0, sizeof(va));
    va.sin6_family = AF_INET6;
    va.sin6_addr = in6addr_any;
    va.sin6_port = 0;
    if (bind(v6, (struct sockaddr *)&va, sizeof(va)) != 0)
        return probe_fail("probe4 v6 wildcard bind");
    errno = 0;
    if (sendto(v6, "X", 1, 0, (struct sockaddr *)&ra,
               sizeof(ra)) != -1 || errno != ECONNREFUSED)
        return probe_fail("probe4 v6-bound sendto refused");
    struct sockaddr_in6 vb;
    socklen_t vbl = sizeof(vb);
    getsockname(v6, (struct sockaddr *)&vb, &vbl);
    if (vb.sin6_family != AF_INET6 || vb.sin6_port == 0)
        return probe_fail("probe4 v6 binding intact");
    close(v6);
    int ux = socket(AF_UNIX, SOCK_DGRAM, 0);
    char uxpath[256];
    snprintf(uxpath, sizeof(uxpath), "%s/probe-ux.sock", dir);
    memset(&un, 0, sizeof(un));
    un.sun_family = AF_UNIX;
    snprintf(un.sun_path, sizeof(un.sun_path), "%s", uxpath);
    if (bind(ux, (struct sockaddr *)&un, sizeof(un)) != 0)
        return probe_fail("probe4 unix bind");
    errno = 0;
    if (sendto(ux, "X", 1, 0, (struct sockaddr *)&ra,
               sizeof(ra)) != -1 || errno != ECONNREFUSED)
        return probe_fail("probe4 unix-bound sendto refused");
    close(ux);
    unlink(uxpath);
    printf("FIX7-PROBE prebound-sendto OK\n");

    /* 13. Nonzero wildcard datagram bind refused
     * (EADDRNOTAVAIL, v4+v6); port-0 egress passes. */
    int w = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in wa;
    memset(&wa, 0, sizeof(wa));
    wa.sin_family = AF_INET;
    wa.sin_addr.s_addr = htonl(INADDR_ANY);
    wa.sin_port = htons((uint16_t)(base + 6));
    errno = 0;
    if (bind(w, (struct sockaddr *)&wa, sizeof(wa)) != -1 ||
        errno != EADDRNOTAVAIL)
        return probe_fail("probe13 v4 wildcard dgram refused");
    wa.sin_port = 0;
    if (bind(w, (struct sockaddr *)&wa, sizeof(wa)) != 0)
        return probe_fail("probe13 v4 port0 egress");
    close(w);
    int w6 = socket(AF_INET6, SOCK_DGRAM, 0);
    memset(&va, 0, sizeof(va));
    va.sin6_family = AF_INET6;
    va.sin6_addr = in6addr_any;
    va.sin6_port = htons((uint16_t)(base + 6));
    errno = 0;
    if (bind(w6, (struct sockaddr *)&va, sizeof(va)) != -1 ||
        errno != EADDRNOTAVAIL)
        return probe_fail("probe13 v6 wildcard dgram refused");
    close(w6);
    printf("FIX7-PROBE wildcard-dgram OK\n");

    close(u);
    close(relay);
    if (path_exists("udp", base + 2) || path_exists("udp", base + 4))
        return probe_fail("cleanup unlink");
    printf("FIX7-PROBES PASS\n");
    return 0;
}

int main(int argc, char **argv) {
    if (argc == 3 && strcmp(argv[1], "server") == 0)
        return server(atoi(argv[2]));
    if (argc == 3 && strcmp(argv[1], "tcp-client") == 0)
        return tcp_client(atoi(argv[2]));
    if (argc == 3 && strcmp(argv[1], "udp-client") == 0)
        return udp_client(atoi(argv[2]));
    if (argc == 3 && strcmp(argv[1], "v6-server") == 0)
        return v6_server(atoi(argv[2]));
    if (argc == 3 && strcmp(argv[1], "v6-client") == 0)
        return v6_client(atoi(argv[2]));
    if (argc >= 4 && strcmp(argv[1], "bind-expect-fail") == 0)
        return bind_expect_fail(argv[2], atoi(argv[3]),
                                argc >= 5 ? argv[4] : "");
    if (argc == 3 && strcmp(argv[1], "udp-sendto-fresh") == 0)
        return udp_sendto_fresh(atoi(argv[2]), 0);
    if (argc == 3 &&
        strcmp(argv[1], "udp-sendto-expect-fail") == 0)
        return udp_sendto_fresh(atoi(argv[2]), 1);
    if (argc == 3 && strcmp(argv[1], "high-fd") == 0)
        return high_fd(atoi(argv[2]));
    if (argc == 3 && strcmp(argv[1], "close-range") == 0)
        return close_range_mode(atoi(argv[2]));
    if (argc == 3 && strcmp(argv[1], "fix7-probes") == 0)
        return fix7_probes(atoi(argv[2]));
    fprintf(stderr, "usage: %s <mode> <port> [addr]\n", argv[0]);
    return 2;
}
