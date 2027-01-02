/*
 * icybindshim -- IcyNG's own loopback-to-Unix bind shim.
 *
 * Why this exists: the Aether/Psiphon engine binary and the
 * Hysteria v1 client expose their internal SOCKS5 listener
 * (and its UDP-associate relay socket) on loopback TCP/UDP
 * with no authentication option (Aether) or with an
 * unauthenticated UDP relay (Hysteria v1). Any app on the
 * device that finds the port could ride the tunnel and
 * bypass per-app rules. The authenticated EngineSocksGateway
 * in front does not close the engine listener itself.
 *
 * What this shim does, ONLY inside the engine child process
 * (LD_PRELOAD set by the app for that process; its own
 * children inherit it). NOTE: Go binaries (Psiphon core,
 * Hysteria v1) use raw syscalls and are NOT effectively
 * LD_PRELOAD-shimmed; their closure is in-source
 * (the psiphon/hysteria1 unix-socks patches, keyed on the same
 * ICY_UNIX_DIR). This shim covers libc callers (Aether).
 *
 *   bind()    SOCK_STREAM to 127.0.0.0/8, ::1, ::ffff:127.0.0.0/8
 *             or wildcard (0.0.0.0 / ::) and SOCK_DGRAM to a
 *             loopback address is converted to a Unix socket
 *             at $ICY_UNIX_DIR/tcp-<port>.sock /
 *             udp-<port>.sock (mode 0600, app-private dir).
 *             No TCP/UDP loopback listener remains. An
 *             explicit non-loopback stream bind fails closed
 *             (EADDRNOTAVAIL): a shimmed engine never opens a
 *             real interface listener. A datagram bind to a
 *             wildcard/specific address with a NONZERO port
 *             likewise fails closed (EADDRNOTAVAIL): it would
 *             be a real unauthenticated UDP listener. Only a
 *             port-0 wildcard/specific datagram bind (the
 *             egress-socket shape, ephemeral source port)
 *             passes through. A second bind() on an already
 *             converted fd fails EINVAL and leaks no file. An existing socket
 *             file is never unlinked/stolen: bind surfaces
 *             EADDRINUSE (port-0 binds retry a fresh synthetic
 *             port). If ICY_UNIX_DIR is unset or invalid the
 *             shim is NOT a passthrough: loopback/wildcard
 *             stream (and loopback datagram) binds fail
 *             EADDRNOTAVAIL, so a missing directory can never
 *             silently restore the unauthenticated listener.
 *   connect() to a loopback port whose tcp-/udp-<port>.sock
 *             exists is converted to that Unix socket, so the
 *             engine tree still reaches its own listeners.
 *             Connects to loopback ports with no socket file
 *             (genuine local services) pass through.
 *   sendto()/sendmsg() to a loopback port is redirected to
 *             udp-<port>.sock (or the learned peer path),
 *             including on a fresh unbound/unconnected UDP
 *             socket, which is converted first; when no
 *             converted relay exists it fails ECONNREFUSED
 *             instead of leaking onto real loopback UDP.
 *   recvfrom()/recvmsg() presents the Unix sender as
 *             127.0.0.1:<synthetic port> and learns the
 *             mapping for replies (LRU-evicted peer table;
 *             an unstored/colliding port is never invented).
 *   getsockname()/getpeername() on converted fds report
 *             127.0.0.1:<port>: the bound port for listeners/
 *             relays, a synthetic own port (never the cli-*
 *             path) for connections, so engine code that
 *             derives its UDP relay address or logs its bind
 *             keeps working unchanged.
 *
 * Synthetic port namespaces are disjoint so a presented
 * address can never be mistaken for a relay: relay/listener
 * synthetic binds 32768-44999, learned datagram peers
 * 45000-54999, connection own ports 55000-60999, accepted
 * stream peers 61000-65535. Explicit binds outside the
 * relay window are cross-checked against the peer table
 * and relay files before a synthetic port is handed out,
 * and an evicted peer port is retired (never reassigned
 * while a caller may still hold the old address; the
 * retired set is bounded and exhaustion fails closed).
 * Every unlink of a bound path is dev+inode verified
 * against the bind-time identity, so a live replacement
 * file is never deleted.
 *
 * Residuals (documented, same-UID 0700 dir bounds them):
 * chmod-by-path has a narrow symlink-swap window between
 * bind and chmod (identity re-verified before/after; a
 * same-UID attacker who can write the 0700 dir is already
 * inside the trust boundary); a wildcard port-0 bind is
 * indistinguishable from a fresh socket via getsockname,
 * so converting it drops only the wildcard binding;
 * fork() in a multithreaded process while another thread
 * holds the table lock can leave the child's table
 * inconsistent (the atfork child handler suppresses
 * unlinks and clears peer state, but cannot repair a
 * torn table); replace_fd preserves O_NONBLOCK/FD_CLOEXEC
 * and the common buffer/timeout sockopts best-effort --
 * exotic sockopts set before bind/connect may not carry
 * over to the Unix socket.
 *
 * Converted-fd state lives in a dynamic hash table (no fd
 * ceiling); dup/dup2/dup3, fcntl(F_DUPFD*), close,
 * close_range and closefrom are interposed so state follows
 * the fd and never goes stale on fd reuse, and every entry
 * is validated (SO_DOMAIN/SO_TYPE) before stale state is
 * applied. Wildcard datagram egress sockets and all
 * internet traffic pass through untouched.
 *
 * Conversion mechanics: a socket's address family cannot be
 * changed in place, so bind/connect conversion creates a
 * fresh AF_UNIX socket, binds/connects it, and dup2()s it
 * over the original fd, preserving O_NONBLOCK/FD_CLOEXEC.
 * This happens before the runtimes register the fd with
 * epoll in the bind paths that matter (tokio TcpListener /
 * UdpSocket::bind, Go ListenTCP/ListenUDP all bind before
 * netpoller registration; accepted fds are already Unix).
 * A Go dial to a converted loopback listener registers with
 * the netpoller before connect() and would lose readiness
 * after dup2 -- that shape fails closed on its own timeout,
 * never insecurely. The app's own gateway/probes do not use
 * this shim at all: they connect to the Unix socket paths
 * directly.
 *
 * License: same as the IcyNG tree (see LICENSE.md). This is
 * original IcyNG code, not copied from any upstream.
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <dirent.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/random.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/un.h>
#include <unistd.h>

#define PATH_BUF 108 /* sun_path incl. NUL */

enum conv_kind {
    CONV_NONE = 0,
    CONV_TCP_LISTEN,
    CONV_TCP_CONN,
    CONV_UDP_BOUND,
    CONV_UDP_CONN
};

struct conv {
    int kind;
    int port;          /* bound port, or synthetic own port
                          for conn kinds (never 0 there) */
    int peer_port;     /* synthetic peer port (conn kinds) */
    char path[PATH_BUF];      /* own bound unix path or "" */
    char peer_path[PATH_BUF]; /* connected peer path or "" */
    dev_t path_dev;    /* bind-time identity of path; */
    ino_t path_ino;    /* ino==0 = unknown: never unlink */
};

/* Dynamic fd table: hash buckets of heap nodes, so fds of
 * any value (>= 8192 included) are tracked exactly. */
#define FD_BUCKETS 1024
struct fd_node {
    int fd;
    struct conv c;
    struct fd_node *next;
};
static struct fd_node *g_fds[FD_BUCKETS];
static pthread_mutex_t g_lock = PTHREAD_MUTEX_INITIALIZER;
static char g_dir[PATH_BUF];
static int g_dir_ok = 0;
static _Atomic unsigned g_counter = 0;

/* Learned datagram peer mappings: synthetic port -> path,
 * LRU-evicted when full. */
#define MAX_PEERS 256
static struct {
    int port;
    char path[PATH_BUF];
    unsigned long last_used;
} g_peers[MAX_PEERS];
static unsigned long g_peer_tick = 0;
/* Retired (evicted) peer ports: never reassigned. */
#define MAX_RETIRED 4096
static int g_retired[MAX_RETIRED];
static int g_retired_count = 0;
/* Set in a fork() child: bound paths are co-owned with
 * the parent, so the child never unlinks them. */
static int g_fork_child = 0;

typedef int (*bind_fn)(int, const struct sockaddr *, socklen_t);
typedef int (*connect_fn)(int, const struct sockaddr *, socklen_t);
typedef int (*accept_fn)(int, struct sockaddr *, socklen_t *);
typedef int (*accept4_fn)(int, struct sockaddr *, socklen_t *, int);
typedef int (*close_fn)(int);
typedef int (*close_range_fn)(unsigned int, unsigned int, int);
typedef void (*closefrom_fn)(int);
typedef int (*dup_fn)(int);
typedef int (*dup2_fn)(int, int);
typedef int (*dup3_fn)(int, int, int);
typedef int (*fcntl_fn)(int, int, ...);
typedef int (*getsockname_fn)(int, struct sockaddr *, socklen_t *);
typedef int (*getpeername_fn)(int, struct sockaddr *, socklen_t *);
typedef int (*setsockopt_fn)(int, int, int, const void *, socklen_t);
typedef int (*getsockopt_fn)(int, int, int, void *, socklen_t *);
typedef ssize_t (*sendto_fn)(int, const void *, size_t, int,
                             const struct sockaddr *, socklen_t);
typedef ssize_t (*recvfrom_fn)(int, void *, size_t, int,
                               struct sockaddr *, socklen_t *);
typedef ssize_t (*sendmsg_fn)(int, const struct msghdr *, int);
typedef ssize_t (*recvmsg_fn)(int, struct msghdr *, int);
typedef int (*socket_fn)(int, int, int);

static bind_fn real_bind_p;
static connect_fn real_connect_p;
static accept_fn real_accept_p;
static accept4_fn real_accept4_p;
static close_fn real_close_p;
static close_range_fn real_close_range_p;
static closefrom_fn real_closefrom_p;
static dup_fn real_dup_p;
static dup2_fn real_dup2_p;
static dup3_fn real_dup3_p;
static fcntl_fn real_fcntl_p;
static getsockname_fn real_getsockname_p;
static getpeername_fn real_getpeername_p;
static setsockopt_fn real_setsockopt_p;
static getsockopt_fn real_getsockopt_p;
static sendto_fn real_sendto_p;
static recvfrom_fn real_recvfrom_p;
static sendmsg_fn real_sendmsg_p;
static recvmsg_fn real_recvmsg_p;
static socket_fn real_socket_p;

static void icy_atfork_child(void) {
    /* Child of fork(): the table lock may have been held
     * by another thread at fork time; reinitialise it,
     * drop learned peers (parent's mappings), and never
     * unlink bound paths the parent still owns. */
    pthread_mutex_init(&g_lock, NULL);
    memset(g_peers, 0, sizeof(g_peers));
    g_retired_count = 0;
    g_fork_child = 1;
}

static void resolve_once(void) {
    real_bind_p = (bind_fn)dlsym(RTLD_NEXT, "bind");
    real_connect_p = (connect_fn)dlsym(RTLD_NEXT, "connect");
    real_accept_p = (accept_fn)dlsym(RTLD_NEXT, "accept");
    real_accept4_p = (accept4_fn)dlsym(RTLD_NEXT, "accept4");
    real_close_p = (close_fn)dlsym(RTLD_NEXT, "close");
    real_close_range_p =
        (close_range_fn)dlsym(RTLD_NEXT, "close_range");
    real_closefrom_p = (closefrom_fn)dlsym(RTLD_NEXT, "closefrom");
    real_dup_p = (dup_fn)dlsym(RTLD_NEXT, "dup");
    real_dup2_p = (dup2_fn)dlsym(RTLD_NEXT, "dup2");
    real_dup3_p = (dup3_fn)dlsym(RTLD_NEXT, "dup3");
    real_fcntl_p = (fcntl_fn)dlsym(RTLD_NEXT, "fcntl");
    real_getsockname_p = (getsockname_fn)dlsym(RTLD_NEXT, "getsockname");
    real_getpeername_p = (getpeername_fn)dlsym(RTLD_NEXT, "getpeername");
    real_setsockopt_p = (setsockopt_fn)dlsym(RTLD_NEXT, "setsockopt");
    real_getsockopt_p = (getsockopt_fn)dlsym(RTLD_NEXT, "getsockopt");
    real_sendto_p = (sendto_fn)dlsym(RTLD_NEXT, "sendto");
    real_recvfrom_p = (recvfrom_fn)dlsym(RTLD_NEXT, "recvfrom");
    real_sendmsg_p = (sendmsg_fn)dlsym(RTLD_NEXT, "sendmsg");
    real_recvmsg_p = (recvmsg_fn)dlsym(RTLD_NEXT, "recvmsg");
    real_socket_p = (socket_fn)dlsym(RTLD_NEXT, "socket");
    pthread_atfork(NULL, NULL, icy_atfork_child);
    const char *dir = getenv("ICY_UNIX_DIR");
    if (dir && dir[0] && strlen(dir) < sizeof(g_dir) - 32) {
        struct stat st;
        /* Valid dir only: exists, a real directory, not a
         * symlink (the app creates it 0700; a symlinked dir
         * could redirect sockets outside app-private
         * storage). Anything else leaves g_dir_ok=0 and
         * loopback binds fail closed below. */
        if (lstat(dir, &st) == 0 && S_ISDIR(st.st_mode)) {
            strncpy(g_dir, dir, sizeof(g_dir) - 1);
            g_dir[sizeof(g_dir) - 1] = '\0';
            g_dir_ok = 1;
        }
    }
}

/* Lazy, thread-safe symbol resolution; never dereference a
 * possibly-NULL real symbol. Preserves the caller's errno. */
static void resolve(void) {
    static pthread_once_t once = PTHREAD_ONCE_INIT;
    int saved = errno;
    pthread_once(&once, resolve_once);
    errno = saved;
}

__attribute__((constructor)) static void icy_shim_init(void) {
    resolve();
}

static int sock_type(int fd) {
    int type = 0;
    socklen_t len = sizeof(type);
    if (real_getsockopt_p &&
        real_getsockopt_p(fd, SOL_SOCKET, SO_TYPE, &type, &len) == 0)
        return type & 0xf;
    return -1;
}

static int sock_domain(int fd) {
    int domain = -1;
    socklen_t len = sizeof(domain);
    if (real_getsockopt_p &&
        real_getsockopt_p(fd, SOL_SOCKET, SO_DOMAIN, &domain, &len) == 0)
        return domain;
    return -1;
}

enum addr_class { ADDR_OTHER = 0, ADDR_LOOPBACK, ADDR_WILDCARD };

/* Parse an AF_INET/AF_INET6 address (incl. ::1, :: and
 * v4-mapped forms). Returns port or -1 when not an IP
 * address; *cls receives the classification. */
static int ip_port(const struct sockaddr *addr, socklen_t len,
                   enum addr_class *cls) {
    *cls = ADDR_OTHER;
    if (!addr)
        return -1;
    if (addr->sa_family == AF_INET) {
        if (len < (socklen_t)sizeof(struct sockaddr_in))
            return -1;
        const struct sockaddr_in *sin =
            (const struct sockaddr_in *)addr;
        uint32_t host = ntohl(sin->sin_addr.s_addr);
        if (host == 0)
            *cls = ADDR_WILDCARD;
        else if ((host >> 24) == 127)
            *cls = ADDR_LOOPBACK;
        return ntohs(sin->sin_port);
    }
    if (addr->sa_family == AF_INET6) {
        if (len < (socklen_t)sizeof(struct sockaddr_in6))
            return -1;
        const struct sockaddr_in6 *sin6 =
            (const struct sockaddr_in6 *)addr;
        const uint8_t *b = sin6->sin6_addr.s6_addr;
        static const uint8_t loop6[16] =
            {0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1};
        static const uint8_t wild6[16] = {0};
        if (memcmp(b, loop6, 16) == 0)
            *cls = ADDR_LOOPBACK;
        else if (memcmp(b, wild6, 16) == 0)
            *cls = ADDR_WILDCARD;
        else if (memcmp(b, "\0\0\0\0\0\0\0\0\0\0\xff\xff", 12) == 0) {
            /* v4-mapped ::ffff:a.b.c.d */
            if (b[12] == 127)
                *cls = ADDR_LOOPBACK;
            else if (b[12] == 0 && b[13] == 0 && b[14] == 0 &&
                     b[15] == 0)
                *cls = ADDR_WILDCARD;
        }
        return ntohs(sin6->sin6_port);
    }
    return -1;
}

static int make_path(char *out, size_t outsz, const char *kind,
                     int port) {
    int n = snprintf(out, outsz, "%s/%s-%d.sock", g_dir, kind, port);
    return (n > 0 && (size_t)n < outsz) ? 0 : -1;
}

static int fill_un(struct sockaddr_un *un, const char *path) {
    size_t plen = strlen(path);
    if (plen >= sizeof(un->sun_path))
        return -1;
    memset(un, 0, sizeof(*un));
    un->sun_family = AF_UNIX;
    memcpy(un->sun_path, path, plen + 1);
    return 0;
}

static void fill_in(struct sockaddr *addr, socklen_t *len, int port) {
    struct sockaddr_in sin;
    memset(&sin, 0, sizeof(sin));
    sin.sin_family = AF_INET;
    sin.sin_addr.s_addr = htonl(0x7f000001u);
    sin.sin_port = htons((uint16_t)port);
    if (addr && len) {
        socklen_t n = *len < (socklen_t)sizeof(sin)
                          ? *len
                          : (socklen_t)sizeof(sin);
        memcpy(addr, &sin, n);
        *len = sizeof(sin);
    }
}

/* Caller holds g_lock. */
static struct fd_node *find_node(int fd) {
    if (fd < 0)
        return NULL;
    for (struct fd_node *n = g_fds[(unsigned)fd % FD_BUCKETS]; n;
         n = n->next)
        if (n->fd == fd)
            return n;
    return NULL;
}

/* Caller holds g_lock. Returns the node (created empty when
 * missing) or NULL on allocation failure. */
static struct fd_node *ensure_node(int fd) {
    struct fd_node *n = find_node(fd);
    if (n || fd < 0)
        return n;
    n = (struct fd_node *)calloc(1, sizeof(*n));
    if (!n)
        return NULL;
    n->fd = fd;
    unsigned b = (unsigned)fd % FD_BUCKETS;
    n->next = g_fds[b];
    g_fds[b] = n;
    return n;
}

/* Caller holds g_lock. */
static void drop_node(int fd) {
    if (fd < 0)
        return;
    unsigned b = (unsigned)fd % FD_BUCKETS;
    struct fd_node **pp = &g_fds[b];
    while (*pp) {
        if ((*pp)->fd == fd) {
            struct fd_node *dead = *pp;
            *pp = dead->next;
            free(dead);
            return;
        }
        pp = &(*pp)->next;
    }
}

/* Reserve a table slot before converting fd, so a later
 * record() cannot fail after the fd already became a Unix
 * socket. Returns 0 on success. */
static int reserve_entry(int fd) {
    pthread_mutex_lock(&g_lock);
    int ok = ensure_node(fd) != NULL;
    pthread_mutex_unlock(&g_lock);
    return ok ? 0 : -1;
}

/* Identity of the socket file at path, or ino=0 when it
 * cannot be proven (missing, not a socket, symlink). */
static void path_identity(const char *path, dev_t *dev, ino_t *ino) {
    struct stat st;
    *dev = 0;
    *ino = 0;
    if (path && path[0] && lstat(path, &st) == 0 &&
        S_ISSOCK(st.st_mode)) {
        *dev = st.st_dev;
        *ino = st.st_ino;
    }
}

/* Unlink path only when it is still the exact socket file
 * (dev+ino) we bound. Unknown identity (ino==0), a fork
 * child, or a replacement file: never unlink. */
/* ino == 0 = unknown: never unlink */
static void unlink_verified(const char *path, dev_t dev, ino_t ino) {
    if (!path || !path[0] || ino == 0 || g_fork_child)
        return;
    dev_t d;
    ino_t i;
    path_identity(path, &d, &i);
    if (i != 0 && d == dev && i == ino)
        unlink(path);
}

static int record(int fd, int kind, int port, const char *path,
                  const char *peer_path, int peer_port) {
    dev_t dev = 0;
    ino_t ino = 0;
    if (path)
        path_identity(path, &dev, &ino);
    pthread_mutex_lock(&g_lock);
    struct fd_node *n = ensure_node(fd);
    if (n) {
        memset(&n->c, 0, sizeof(n->c));
        n->c.kind = kind;
        n->c.port = port;
        n->c.peer_port = peer_port;
        n->c.path_dev = dev;
        n->c.path_ino = ino;
        if (path)
            strncpy(n->c.path, path, sizeof(n->c.path) - 1);
        if (peer_path)
            strncpy(n->c.peer_path, peer_path,
                    sizeof(n->c.peer_path) - 1);
    }
    pthread_mutex_unlock(&g_lock);
    return n ? 0 : -1;
}

/* Restore a saved entry verbatim (dup2/dup3 failure). */
static void restore_conv(int fd, const struct conv *c) {
    pthread_mutex_lock(&g_lock);
    struct fd_node *n = ensure_node(fd);
    if (n)
        n->c = *c;
    pthread_mutex_unlock(&g_lock);
}

static int lookup_raw(int fd, struct conv *out) {
    pthread_mutex_lock(&g_lock);
    struct fd_node *n = find_node(fd);
    int ok = n && n->c.kind != CONV_NONE;
    if (ok)
        *out = n->c;
    pthread_mutex_unlock(&g_lock);
    return ok;
}

/* Lookup with validation: a converted fd is an AF_UNIX
 * socket of the recorded type. Anything else means the fd
 * was closed behind our back (raw syscall) and reused --
 * drop the stale entry and never apply its state (no
 * synthetic names, no unlink of a path we may not own). */
static int lookup(int fd, struct conv *out) {
    if (!lookup_raw(fd, out))
        return 0;
    int want_type = (out->kind == CONV_TCP_LISTEN ||
                     out->kind == CONV_TCP_CONN)
                        ? SOCK_STREAM
                        : SOCK_DGRAM;
    if (sock_domain(fd) != AF_UNIX || sock_type(fd) != want_type) {
        pthread_mutex_lock(&g_lock);
        drop_node(fd);
        pthread_mutex_unlock(&g_lock);
        return 0;
    }
    return 1;
}

/* Replace fd's socket with the prepared Unix socket nfd,
 * preserving O_NONBLOCK and FD_CLOEXEC. On success nfd is
 * closed (dup2'ed over fd); on failure nfd stays open and
 * the caller must close it. */
static int replace_fd(int fd, int nfd) {
    int fl = real_fcntl_p ? real_fcntl_p(fd, F_GETFL, 0) : -1;
    int fdfl = real_fcntl_p ? real_fcntl_p(fd, F_GETFD, 0) : -1;
    /* Best-effort sockopt preservation across the family
     * swap: buffer sizes and timeouts set before bind/
     * connect carry over; exotic options may not (see
     * header residuals). */
    int rcvbuf = -1, sndbuf = -1;
    struct timeval rcvtimeo, sndtimeo;
    socklen_t olen;
    int have_rcvtimeo = 0, have_sndtimeo = 0;
    if (real_getsockopt_p) {
        olen = sizeof(rcvbuf);
        if (real_getsockopt_p(fd, SOL_SOCKET, SO_RCVBUF,
                              &rcvbuf, &olen) != 0)
            rcvbuf = -1;
        olen = sizeof(sndbuf);
        if (real_getsockopt_p(fd, SOL_SOCKET, SO_SNDBUF,
                              &sndbuf, &olen) != 0)
            sndbuf = -1;
        olen = sizeof(rcvtimeo);
        have_rcvtimeo = real_getsockopt_p(
            fd, SOL_SOCKET, SO_RCVTIMEO, &rcvtimeo, &olen) == 0;
        olen = sizeof(sndtimeo);
        have_sndtimeo = real_getsockopt_p(
            fd, SOL_SOCKET, SO_SNDTIMEO, &sndtimeo, &olen) == 0;
    }
    if (!real_dup2_p || real_dup2_p(nfd, fd) < 0)
        return -1;
    if (real_close_p)
        real_close_p(nfd);
    if (fl >= 0 && real_fcntl_p)
        real_fcntl_p(fd, F_SETFL, fl);
    if (fdfl >= 0 && real_fcntl_p)
        real_fcntl_p(fd, F_SETFD, fdfl);
    if (real_setsockopt_p) {
        if (rcvbuf > 0)
            real_setsockopt_p(fd, SOL_SOCKET, SO_RCVBUF,
                              &rcvbuf, sizeof(rcvbuf));
        if (sndbuf > 0)
            real_setsockopt_p(fd, SOL_SOCKET, SO_SNDBUF,
                              &sndbuf, sizeof(sndbuf));
        if (have_rcvtimeo)
            real_setsockopt_p(fd, SOL_SOCKET, SO_RCVTIMEO,
                              &rcvtimeo, sizeof(rcvtimeo));
        if (have_sndtimeo)
            real_setsockopt_p(fd, SOL_SOCKET, SO_SNDTIMEO,
                              &sndtimeo, sizeof(sndtimeo));
    }
    return 0;
}

/* Caller holds g_lock. True when `port` is presented for
 * anything else (learned peer, retired peer, tracked bound
 * or own/peer port), so it must not be handed out again. */
static int port_presented_locked(int port) {
    for (int i = 0; i < MAX_PEERS; i++)
        if (g_peers[i].path[0] && g_peers[i].port == port)
            return 1;
    for (int i = 0; i < g_retired_count; i++)
        if (g_retired[i] == port)
            return 1;
    for (int i = 0; i < FD_BUCKETS; i++)
        for (struct fd_node *n = g_fds[i]; n; n = n->next)
            if (n->c.kind != CONV_NONE &&
                (n->c.port == port || n->c.peer_port == port))
                return 1;
    return 0;
}

static int port_presented(int port) {
    pthread_mutex_lock(&g_lock);
    int r = port_presented_locked(port);
    pthread_mutex_unlock(&g_lock);
    return r;
}

/* Relay/listener synthetic binds: 32768-44999 only, and
 * never a port already presented as peer/own, nor one
 * whose relay file already exists. */
static int pick_synthetic_port(const char *kind) {
    unsigned seed = (unsigned)getpid() * 2654435761u +
                    atomic_fetch_add(&g_counter, 1u) * 40503u;
    for (int i = 0; i < 512; i++) {
        int port = 32768 + (int)((seed + (unsigned)i * 7919u) % 12232u);
        char path[PATH_BUF];
        if (make_path(path, sizeof(path), kind, port) != 0)
            continue;
        if (access(path, F_OK) == 0)
            continue;
        if (port_presented(port))
            continue;
        return port;
    }
    return -1;
}

/* Connection own port: 55000-60999, disjoint from relay
 * and learned-peer namespaces, cross-checked against
 * presented ports and existing relay files. */
static int alloc_own_port(void) {
    unsigned seed = (unsigned)getpid() * 2246822519u +
                    atomic_fetch_add(&g_counter, 1u) * 3266489917u;
    for (int i = 0; i < 1024; i++) {
        int port = 55000 + (int)((seed + (unsigned)i * 7919u) % 6000u);
        char path[PATH_BUF];
        if (port_presented(port))
            continue;
        if (make_path(path, sizeof(path), "tcp", port) == 0 &&
            access(path, F_OK) == 0)
            continue;
        if (make_path(path, sizeof(path), "udp", port) == 0 &&
            access(path, F_OK) == 0)
            continue;
        return port;
    }
    return -1;
}

/* Accepted stream peer port: 61000-65535, unique among
 * presented ports (monotonic scan from a moving cursor so
 * a just-closed peer port is not immediately reused). */
static int alloc_accept_peer_port(void) {
    static _Atomic unsigned cursor = 0;
    unsigned start = atomic_fetch_add(&cursor, 1u);
    for (int i = 0; i < 4536; i++) {
        int port = 61000 + (int)((start + (unsigned)i) % 4536u);
        if (!port_presented(port))
            return port;
    }
    return -1;
}

/* Unique datagram return-path name with a random suffix.
 * Never unlinked before bind: a collision fails the bind
 * and the caller retries with a fresh name. */
static int make_cli_path(char *out, size_t outsz) {
    uint64_t rnd = 0;
    ssize_t got = getrandom(&rnd, sizeof(rnd), 0);
    if (got != (ssize_t)sizeof(rnd)) {
        rnd = ((uint64_t)(unsigned)getpid() << 32) ^
              atomic_fetch_add(&g_counter, 1u) * 2654435761u;
    }
    int n = snprintf(out, outsz, "%s/cli-%d-%016llx.sock", g_dir,
                     (int)getpid(), (unsigned long long)rnd);
    return (n > 0 && (size_t)n < outsz) ? 0 : -1;
}

/* Bind a fresh AF_UNIX socket of `type` at `path`, chmod
 * 0600. Never unlinks an existing file. On chmod failure
 * the socket we just created is closed and its own path
 * unlinked. Returns the fd or -1 with errno set. */
static int bind_unix_fresh(int type, const char *path) {
    int nfd = real_socket_p(AF_UNIX, type, 0);
    if (nfd < 0)
        return -1;
    struct sockaddr_un un;
    if (fill_un(&un, path) != 0) {
        real_close_p(nfd);
        errno = ENAMETOOLONG;
        return -1;
    }
    if (real_bind_p(nfd, (struct sockaddr *)&un, sizeof(un)) != 0) {
        int e = errno;
        real_close_p(nfd);
        errno = e;
        return -1;
    }
    dev_t dev;
    ino_t ino;
    path_identity(path, &dev, &ino);
    if (ino == 0) {
        /* Cannot prove which file we bound: fail closed.
         * The socket we just created is closed; its path
         * is removed only if it is a socket file (it is
         * the one we just bound, barring a same-UID race
         * inside the 0700 dir -- see header residuals). */
        real_close_p(nfd);
        struct stat st;
        if (lstat(path, &st) == 0 && S_ISSOCK(st.st_mode))
            unlink(path);
        errno = EIO;
        return -1;
    }
    if (chmod(path, 0600) != 0) {
        int e = errno;
        real_close_p(nfd);
        unlink_verified(path, dev, ino);
        errno = e;
        return -1;
    }
    dev_t dev2;
    ino_t ino2;
    path_identity(path, &dev2, &ino2);
    if (dev2 != dev || ino2 != ino) {
        /* Path swapped between bind and chmod: not ours. */
        real_close_p(nfd);
        errno = EIO;
        return -1;
    }
    return nfd;
}

int bind(int fd, const struct sockaddr *addr, socklen_t len) {
    int saved = errno;
    resolve();
    if (!real_bind_p) {
        errno = ENOSYS;
        return -1;
    }
    enum addr_class cls;
    int port = ip_port(addr, len, &cls);
    if (port < 0)
        return real_bind_p(fd, addr, len);
    /* Already converted: a second bind is EINVAL (kernel
     * semantics for a bound socket) and must not create
     * or leak another socket file. */
    struct conv existing;
    if (g_dir_ok && lookup(fd, &existing)) {
        errno = EINVAL;
        return -1;
    }
    int type = sock_type(fd);
    int stream = type == SOCK_STREAM;
    int dgram = type == SOCK_DGRAM;
    if (!stream && !dgram)
        return real_bind_p(fd, addr, len);
    int domain = sock_domain(fd);
    if (domain != AF_INET && domain != AF_INET6)
        return real_bind_p(fd, addr, len); /* e.g. AF_UNIX fd */
    if (stream && cls == ADDR_OTHER) {
        /* Explicit non-loopback stream bind in a shimmed
         * process: a real interface listener must never
         * appear. Fail closed. */
        errno = EADDRNOTAVAIL;
        return -1;
    }
    if (dgram && cls != ADDR_LOOPBACK) {
        if (port == 0) {
            /* Port-0 wildcard/specific datagram = egress
             * socket shape (ephemeral source); leave it. */
            return real_bind_p(fd, addr, len);
        }
        /* Nonzero-port wildcard/specific datagram bind
         * would create a real unauthenticated UDP
         * listener on that interface: fail closed, like
         * the stream specific bind above. */
        errno = EADDRNOTAVAIL;
        return -1;
    }
    /* Already bound to a real address (nonzero port, or a
     * Unix path): conversion would silently drop that
     * binding. Kernel bind() would fail EINVAL; so do we.
     * (A wildcard port-0 binding is indistinguishable from
     * fresh via getsockname -- header residual.) */
    {
        struct sockaddr_storage bound;
        socklen_t bl = sizeof(bound);
        memset(&bound, 0, sizeof(bound));
        if (real_getsockname_p &&
            real_getsockname_p(fd, (struct sockaddr *)&bound,
                               &bl) == 0) {
            enum addr_class bcls;
            int bport = ip_port((struct sockaddr *)&bound, bl,
                                &bcls);
            if (bport > 0) {
                errno = EINVAL;
                return -1;
            }
        }
    }
    /* Convert: stream loopback/wildcard, datagram loopback. */
    if (!g_dir_ok || !real_socket_p || !real_close_p) {
        /* Shim loaded but no valid ICY_UNIX_DIR: fail closed
         * instead of binding a real loopback listener. */
        errno = EADDRNOTAVAIL;
        return -1;
    }
    if (reserve_entry(fd) != 0) {
        errno = ENOMEM;
        return -1;
    }
    const char *kind = stream ? "tcp" : "udp";
    int want_port = port;
    for (int attempt = 0; attempt < 64; attempt++) {
        if (want_port == 0) {
            port = pick_synthetic_port(kind);
            if (port < 0) {
                errno = EADDRNOTAVAIL;
                return -1;
            }
        } else {
            port = want_port;
        }
        char path[PATH_BUF];
        if (make_path(path, sizeof(path), kind, port) != 0) {
            errno = ENAMETOOLONG;
            return -1;
        }
        int nfd = bind_unix_fresh(type, path);
        if (nfd < 0) {
            /* Existing file: EADDRINUSE, never stolen.
             * Port-0 binds retry a fresh synthetic port. */
            if (errno == EADDRINUSE && want_port == 0)
                continue;
            return -1;
        }
        dev_t pdev;
        ino_t pino;
        path_identity(path, &pdev, &pino);
        if (replace_fd(fd, nfd) != 0) {
            int e = errno;
            real_close_p(nfd); /* no fd leak */
            unlink_verified(path, pdev, pino);
            errno = e;
            return -1;
        }
        if (record(fd, stream ? CONV_TCP_LISTEN : CONV_UDP_BOUND,
                   port, path, NULL, 0) != 0) {
            /* Slot was reserved, so this is unreachable in
             * practice; fail closed rather than leave an
             * untracked Unix listener. */
            unlink_verified(path, pdev, pino);
            errno = ENOMEM;
            return -1;
        }
        errno = saved;
        return 0;
    }
    errno = EADDRINUSE;
    return -1;
}

int connect(int fd, const struct sockaddr *addr, socklen_t len) {
    resolve();
    if (!real_connect_p) {
        errno = ENOSYS;
        return -1;
    }
    enum addr_class cls;
    int port = ip_port(addr, len, &cls);
    /* Already converted fd: handle in place, never replace
     * it (which would leak the previous cli/relay path
     * and lose the own address). */
    struct conv existing;
    if (g_dir_ok && lookup(fd, &existing)) {
        if (existing.kind == CONV_TCP_LISTEN ||
            existing.kind == CONV_TCP_CONN) {
            errno = existing.kind == CONV_TCP_CONN ? EISCONN
                                                    : EINVAL;
            return -1;
        }
        /* Converted datagram (bound relay or cli conn). */
        if (addr && addr->sa_family == AF_UNSPEC) {
            /* Disconnect: keep own path/port, clear peer. */
            int rc = real_connect_p(fd, addr, len);
            if (rc == 0) {
                struct conv updated = existing;
                updated.kind = CONV_UDP_CONN;
                updated.peer_port = 0;
                updated.peer_path[0] = '\0';
                restore_conv(fd, &updated);
            }
            return rc;
        }
        if (port <= 0 || cls != ADDR_LOOPBACK) {
            errno = ECONNREFUSED; /* never real UDP from here */
            return -1;
        }
        char path[PATH_BUF];
        if (make_path(path, sizeof(path), "udp", port) != 0 ||
            access(path, F_OK) != 0) {
            errno = ECONNREFUSED;
            return -1;
        }
        struct sockaddr_un un;
        fill_un(&un, path);
        int rc = real_connect_p(fd, (struct sockaddr *)&un,
                                sizeof(un));
        if (rc == 0) {
            /* Preserve own path (relay or cli-*) and own
             * port across (re)connect: no previous cli
             * file is leaked or orphaned. */
            struct conv updated = existing;
            updated.kind = CONV_UDP_CONN;
            updated.peer_port = port;
            strncpy(updated.peer_path, path,
                    sizeof(updated.peer_path) - 1);
            updated.peer_path[sizeof(updated.peer_path) - 1] = '\0';
            restore_conv(fd, &updated);
        }
        return rc;
    }
    if (port <= 0 || cls != ADDR_LOOPBACK || !g_dir_ok)
        return real_connect_p(fd, addr, len);
    int type = sock_type(fd);
    int stream = type == SOCK_STREAM;
    int dgram = type == SOCK_DGRAM;
    if (!stream && !dgram)
        return real_connect_p(fd, addr, len);
    int domain = sock_domain(fd);
    if (domain != AF_INET && domain != AF_INET6)
        return real_connect_p(fd, addr, len);
    char path[PATH_BUF];
    if (make_path(path, sizeof(path), stream ? "tcp" : "udp", port) != 0)
        return real_connect_p(fd, addr, len);
    if (access(path, F_OK) != 0)
        return real_connect_p(fd, addr, len); /* genuine local svc */
    /* Own presented port: a real pre-bound source port is
     * preserved as the presented own port; otherwise a
     * synthetic own-namespace port is allocated. */
    int own_port = 0;
    {
        struct sockaddr_storage bound;
        socklen_t bl = sizeof(bound);
        memset(&bound, 0, sizeof(bound));
        if (real_getsockname_p &&
            real_getsockname_p(fd, (struct sockaddr *)&bound,
                               &bl) == 0) {
            enum addr_class bcls;
            int bport = ip_port((struct sockaddr *)&bound, bl,
                                &bcls);
            if (bport > 0)
                own_port = bport;
        }
    }
    if (own_port == 0) {
        own_port = alloc_own_port();
        if (own_port < 0) {
            errno = EADDRNOTAVAIL;
            return -1;
        }
    }
    if (!real_socket_p || !real_close_p || reserve_entry(fd) != 0) {
        errno = ENOMEM;
        return -1;
    }
    int nfd = real_socket_p(AF_UNIX, type, 0);
    if (nfd < 0)
        return -1;
    char own[PATH_BUF] = "";
    if (dgram) {
        /* Datagram replies need a bound return path: unique
         * random name, never pre-unlinked, collision
         * retries with a fresh name. */
        int bound = 0;
        for (int attempt = 0; attempt < 16 && !bound; attempt++) {
            if (make_cli_path(own, sizeof(own)) != 0) {
                real_close_p(nfd);
                errno = ENAMETOOLONG;
                return -1;
            }
            struct sockaddr_un un_own;
            if (fill_un(&un_own, own) != 0) {
                real_close_p(nfd);
                errno = ENAMETOOLONG;
                return -1;
            }
            if (real_bind_p(nfd, (struct sockaddr *)&un_own,
                            sizeof(un_own)) == 0) {
                bound = 1;
            } else if (errno != EADDRINUSE) {
                int e = errno;
                real_close_p(nfd);
                errno = e;
                return -1;
            }
        }
        if (!bound) {
            real_close_p(nfd);
            errno = EADDRINUSE;
            return -1;
        }
        dev_t odev;
        ino_t oino;
        path_identity(own, &odev, &oino);
        if (oino == 0 || chmod(own, 0600) != 0) {
            int e = oino == 0 ? EIO : errno;
            real_close_p(nfd);
            unlink_verified(own, odev, oino);
            errno = e;
            return -1;
        }
        dev_t odev2;
        ino_t oino2;
        path_identity(own, &odev2, &oino2);
        if (odev2 != odev || oino2 != oino) {
            real_close_p(nfd);
            errno = EIO;
            return -1;
        }
    }
    dev_t own_dev = 0;
    ino_t own_ino = 0;
    if (own[0])
        path_identity(own, &own_dev, &own_ino);
    struct sockaddr_un un;
    fill_un(&un, path);
    /* Preserve nonblocking across the swap: set it on nfd
     * before connect so EINPROGRESS semantics match. */
    int fl = real_fcntl_p ? real_fcntl_p(fd, F_GETFL, 0) : -1;
    if (fl >= 0 && (fl & O_NONBLOCK) && real_fcntl_p)
        real_fcntl_p(nfd, F_SETFL, fl);
    int rc = real_connect_p(nfd, (struct sockaddr *)&un, sizeof(un));
    int e = errno;
    if (rc != 0 && e != EINPROGRESS && e != EAGAIN && e != EWOULDBLOCK) {
        real_close_p(nfd);
        if (own[0])
            unlink_verified(own, own_dev, own_ino);
        errno = e;
        return -1;
    }
    if (replace_fd(fd, nfd) != 0) {
        int e2 = errno;
        real_close_p(nfd); /* no fd leak */
        if (own[0])
            unlink_verified(own, own_dev, own_ino);
        errno = e2;
        return -1;
    }
    record(fd, stream ? CONV_TCP_CONN : CONV_UDP_CONN, own_port,
           own[0] ? own : NULL, path, port);
    errno = e;
    return rc;
}

static int accept_common(int fd, struct sockaddr *addr, socklen_t *len,
                         int flags, int use4) {
    resolve();
    if (use4 ? !real_accept4_p : !real_accept_p) {
        errno = ENOSYS;
        return -1;
    }
    /* The kernel shrinks *len to the Unix peer size (2 for an
     * unnamed peer); remember the caller's capacity so the
     * synthetic sockaddr_in can be written in full. */
    socklen_t capacity = len ? *len : 0;
    int nfd = use4 ? real_accept4_p(fd, addr, len, flags)
                   : real_accept_p(fd, addr, len);
    int e = errno;
    if (len)
        *len = capacity;
    if (nfd < 0 || !g_dir_ok) {
        errno = e;
        return nfd;
    }
    struct conv c;
    if (lookup(fd, &c) && c.kind == CONV_TCP_LISTEN) {
        int peer_port = alloc_accept_peer_port();
        if (peer_port < 0) {
            if (real_close_p)
                real_close_p(nfd);
            errno = EMFILE;
            return -1;
        }
        if (record(nfd, CONV_TCP_CONN, c.port, NULL, NULL,
                   peer_port) != 0) {
            /* Untracked accepted fd would misreport names;
             * fail closed. */
            if (real_close_p)
                real_close_p(nfd);
            errno = EMFILE;
            return -1;
        }
        if (addr && len)
            fill_in(addr, len, peer_port);
    }
    errno = e;
    return nfd;
}

int accept(int fd, struct sockaddr *addr, socklen_t *len) {
    return accept_common(fd, addr, len, 0, 0);
}

int accept4(int fd, struct sockaddr *addr, socklen_t *len, int flags) {
    return accept_common(fd, addr, len, flags, 1);
}

int getsockname(int fd, struct sockaddr *addr, socklen_t *len) {
    resolve();
    struct conv c;
    if (g_dir_ok && lookup(fd, &c)) {
        /* All converted kinds, UDP conns included: report
         * the bound/synthetic own port, never leak the
         * cli-*.sock path via the real getsockname. */
        fill_in(addr, len, c.port);
        return 0;
    }
    if (!real_getsockname_p) {
        errno = ENOSYS;
        return -1;
    }
    return real_getsockname_p(fd, addr, len);
}

int getpeername(int fd, struct sockaddr *addr, socklen_t *len) {
    resolve();
    struct conv c;
    if (g_dir_ok && lookup(fd, &c) &&
        (c.kind == CONV_TCP_CONN || c.kind == CONV_UDP_CONN)) {
        if (c.peer_port == 0) {
            errno = ENOTCONN; /* disconnected datagram */
            return -1;
        }
        fill_in(addr, len, c.peer_port);
        return 0;
    }
    if (!real_getpeername_p) {
        errno = ENOSYS;
        return -1;
    }
    return real_getpeername_p(fd, addr, len);
}

int setsockopt(int fd, int level, int optname, const void *optval,
               socklen_t optlen) {
    resolve();
    if (!real_setsockopt_p) {
        errno = ENOSYS;
        return -1;
    }
    struct conv c;
    if (g_dir_ok && lookup(fd, &c)) {
        if (level == IPPROTO_TCP || level == IPPROTO_IP ||
            level == IPPROTO_IPV6)
            return 0; /* meaningless on Unix; fake success */
        int rc = real_setsockopt_p(fd, level, optname, optval, optlen);
        if (rc != 0 && level == SOL_SOCKET &&
            (optname == SO_KEEPALIVE || optname == SO_REUSEADDR ||
             optname == SO_REUSEPORT))
            return 0;
        return rc;
    }
    return real_setsockopt_p(fd, level, optname, optval, optlen);
}

int getsockopt(int fd, int level, int optname, void *optval,
               socklen_t *optlen) {
    resolve();
    if (!real_getsockopt_p) {
        errno = ENOSYS;
        return -1;
    }
    struct conv c;
    if (g_dir_ok && lookup(fd, &c) && level == SOL_SOCKET &&
        optname == SO_DOMAIN && optval && optlen &&
        *optlen >= (socklen_t)sizeof(int)) {
        *(int *)optval = AF_INET;
        *optlen = sizeof(int);
        return 0;
    }
    return real_getsockopt_p(fd, level, optname, optval, optlen);
}

/* Caller holds g_lock. True when another tracked fd still
 * owns `path` (a dup), so it must not be unlinked yet. */
static int path_shared_locked(const char *path) {
    for (int i = 0; i < FD_BUCKETS; i++)
        for (struct fd_node *n = g_fds[i]; n; n = n->next)
            if (n->c.kind != CONV_NONE && n->c.path[0] &&
                strcmp(n->c.path, path) == 0)
                return 1;
    return 0;
}

struct path_entry {
    char path[PATH_BUF];
    dev_t dev;
    ino_t ino;
};

/* Forget fd's entry; fills *out with the bound path +
 * identity to unlink when no other tracked fd owns it.
 * Returns 1 when *out should be unlinked (verified). */
static int forget_fd(int fd, struct path_entry *out) {
    pthread_mutex_lock(&g_lock);
    struct fd_node *n = find_node(fd);
    int unlink_it = 0;
    if (n && n->c.kind != CONV_NONE && n->c.path[0]) {
        memset(out, 0, sizeof(*out));
        memcpy(out->path, n->c.path, PATH_BUF);
        out->dev = n->c.path_dev;
        out->ino = n->c.path_ino;
        drop_node(fd);
        unlink_it = !path_shared_locked(out->path);
    } else {
        drop_node(fd);
    }
    pthread_mutex_unlock(&g_lock);
    return unlink_it;
}

int close(int fd) {
    resolve();
    if (!real_close_p) {
        errno = ENOSYS;
        return -1;
    }
    struct conv c;
    if (g_dir_ok && lookup(fd, &c)) {
        /* Validated converted fd: forget before close so a
         * reused fd number can never inherit the entry. */
        struct path_entry pe;
        int unlink_it = forget_fd(fd, &pe);
        int rc = real_close_p(fd);
        int e = errno;
        if (unlink_it)
            unlink_verified(pe.path, pe.dev, pe.ino);
        errno = e;
        return rc;
    }
    /* Untracked or stale (lookup dropped it): plain close,
     * no path is touched. */
    return real_close_p(fd);
}

/* Forget every tracked fd in [lo, hi], collecting bound
 * paths (with identity) that become unowned into a
 * dynamically grown list -- no fixed cap. On allocation
 * failure the not-yet-collected entries are LEFT in the
 * table and *oom is set; the caller scrubs them after the
 * real close (paths leak, state never goes stale) and
 * reports ENOMEM. Returns the list (free() it) and count. */
static struct path_entry *forget_range(unsigned int lo,
                                       unsigned int hi,
                                       int *count_out, int *oom) {
    struct path_entry *paths = NULL;
    int count = 0, cap = 0;
    *oom = 0;
    pthread_mutex_lock(&g_lock);
    for (int i = 0; i < FD_BUCKETS && !*oom; i++) {
        struct fd_node **pp = &g_fds[i];
        while (*pp) {
            struct fd_node *n = *pp;
            if (n->fd >= 0 && (unsigned)n->fd >= lo &&
                (unsigned)n->fd <= hi) {
                if (n->c.kind != CONV_NONE && n->c.path[0]) {
                    if (count == cap) {
                        int ncap = cap ? cap * 2 : 16;
                        struct path_entry *np = (struct path_entry *)
                            realloc(paths,
                                    (size_t)ncap * sizeof(*np));
                        if (!np) {
                            *oom = 1;
                            break; /* leave this + rest tracked */
                        }
                        paths = np;
                        cap = ncap;
                    }
                    memset(&paths[count], 0, sizeof(paths[count]));
memcpy(paths[count].path, n->c.path, PATH_BUF);
                    paths[count].dev = n->c.path_dev;
                    paths[count].ino = n->c.path_ino;
                    count++;
                }
                *pp = n->next;
                free(n);
            } else {
                pp = &n->next;
            }
        }
    }
    /* Drop duplicates and paths still owned outside range. */
    int kept = 0;
    for (int i = 0; i < count; i++) {
        if (path_shared_locked(paths[i].path))
            continue;
        int dup = 0;
        for (int j = 0; j < kept; j++)
            if (strcmp(paths[j].path, paths[i].path) == 0 &&
                paths[j].dev == paths[i].dev &&
                paths[j].ino == paths[i].ino)
                dup = 1;
        if (!dup)
            paths[kept++] = paths[i];
    }
    pthread_mutex_unlock(&g_lock);
    *count_out = kept;
    return paths;
}

/* Drop any remaining tracked entries in [lo, hi] without
 * unlinking (OOM path: leak the socket files rather than
 * leave stale state a reused fd could inherit). */
static void scrub_range(unsigned int lo, unsigned int hi) {
    pthread_mutex_lock(&g_lock);
    for (int i = 0; i < FD_BUCKETS; i++) {
        struct fd_node **pp = &g_fds[i];
        while (*pp) {
            struct fd_node *n = *pp;
            if (n->fd >= 0 && (unsigned)n->fd >= lo &&
                (unsigned)n->fd <= hi) {
                *pp = n->next;
                free(n);
            } else {
                pp = &n->next;
            }
        }
    }
    pthread_mutex_unlock(&g_lock);
}

/* Close (or cloexec-mark) every open fd in [lo, hi] via
 * /proc/self/fd enumeration, repeating until none remain
 * -- no fixed batch cap. Returns 0 or -1. */
static int proc_fd_sweep(unsigned int lo, unsigned int hi,
                         int cloexec_only) {
    if (!real_close_p)
        return -1;
    for (;;) {
        DIR *d = opendir("/proc/self/fd");
        if (!d)
            return -1;
        int dfd = dirfd(d);
        int *fds = NULL;
        int nfds = 0, cap = 0, oom = 0;
        struct dirent *de;
        while ((de = readdir(d)) != NULL) {
            char *end = NULL;
            long v = strtol(de->d_name, &end, 10);
            if (!end || *end || v < 0 || v == dfd)
                continue;
            if ((unsigned long)v < lo || (unsigned long)v > hi)
                continue;
            if (nfds == cap) {
                int ncap = cap ? cap * 2 : 64;
                int *np = (int *)realloc(fds,
                                         (size_t)ncap * sizeof(int));
                if (!np) {
                    oom = 1;
                    break;
                }
                fds = np;
                cap = ncap;
            }
            fds[nfds++] = (int)v;
        }
        closedir(d);
        if (nfds == 0) {
            free(fds);
            return oom ? -1 : 0;
        }
        int rc = 0;
        for (int i = 0; i < nfds; i++) {
            if (cloexec_only) {
                if (real_fcntl_p) {
                    int fl = real_fcntl_p(fds[i], F_GETFD, 0);
                    if (fl >= 0)
                        real_fcntl_p(fds[i], F_SETFD,
                                     fl | FD_CLOEXEC);
                }
            } else if (real_close_p(fds[i]) != 0 &&
                       errno != EBADF) {
                rc = -1;
            }
        }
        free(fds);
        if (oom)
            return -1;
        if (cloexec_only)
            return rc;
        /* Loop: more fds may remain beyond the batch. */
    }
}

int close_range(unsigned int first, unsigned int last, int flags) {
    resolve();
    /* Kernel constants: CLOSE_RANGE_UNSHARE=2,
     * CLOSE_RANGE_CLOEXEC=4. Validate BEFORE forgetting
     * or unlinking anything: an invalid call must leave
     * tracked state and socket files untouched. */
    if (first > last || (flags & ~(2 | 4)) != 0) {
        errno = EINVAL;
        return -1;
    }
    int actual_close = (flags & 4) == 0;
    struct path_entry *paths = NULL;
    int count = 0, oom = 0;
    if (actual_close && g_dir_ok)
        paths = forget_range(first, last, &count, &oom);
    int rc;
    if (real_close_range_p) {
        rc = real_close_range_p(first, last, flags);
    } else {
        rc = proc_fd_sweep(first, last, !actual_close);
        if (rc != 0)
            errno = ENOSYS;
    }
    int e = errno;
    if (actual_close && oom) {
        /* Entries that could not be collected are scrubbed
         * now that the fds are closed: their socket files
         * leak, but no stale state survives. */
        scrub_range(first, last);
    }
    if (paths) {
        if (rc == 0)
            for (int i = 0; i < count; i++)
                unlink_verified(paths[i].path, paths[i].dev,
                                paths[i].ino);
        free(paths);
    }
    if (rc == 0 && oom) {
        errno = ENOMEM; /* closed, but cleanup incomplete */
        return -1;
    }
    errno = e;
    return rc;
}

void closefrom(int lowfd) {
    resolve();
    if (lowfd < 0)
        lowfd = 0;
    struct path_entry *paths = NULL;
    int count = 0, oom = 0;
    if (g_dir_ok)
        paths = forget_range((unsigned)lowfd, UINT_MAX,
                             &count, &oom);
    if (real_closefrom_p) {
        real_closefrom_p(lowfd);
    } else if (real_close_range_p) {
        real_close_range_p((unsigned)lowfd, UINT_MAX, 0);
    } else {
        proc_fd_sweep((unsigned)lowfd, UINT_MAX, 0);
    }
    if (oom)
        scrub_range((unsigned)lowfd, UINT_MAX);
    if (paths) {
        for (int i = 0; i < count; i++)
            unlink_verified(paths[i].path, paths[i].dev,
                            paths[i].ino);
        free(paths);
    }
}

/* Copy converted state from->to; an untracked source clears
 * the destination (dup2 over a converted fd must not leave
 * stale state). Returns 0, or -1 on allocation failure. */
static int copy_entry(int from, int to) {
    if (to < 0)
        return -1;
    struct conv c;
    int have = lookup(from, &c);
    pthread_mutex_lock(&g_lock);
    if (!have) {
        drop_node(to);
        pthread_mutex_unlock(&g_lock);
        return 0;
    }
    struct fd_node *n = ensure_node(to);
    if (n)
        n->c = c;
    pthread_mutex_unlock(&g_lock);
    return n ? 0 : -1;
}

int dup(int fd) {
    resolve();
    if (!real_dup_p) {
        errno = ENOSYS;
        return -1;
    }
    int nfd = real_dup_p(fd);
    if (nfd >= 0 && copy_entry(fd, nfd) != 0) {
        if (real_close_p)
            real_close_p(nfd);
        errno = EMFILE;
        return -1;
    }
    return nfd;
}

static int dup_common(int oldfd, int newfd, int flags,
                      int is_dup3) {
    if (is_dup3 ? !real_dup3_p : !real_dup2_p) {
        errno = ENOSYS;
        return -1;
    }
    /* Validate BEFORE forgetting newfd's entry, so a
     * failing dup cannot destroy tracking (or unlink a
     * live socket file) for a socket that stays open. */
    if (oldfd < 0 || newfd < 0 ||
        (is_dup3 && (flags & ~O_CLOEXEC) != 0)) {
        errno = EINVAL;
        return -1;
    }
    if (real_fcntl_p &&
        real_fcntl_p(oldfd, F_GETFD, 0) < 0)
        return -1; /* EBADF from fcntl */
    if (oldfd == newfd) {
        if (is_dup3) {
            errno = EINVAL;
            return -1;
        }
        return newfd; /* dup2 onto itself: validated no-op */
    }
    /* Reserve newfd's slot so copy_entry after a successful
     * dup cannot fail and leave the dup untracked. */
    if (g_dir_ok && reserve_entry(newfd) != 0) {
        errno = ENOMEM;
        return -1;
    }
    struct path_entry pe;
    int unlink_it = 0;
    struct conv saved;
    int have_saved = g_dir_ok && lookup(newfd, &saved);
    if (have_saved)
        unlink_it = forget_fd(newfd, &pe);
    int rc = is_dup3 ? real_dup3_p(oldfd, newfd, flags)
                     : real_dup2_p(oldfd, newfd);
    int e = errno;
    if (rc < 0) {
        /* Restore the forgotten entry verbatim: newfd's
         * socket is still open and still owns its path. */
        if (have_saved)
            restore_conv(newfd, &saved);
        errno = e;
        return -1;
    }
    if (unlink_it)
        unlink_verified(pe.path, pe.dev, pe.ino);
    if (copy_entry(oldfd, newfd) != 0) {
        errno = EMFILE;
        return -1;
    }
    errno = e;
    return rc;
}

int dup2(int oldfd, int newfd) {
    resolve();
    return dup_common(oldfd, newfd, 0, 0);
}

int dup3(int oldfd, int newfd, int flags) {
    resolve();
    return dup_common(oldfd, newfd, flags, 1);
}

int fcntl(int fd, int cmd, ...) {
    resolve();
    if (!real_fcntl_p) {
        errno = ENOSYS;
        return -1;
    }
    va_list ap;
    va_start(ap, cmd);
    int rc;
    if (cmd == F_DUPFD || cmd == F_DUPFD_CLOEXEC) {
        int arg = va_arg(ap, int);
        va_end(ap);
        rc = real_fcntl_p(fd, cmd, arg);
        if (rc >= 0 && copy_entry(fd, rc) != 0) {
            if (real_close_p)
                real_close_p(rc);
            errno = EMFILE;
            return -1;
        }
        return rc;
    }
    /* Commands taking no argument. */
    if (cmd == F_GETFD || cmd == F_GETFL || cmd == F_GETOWN ||
        cmd == F_GETSIG || cmd == F_GETLEASE ||
        cmd == F_GETPIPE_SZ
#ifdef F_GET_SEALS
        || cmd == F_GET_SEALS
#endif
    ) {
        va_end(ap);
        return real_fcntl_p(fd, cmd, 0);
    }
    void *arg = va_arg(ap, void *);
    va_end(ap);
    return real_fcntl_p(fd, cmd, arg);
}

/* Resolve a loopback datagram target to a Unix path.
 * Returns 1 when a converted relay/peer exists. */
static int dgram_target_path(int port, char *out, size_t outsz) {
    pthread_mutex_lock(&g_lock);
    for (int i = 0; i < MAX_PEERS; i++) {
        if (g_peers[i].port == port && g_peers[i].path[0]) {
            strncpy(out, g_peers[i].path, outsz - 1);
            out[outsz - 1] = '\0';
            g_peers[i].last_used = ++g_peer_tick;
            pthread_mutex_unlock(&g_lock);
            return 1;
        }
    }
    pthread_mutex_unlock(&g_lock);
    if (make_path(out, outsz, "udp", port) != 0)
        return 0;
    return access(out, F_OK) == 0;
}

/* Convert a fresh unbound/unconnected UDP socket so a
 * loopback sendto rides Unix datagrams: bind a unique
 * cli- return path and record UDP_CONN to the relay.
 * Returns 0 on success, -1 with errno set. A socket that
 * is already bound to a real UDP port cannot be converted
 * without losing its binding: fail closed. */
static int convert_fresh_dgram(int fd, int peer_port,
                               const char *peer_path) {
    /* Only a truly fresh unbound INET/INET6 datagram
     * socket converts. Any pre-bound fd -- IPv4, IPv6
     * (incl. wildcard-bound with a nonzero port), or an
     * AF_UNIX-bound socket -- is rejected fail-closed:
     * conversion would silently drop its binding. */
    int domain = sock_domain(fd);
    if (domain != AF_INET && domain != AF_INET6) {
        errno = ECONNREFUSED;
        return -1;
    }
    struct sockaddr_storage bound;
    socklen_t bl = sizeof(bound);
    memset(&bound, 0, sizeof(bound));
    if (real_getsockname_p &&
        real_getsockname_p(fd, (struct sockaddr *)&bound, &bl) == 0) {
        enum addr_class bcls;
        int bport = ip_port((struct sockaddr *)&bound, bl, &bcls);
        if (bport > 0 ||
            bound.ss_family == AF_UNIX) {
            errno = ECONNREFUSED;
            return -1;
        }
    }
    if (!real_socket_p || !real_close_p || reserve_entry(fd) != 0) {
        errno = ENOMEM;
        return -1;
    }
    int nfd = -1;
    char own[PATH_BUF] = "";
    for (int attempt = 0; attempt < 16; attempt++) {
        if (make_cli_path(own, sizeof(own)) != 0) {
            errno = ENAMETOOLONG;
            return -1;
        }
        nfd = bind_unix_fresh(SOCK_DGRAM, own);
        if (nfd >= 0)
            break;
        if (errno != EADDRINUSE)
            return -1;
    }
    if (nfd < 0) {
        errno = EADDRINUSE;
        return -1;
    }
    dev_t odev;
    ino_t oino;
    path_identity(own, &odev, &oino);
    if (replace_fd(fd, nfd) != 0) {
        int e = errno;
        real_close_p(nfd);
        unlink_verified(own, odev, oino);
        errno = e;
        return -1;
    }
    int own_port = alloc_own_port();
    record(fd, CONV_UDP_CONN, own_port > 0 ? own_port : peer_port,
           own, peer_path, peer_port);
    return 0;
}

/* Shared sendto/sendmsg loopback handling. Returns:
 *  1 = redirected (path filled), 0 = not loopback dgram
 *  (passthrough), -1 = fail closed (errno set). */
static int dgram_send_target(int fd, const struct sockaddr *addr,
                             socklen_t addrlen, char *path,
                             size_t pathsz) {
    enum addr_class cls;
    int port = ip_port(addr, addrlen, &cls);
    if (port <= 0 || cls != ADDR_LOOPBACK)
        return 0;
    if (sock_type(fd) != SOCK_DGRAM)
        return 0;
    struct conv c;
    if (g_dir_ok && lookup(fd, &c) &&
        (c.kind == CONV_UDP_BOUND || c.kind == CONV_UDP_CONN)) {
        if (dgram_target_path(port, path, pathsz))
            return 1;
        errno = ECONNREFUSED;
        return -1;
    }
    if (!g_dir_ok) {
        /* Shimmed process, no valid dir: never leak onto
         * real loopback UDP. */
        errno = ECONNREFUSED;
        return -1;
    }
    /* Fresh unbound/unconnected UDP socket: convert-or-fail
     * instead of bypassing onto real UDP. */
    if (!dgram_target_path(port, path, pathsz)) {
        errno = ECONNREFUSED;
        return -1;
    }
    if (convert_fresh_dgram(fd, port, path) != 0)
        return -1;
    return 1;
}

ssize_t sendto(int fd, const void *buf, size_t len, int flags,
               const struct sockaddr *addr, socklen_t addrlen) {
    resolve();
    if (!real_sendto_p) {
        errno = ENOSYS;
        return -1;
    }
    if (addr) {
        char path[PATH_BUF];
        int r = dgram_send_target(fd, addr, addrlen, path,
                                  sizeof(path));
        if (r < 0)
            return -1;
        if (r > 0) {
            struct sockaddr_un un;
            fill_un(&un, path);
            return real_sendto_p(fd, buf, len, flags,
                                 (struct sockaddr *)&un, sizeof(un));
        }
    }
    return real_sendto_p(fd, buf, len, flags, addr, addrlen);
}

/* Learn sender path -> synthetic port; returns the port,
 * or -1 when it cannot be stored. The table is
 * LRU-evicted, so a returned port is always stored and
 * never collides with another live mapping. */
static int learn_peer(const char *path) {
    if (strlen(path) >= PATH_BUF)
        return -1;
    unsigned h = 2166136261u;
    for (const char *p = path; *p; p++) {
        h ^= (unsigned char)*p;
        h *= 16777619u;
    }
    pthread_mutex_lock(&g_lock);
    for (int i = 0; i < MAX_PEERS; i++) {
        if (g_peers[i].path[0] &&
            strcmp(g_peers[i].path, path) == 0) {
            int port = g_peers[i].port;
            g_peers[i].last_used = ++g_peer_tick;
            pthread_mutex_unlock(&g_lock);
            return port;
        }
    }
    /* Learned peers live in 45000-54999, disjoint from
     * relay binds (32768-44999), own ports (55000-60999)
     * and accept peers (61000-65535). A candidate is also
     * skipped when it is presented for anything else
     * (explicit bind outside its namespace, retired peer)
     * or names an existing relay file. Eviction retires
     * the evicted port forever (bounded set; exhaustion
     * fails closed with -1, never an invented port). */
    for (int probe = 0; probe < 10000; probe++) {
        int port = 45000 + (int)((h + (unsigned)probe * 7919u) % 10000u);
        if (port_presented_locked(port))
            continue;
        char relay[PATH_BUF];
        if (make_path(relay, sizeof(relay), "udp", port) == 0 &&
            access(relay, F_OK) == 0)
            continue;
        int slot = -1, lru = -1;
        for (int i = 0; i < MAX_PEERS; i++) {
            if (!g_peers[i].path[0] && slot < 0)
                slot = i;
            if (g_peers[i].path[0] &&
                (lru < 0 ||
                 g_peers[i].last_used < g_peers[lru].last_used))
                lru = i;
        }
        if (slot < 0) {
            if (lru < 0 || g_retired_count >= MAX_RETIRED) {
                pthread_mutex_unlock(&g_lock);
                return -1;
            }
            g_retired[g_retired_count++] = g_peers[lru].port;
            slot = lru; /* evict least-recently-used */
        }
        g_peers[slot].port = port;
        strncpy(g_peers[slot].path, path,
                sizeof(g_peers[slot].path) - 1);
        g_peers[slot].path[sizeof(g_peers[slot].path) - 1] = '\0';
        g_peers[slot].last_used = ++g_peer_tick;
        pthread_mutex_unlock(&g_lock);
        return port;
    }
    pthread_mutex_unlock(&g_lock);
    return -1;
}

ssize_t recvfrom(int fd, void *buf, size_t len, int flags,
                 struct sockaddr *addr, socklen_t *addrlen) {
    resolve();
    if (!real_recvfrom_p) {
        errno = ENOSYS;
        return -1;
    }
    struct conv c;
    if (g_dir_ok && addr && addrlen && lookup(fd, &c) &&
        (c.kind == CONV_UDP_BOUND || c.kind == CONV_UDP_CONN)) {
        struct sockaddr_un un;
        socklen_t unl = sizeof(un);
        memset(&un, 0, sizeof(un));
        ssize_t rc = real_recvfrom_p(fd, buf, len, flags,
                                     (struct sockaddr *)&un, &unl);
        if (rc >= 0 && un.sun_family == AF_UNIX && un.sun_path[0]) {
            un.sun_path[sizeof(un.sun_path) - 1] = '\0';
            int peer = learn_peer(un.sun_path);
            if (peer < 0) {
                /* Never invent an unmapped sender port. */
                errno = ECONNREFUSED;
                return -1;
            }
            fill_in(addr, addrlen, peer);
        } else if (rc >= 0) {
            fill_in(addr, addrlen, c.peer_port ? c.peer_port : c.port);
        }
        return rc;
    }
    return real_recvfrom_p(fd, buf, len, flags, addr, addrlen);
}

ssize_t sendmsg(int fd, const struct msghdr *msg, int flags) {
    resolve();
    if (!real_sendmsg_p) {
        errno = ENOSYS;
        return -1;
    }
    if (msg && msg->msg_name) {
        char path[PATH_BUF];
        int r = dgram_send_target(
            fd, (const struct sockaddr *)msg->msg_name,
            msg->msg_namelen, path, sizeof(path));
        if (r < 0)
            return -1;
        if (r > 0) {
            struct sockaddr_un un;
            fill_un(&un, path);
            struct msghdr copy = *msg;
            copy.msg_name = &un;
            copy.msg_namelen = sizeof(un);
            return real_sendmsg_p(fd, &copy, flags);
        }
    }
    return real_sendmsg_p(fd, msg, flags);
}

ssize_t recvmsg(int fd, struct msghdr *msg, int flags) {
    resolve();
    if (!real_recvmsg_p) {
        errno = ENOSYS;
        return -1;
    }
    struct conv c;
    if (g_dir_ok && msg && msg->msg_name && lookup(fd, &c) &&
        (c.kind == CONV_UDP_BOUND || c.kind == CONV_UDP_CONN)) {
        struct sockaddr_un un;
        memset(&un, 0, sizeof(un));
        void *saved_name = msg->msg_name;
        socklen_t saved_len = msg->msg_namelen;
        msg->msg_name = &un;
        msg->msg_namelen = sizeof(un);
        ssize_t rc = real_recvmsg_p(fd, msg, flags);
        int e = errno;
        msg->msg_name = saved_name;
        if (rc >= 0 && un.sun_family == AF_UNIX && un.sun_path[0]) {
            un.sun_path[sizeof(un.sun_path) - 1] = '\0';
            int peer = learn_peer(un.sun_path);
            if (peer < 0) {
                errno = ECONNREFUSED;
                return -1;
            }
            socklen_t l = saved_len;
            fill_in((struct sockaddr *)saved_name, &l, peer);
            msg->msg_namelen = l;
        } else {
            msg->msg_namelen = saved_len;
            if (rc >= 0) {
                socklen_t l = saved_len;
                fill_in((struct sockaddr *)saved_name, &l,
                        c.peer_port ? c.peer_port : c.port);
                msg->msg_namelen = l;
            }
        }
        errno = e;
        return rc;
    }
    return real_recvmsg_p(fd, msg, flags);
}
