/*
 * fakesip.c - Merged & Hardened FakeSIP for Linux / OpenWrt
 * Based on FakeSIP (https://github.com/MikeWang000000/FakeSIP)
 * Copyright (C) 2025 MikeWang000000
 * Licensed under GNU General Public License v3.0 or later.
 */

#define _GNU_SOURCE

#include <arpa/inet.h>
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <limits.h>
#include <linux/if_packet.h>
#include <linux/netfilter.h>
#include <linux/netfilter/nfnetlink_queue.h>
#include <net/ethernet.h>
#include <net/if.h>
#include <netinet/in.h>
#include <netinet/ip.h>
#include <netinet/ip6.h>
#include <netinet/udp.h>
#include <signal.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include <libnetfilter_queue/libnetfilter_queue.h>
#include <libnetfilter_queue/libnetfilter_queue_ipv4.h>
#include <libnetfilter_queue/libnetfilter_queue_ipv6.h>
#include <libnetfilter_queue/libnetfilter_queue_udp.h>

#ifndef PROGNAME
#define PROGNAME "fakesip"
#endif

#ifndef VERSION
#define VERSION "1.0.0"
#endif

#define PAYLOAD_BUFFLEN 1200
#define SRCINFO_CAPACITY 500
#define MAX_IFACES 64
#define MAX_PAYLOADS 64
#define RULE_BUF_SIZE 8192

enum fs_payload_type {
    FS_PAYLOAD_END = 0,
    FS_PAYLOAD_SIP,
    FS_PAYLOAD_CUSTOM
};

struct fs_payload_info {
    enum fs_payload_type type;
    char *info;
};

struct fs_payload_node {
    uint8_t payload[PAYLOAD_BUFFLEN];
    size_t payload_len;
    struct fs_payload_node *next;
};

struct fs_srcinfo_entry {
    int initialized;
    uint8_t ttl;
    uint8_t hwaddr[8];
    struct sockaddr_storage addr;
};

struct fs_context {
    volatile sig_atomic_t exit;
    volatile sig_atomic_t reload_fw;
    FILE *logfp;
    struct fs_payload_info *plinfo;
    size_t plinfo_cnt;
    const char **iface;
    size_t iface_cnt;
    int inbound;
    int outbound;
    int use_ipv4;
    int use_ipv6;
    int alliface;
    int bypass_lan;
    int daemon;
    int skipfw;
    int nohopest;
    int killproc;
    uint32_t fwmark;
    uint32_t fwmask;
    uint32_t nfqnum;
    int repeat;
    uint8_t ttl;
    int dynamic_pct;
    int silent;
    int use_iptables;
    const char *logpath;
};

static struct fs_context g_ctx = {
    .exit = 0,
    .reload_fw = 0,
    .logfp = NULL,
    .plinfo = NULL,
    .plinfo_cnt = 0,
    .iface = NULL,
    .iface_cnt = 0,
    .inbound = 0,
    .outbound = 0,
    .use_ipv4 = 0,
    .use_ipv6 = 0,
    .alliface = 0,
    .bypass_lan = 1,
    .daemon = 0,
    .skipfw = 0,
    .nohopest = 0,
    .killproc = 0,
    .fwmark = 0x10000U,
    .fwmask = 0U,
    .nfqnum = 513U,
    .repeat = 2,
    .ttl = 3U,
    .dynamic_pct = 0,
    .silent = 0,
    .use_iptables = 0,
    .logpath = NULL,
};

/* NFQUEUE & Socket state */
static int g_nfq_fd = -1;
static struct nfq_handle *g_nfq_h = NULL;
static struct nfq_q_handle *g_nfq_qh = NULL;

static int g_sock_pkt = -1;
static int g_sock_v4 = -1;
static int g_sock_v6 = -1;
static int g_sock_v4_if = -1;
static int g_sock_v6_if = -1;

/* Payload state */
static struct fs_payload_node *g_payload_curr = NULL;

/* Peer TTL / MAC cache */
static struct fs_srcinfo_entry *g_srci = NULL;
static size_t g_srci_idx = 0;

/* Forward declarations */
static void fs_nfrules_cleanup(void);
static int fs_nfrules_setup(void);
static void fs_rawsend_cleanup(void);
static int fs_payload_setup(void);

/* ================= Logging ================= */

static void fs_format_timestamp(char *buf, size_t len)
{
    time_t now;
    struct tm tm_now;

    if (!buf || len == 0) {
        return;
    }

    snprintf(buf, len, "1970-01-01 00:00:00");
    now = time(NULL);
    if (now != (time_t)-1 && localtime_r(&now, &tm_now) != NULL) {
        strftime(buf, len, "%Y-%m-%d %H:%M:%S", &tm_now);
    }
}

static void fs_logger_reopen_if_stale(void)
{
    struct stat st_fd, st_path;
    int fd;
    FILE *fp;

    if (!g_ctx.logpath || g_ctx.logpath[0] == '\0') {
        return;
    }

    if (!g_ctx.logfp || g_ctx.logfp == stderr || g_ctx.logfp == stdout) {
        fp = fopen(g_ctx.logpath, "a");
        if (fp) {
            g_ctx.logfp = fp;
            setvbuf(g_ctx.logfp, NULL, _IOLBF, 0);
        }
        return;
    }

    fd = fileno(g_ctx.logfp);
    if (fd < 0 || fstat(fd, &st_fd) != 0 || stat(g_ctx.logpath, &st_path) != 0 ||
        st_fd.st_dev != st_path.st_dev || st_fd.st_ino != st_path.st_ino) {
        fp = fopen(g_ctx.logpath, "a");
        if (fp) {
            fclose(g_ctx.logfp);
            g_ctx.logfp = fp;
            setvbuf(g_ctx.logfp, NULL, _IOLBF, 0);
        }
    }
}

static void fs_log_v(const char *level, const char *file, int line,
                       const char *fmt, va_list ap)
{
    FILE *out;
    char ts[32];

    (void)level;
    fs_logger_reopen_if_stale();
    out = g_ctx.logfp ? g_ctx.logfp : stderr;
    fs_format_timestamp(ts, sizeof(ts));

    fprintf(out, "%s [%s:%d] ", ts, file, line);
    vfprintf(out, fmt, ap);
    fputc('\n', out);
    fflush(out);
}

static void fs_log_err(const char *file, int line, const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    fs_log_v("ERR", file, line, fmt, ap);
    va_end(ap);
}

static void fs_log_info(const char *file, int line, const char *fmt, ...)
{
    va_list ap;
    if (g_ctx.silent) {
        return;
    }
    va_start(ap, fmt);
    fs_log_v("INF", file, line, fmt, ap);
    va_end(ap);
}

static void fs_log_raw(const char *fmt, ...)
{
    FILE *out;
    char ts[32];
    va_list ap;

    if (g_ctx.silent) {
        return;
    }
    fs_logger_reopen_if_stale();
    out = g_ctx.logfp ? g_ctx.logfp : stderr;
    fs_format_timestamp(ts, sizeof(ts));

    fprintf(out, "%s [%s:0] ", ts, __FILE__);
    va_start(ap, fmt);
    vfprintf(out, fmt, ap);
    va_end(ap);
    fflush(out);
}

#define T(FUNC) ("    at " #FUNC "()")
#define E(fmt, ...) fs_log_err(__FILE__, __LINE__, fmt, ##__VA_ARGS__)
#define EE(fmt, ...) fs_log_err(__FILE__, __LINE__, fmt, ##__VA_ARGS__)
#define E_RAW(fmt, ...) fs_log_raw(fmt, ##__VA_ARGS__)
#define E_INFO(fmt, ...) \
    do { \
        fs_log_info(__FILE__, __LINE__, fmt, ##__VA_ARGS__); \
    } while (0)

static int fs_logger_setup(void)
{
    if (g_ctx.logpath && g_ctx.logpath[0] != '\0') {
        g_ctx.logfp = fopen(g_ctx.logpath, "a");
        if (!g_ctx.logfp) {
            fprintf(stderr, "ERROR: fopen(%s): %s\n", g_ctx.logpath,
                    strerror(errno));
            return -1;
        }
        setvbuf(g_ctx.logfp, NULL, _IOLBF, 0);
    } else {
        g_ctx.logfp = NULL;
    }
    return 0;
}

static void fs_logger_cleanup(void)
{
    if (g_ctx.logfp && g_ctx.logfp != stderr && g_ctx.logfp != stdout) {
        fclose(g_ctx.logfp);
        g_ctx.logfp = NULL;
    }
}

static void fs_log_startup_params(void)
{
    char if_buf[256] = "";
    size_t pos = 0;

    if (g_ctx.alliface) {
        snprintf(if_buf, sizeof(if_buf), "all");
    } else if (g_ctx.iface_cnt == 0) {
        snprintf(if_buf, sizeof(if_buf), "none");
    } else {
        for (size_t i = 0; i < g_ctx.iface_cnt && pos + 2 < sizeof(if_buf); i++) {
            int wn = snprintf(if_buf + pos, sizeof(if_buf) - pos,
                              "%s%s", (i > 0 ? "," : ""), g_ctx.iface[i]);
            if (wn < 0 || (size_t)wn >= sizeof(if_buf) - pos) {
                break;
            }
            pos += (size_t)wn;
        }
    }

    E_INFO("starting %s version %s", PROGNAME, VERSION);
    E_INFO("iface=%s ip4=%d ip6=%d inbound=%d outbound=%d bypass_lan=%d payloads=%zu "
           "nfq=%" PRIu32 " mark=0x%" PRIx32 " mask=0x%" PRIx32 " "
           "repeat=%d ttl=%u hop_est=%d dyn_pct=%d skipfw=%d ipt=%d "
           "daemon=%d silent=%d log=%s",
           if_buf, g_ctx.use_ipv4, g_ctx.use_ipv6, g_ctx.inbound, g_ctx.outbound,
           g_ctx.bypass_lan, g_ctx.plinfo_cnt, g_ctx.nfqnum, g_ctx.fwmark,
           g_ctx.fwmask, g_ctx.repeat, (unsigned int)g_ctx.ttl, !g_ctx.nohopest,
           g_ctx.dynamic_pct, g_ctx.skipfw, g_ctx.use_iptables, g_ctx.daemon,
           g_ctx.silent, g_ctx.logpath ? g_ctx.logpath : "stderr");
}

/* ================= Process & Signals ================= */

static void fs_signal_handler(int sig)
{
    switch (sig) {
        case SIGINT:
        case SIGTERM:
            g_ctx.exit = 1;
            break;
        case SIGHUP:
            g_ctx.reload_fw = 1;
            break;
        default:
            break;
    }
}

static int fs_signal_setup(void)
{
    struct sigaction sa;

    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = SIG_IGN;
    if (sigaction(SIGPIPE, &sa, NULL) < 0) {
        E("sigaction(SIGPIPE): %s", strerror(errno));
        return -1;
    }

    sa.sa_handler = fs_signal_handler;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = 0;

    if (sigaction(SIGHUP, &sa, NULL) < 0 ||
        sigaction(SIGINT, &sa, NULL) < 0 ||
        sigaction(SIGTERM, &sa, NULL) < 0) {
        E("sigaction(SIGHUP/SIGINT/SIGTERM): %s", strerror(errno));
        return -1;
    }

    return 0;
}

static int fs_kill_running(int sig)
{
    DIR *procfs;
    struct dirent *entry;
    pid_t self_pid = getpid();
    char self_path[PATH_MAX];
    ssize_t self_len;
    int matched = 0, err = 0;

    self_len = readlink("/proc/self/exe", self_path, sizeof(self_path) - 1);
    if (self_len < 0) {
        E("readlink(/proc/self/exe): %s", strerror(errno));
        return -1;
    }
    self_path[self_len] = '\0';

    procfs = opendir("/proc");
    if (!procfs) {
        E("opendir(/proc): %s", strerror(errno));
        return -1;
    }

    while ((entry = readdir(procfs)) != NULL) {
        char *endptr = NULL;
        unsigned long pid_ul;
        pid_t pid;
        char exe_link[PATH_MAX], target_path[PATH_MAX];
        ssize_t tlen;

        if (!isdigit((unsigned char)entry->d_name[0])) {
            continue;
        }
        errno = 0;
        pid_ul = strtoul(entry->d_name, &endptr, 10);
        if (errno != 0 || !endptr || *endptr != '\0' || pid_ul <= 1) {
            continue;
        }
        pid = (pid_t)pid_ul;
        if (pid == self_pid) {
            continue;
        }

        snprintf(exe_link, sizeof(exe_link), "/proc/%d/exe", (int)pid);
        tlen = readlink(exe_link, target_path, sizeof(target_path) - 1);
        if (tlen < 0) {
            continue;
        }
        target_path[tlen] = '\0';

        if (strcmp(self_path, target_path) == 0) {
            matched = 1;
            if (sig != 0 && kill(pid, sig) < 0) {
                E("kill(%d, %d): %s", (int)pid, sig, strerror(errno));
                err = 1;
            }
        }
    }

    closedir(procfs);
    return (matched && !err) ? 0 : -1;
}

static int fs_execute_command(char **argv, int quiet, const char *input)
{
    int pipefd[2] = {-1, -1};
    int status = 0;
    pid_t pid;

    if (input != NULL) {
        if (pipe(pipefd) < 0) {
            E("pipe(): %s", strerror(errno));
            return -1;
        }
    }

    pid = fork();
    if (pid < 0) {
        E("fork(): %s", strerror(errno));
        if (input != NULL) {
            close(pipefd[0]);
            close(pipefd[1]);
        }
        return -1;
    }

    if (pid == 0) {
        int out_fd = -1;

        if (quiet) {
            out_fd = open("/dev/null", O_WRONLY);
            if (out_fd < 0) {
                _exit(EXIT_FAILURE);
            }
        } else if (g_ctx.logfp && g_ctx.logfp != stderr &&
                   g_ctx.logfp != stdout) {
            out_fd = fileno(g_ctx.logfp);
        }

        if (out_fd >= 0) {
            dup2(out_fd, STDOUT_FILENO);
            dup2(out_fd, STDERR_FILENO);
            if (quiet) {
                close(out_fd);
            }
        }

        if (input != NULL) {
            close(pipefd[1]);
            if (dup2(pipefd[0], STDIN_FILENO) < 0) {
                _exit(EXIT_FAILURE);
            }
            close(pipefd[0]);
        }

        execvp(argv[0], argv);
        _exit(127);
    }

    if (input != NULL) {
        size_t len = strlen(input);
        size_t done = 0;
        close(pipefd[0]);
        while (done < len) {
            ssize_t n = write(pipefd[1], input + done, len - done);
            if (n < 0) {
                if (errno == EINTR) {
                    continue;
                }
                E("write(pipe): %s", strerror(errno));
                break;
            }
            done += (size_t)n;
        }
        close(pipefd[1]);
    }

    while (waitpid(pid, &status, 0) < 0) {
        if (errno != EINTR) {
            E("waitpid(): %s", strerror(errno));
            return -1;
        }
    }

    if (WIFEXITED(status) && WEXITSTATUS(status) == 0) {
        return 0;
    }

    if (!quiet) {
        char cmd_line[512] = "";
        size_t pos = 0;
        for (int i = 0; argv[i] != NULL && pos + 2 < sizeof(cmd_line); i++) {
            int wn = snprintf(cmd_line + pos, sizeof(cmd_line) - pos,
                              "%s%s", (i > 0 ? " " : ""), argv[i]);
            if (wn < 0) {
                break;
            }
            if ((size_t)wn >= sizeof(cmd_line) - pos) {
                pos = sizeof(cmd_line) - 1;
                break;
            }
            pos += (size_t)wn;
        }
        E_RAW("failed command: %s\n", cmd_line);
    }

    return -1;
}

/* ================= Payload Generation ================= */

static const char *g_sdp_fmt =
    "v=0\r\n"
    "o=Admin %lu %lu IN IP4 %s\r\n"
    "s=-\r\n"
    "c=IN IP4 %s\r\n"
    "t=0 0\r\n"
    "m=audio 6000 RTP/AVP 0\r\n"
    "a=rtpmap:0 PCMU/8000\r\n";

static const char *g_sip_fmt =
    "INVITE %s SIP/2.0\r\n"
    "Via: SIP/2.0/UDP %s;branch=z9hG4bK%lx\r\n"
    "From: <sip:%s>;tag=%lx\r\n"
    "To: \"%s\" <%s>\r\n"
    "Call-ID: %lx@%s\r\n"
    "CSeq: 1 INVITE\r\n"
    "Contact: <sip:%s>\r\n"
    "Content-Type: application/sdp\r\n"
    "Content-Length: %lu\r\n"
    "\r\n"
    "%s";

static int fs_make_sip_invite(uint8_t *buffer, size_t *len, const char *sip_uri)
{
    char sip_uri_random[64];
    char local_ip[64];
    char sdp_buf[220];
    const char *uri_use;
    const char *user_part;
    unsigned long r_ul[5];
    int n;

    if (!buffer || !len || *len == 0) {
        return -1;
    }

    for (int i = 0; i < 5; i++) {
        r_ul[i] = ((unsigned long)rand() << 16) ^ (unsigned long)rand();
    }

    if (sip_uri && sip_uri[0] != '\0') {
        if (strncmp("sip:", sip_uri, 4) != 0) {
            E("Invalid SIP URI (must start with 'sip:'): %s", sip_uri);
            return -1;
        }
        uri_use = sip_uri;
    } else {
        n = snprintf(sip_uri_random, sizeof(sip_uri_random),
                     "sip:user@203.0.113.%d", rand() % 254 + 1);
        if (n < 0 || (size_t)n >= sizeof(sip_uri_random)) {
            E("snprintf() failed building random SIP URI");
            return -1;
        }
        uri_use = sip_uri_random;
    }

    user_part = uri_use + 4;
    if (user_part[0] == '\0') {
        user_part = "user";
    }

    n = snprintf(local_ip, sizeof(local_ip), "198.51.100.%d",
                 rand() % 254 + 1);
    if (n < 0 || (size_t)n >= sizeof(local_ip)) {
        E("snprintf() failed building local SDP IP");
        return -1;
    }

    n = snprintf(sdp_buf, sizeof(sdp_buf), g_sdp_fmt,
                 r_ul[0] & 0xffffffffUL, r_ul[1] & 0xffffffffUL,
                 local_ip, local_ip);
    if (n < 0 || (size_t)n >= sizeof(sdp_buf)) {
        E("snprintf() failed building SDP body");
        return -1;
    }

    size_t sdp_len = (size_t)n;
    n = snprintf((char *)buffer, *len, g_sip_fmt,
                 uri_use, local_ip, r_ul[2] & 0xfffffffUL,
                 local_ip, r_ul[3] & 0xfffffffUL,
                 user_part, uri_use,
                 r_ul[4] & 0xfffffffUL, local_ip,
                 local_ip, (unsigned long)sdp_len, sdp_buf);
    if (n < 0 || (size_t)n >= *len) {
        E("SIP invite payload too large for buffer (%zu bytes)", *len);
        return -1;
    }

    *len = (size_t)n;
    return 0;
}

static int fs_make_custom_payload(uint8_t *buffer, size_t *len,
                                  const char *filepath)
{
    FILE *fp;
    size_t cap;
    size_t total = 0;

    if (!buffer || !len || *len == 0 || !filepath || filepath[0] == '\0') {
        E("Invalid custom payload buffer or filepath");
        return -1;
    }

    cap = *len;
    fp = fopen(filepath, "rb");
    if (!fp) {
        E("fopen(%s): %s", filepath, strerror(errno));
        return -1;
    }

    while (total < cap) {
        size_t nr = fread(buffer + total, 1, cap - total, fp);
        if (nr > 0) {
            total += nr;
        }
        if (nr < cap - total) {
            if (ferror(fp)) {
                E("fread(%s): %s", filepath, strerror(errno));
                fclose(fp);
                return -1;
            }
            if (feof(fp)) {
                break;
            }
        }
    }

    if (total == cap) {
        int extra = fgetc(fp);
        if (extra != EOF) {
            E("%s: custom payload exceeds max size (%zu bytes)", filepath, cap);
            fclose(fp);
            return -1;
        }
    }

    if (fclose(fp) != 0) {
        E("fclose(%s): %s", filepath, strerror(errno));
        return -1;
    }

    if (total == 0) {
        E("%s: custom payload file is empty", filepath);
        return -1;
    }

    *len = total;
    return 0;
}

static void fs_payload_cleanup(void)
{
    struct fs_payload_node *start = g_payload_curr;
    struct fs_payload_node *node = start;

    while (node != NULL) {
        struct fs_payload_node *next = node->next;
        free(node);
        if (next == start || next == NULL) {
            break;
        }
        node = next;
    }
    g_payload_curr = NULL;
}

static int fs_payload_setup(void)
{
    struct fs_payload_node *head = NULL;
    struct fs_payload_node *tail = NULL;

    fs_payload_cleanup();

    for (size_t i = 0; i < g_ctx.plinfo_cnt; i++) {
        struct fs_payload_info *pinfo = &g_ctx.plinfo[i];
        struct fs_payload_node *node = calloc(1, sizeof(*node));
        size_t plen = sizeof(node->payload);
        int rc = -1;

        if (!node) {
            E("calloc() payload node: %s", strerror(errno));
            fs_payload_cleanup();
            return -1;
        }

        if (pinfo->type == FS_PAYLOAD_CUSTOM) {
            rc = fs_make_custom_payload(node->payload, &plen, pinfo->info);
        } else if (pinfo->type == FS_PAYLOAD_SIP) {
            rc = fs_make_sip_invite(node->payload, &plen, pinfo->info);
        } else {
            E("Unknown payload type: %d", (int)pinfo->type);
            free(node);
            fs_payload_cleanup();
            return -1;
        }

        if (rc < 0) {
            free(node);
            fs_payload_cleanup();
            return -1;
        }

        node->payload_len = plen;
        if (!head) {
            head = tail = node;
            node->next = node;
        } else {
            node->next = head;
            tail->next = node;
            tail = node;
        }
    }

    if (!head) {
        E("No payload available");
        return -1;
    }

    g_payload_curr = head;
    return 0;
}

static void fs_payload_get(uint8_t **ptr, size_t *len)
{
    if (!g_payload_curr) {
        *ptr = NULL;
        *len = 0;
        return;
    }
    *ptr = g_payload_curr->payload;
    *len = g_payload_curr->payload_len;
    g_payload_curr = g_payload_curr->next;
}

/* ================= Peer TTL / Hop Cache ================= */

static int fs_same_ip(const struct sockaddr *a, const struct sockaddr *b)
{
    if (!a || !b || a->sa_family != b->sa_family) {
        return 0;
    }
    if (a->sa_family == AF_INET) {
        const struct sockaddr_in *a4 = (const struct sockaddr_in *)a;
        const struct sockaddr_in *b4 = (const struct sockaddr_in *)b;
        return a4->sin_addr.s_addr == b4->sin_addr.s_addr;
    }
    if (a->sa_family == AF_INET6) {
        const struct sockaddr_in6 *a6 = (const struct sockaddr_in6 *)a;
        const struct sockaddr_in6 *b6 = (const struct sockaddr_in6 *)b;
        return memcmp(&a6->sin6_addr, &b6->sin6_addr, sizeof(a6->sin6_addr)) == 0;
    }
    return 0;
}

static int fs_srcinfo_setup(void)
{
    g_srci = calloc(SRCINFO_CAPACITY, sizeof(*g_srci));
    if (!g_srci) {
        E("calloc() srcinfo: %s", strerror(errno));
        return -1;
    }
    g_srci_idx = 0;
    return 0;
}

static void fs_srcinfo_cleanup(void)
{
    free(g_srci);
    g_srci = NULL;
    g_srci_idx = 0;
}

static int fs_srcinfo_put(const struct sockaddr *addr, uint8_t ttl,
                          const uint8_t hwaddr[8])
{
    struct fs_srcinfo_entry *ent;

    if (!g_srci || !addr) {
        return -1;
    }

    ent = &g_srci[g_srci_idx];
    memset(&ent->addr, 0, sizeof(ent->addr));
    if (addr->sa_family == AF_INET) {
        memcpy(&ent->addr, addr, sizeof(struct sockaddr_in));
    } else if (addr->sa_family == AF_INET6) {
        memcpy(&ent->addr, addr, sizeof(struct sockaddr_in6));
    } else {
        return -1;
    }

    ent->ttl = ttl;
    if (hwaddr) {
        memcpy(ent->hwaddr, hwaddr, 8);
    } else {
        memset(ent->hwaddr, 0, 8);
    }
    ent->initialized = 1;
    g_srci_idx = (g_srci_idx + 1) % SRCINFO_CAPACITY;
    return 0;
}

static int fs_srcinfo_get(const struct sockaddr *addr, uint8_t *ttl,
                          uint8_t hwaddr[8])
{
    if (!g_srci || !addr) {
        return 1;
    }

    for (size_t i = 0; i < SRCINFO_CAPACITY; i++) {
        size_t pos = (g_srci_idx + SRCINFO_CAPACITY - 1 - i) % SRCINFO_CAPACITY;
        struct fs_srcinfo_entry *ent = &g_srci[pos];
        if (!ent->initialized) {
            break;
        }
        if (fs_same_ip(addr, (const struct sockaddr *)&ent->addr)) {
            if (ttl) {
                *ttl = ent->ttl;
            }
            if (hwaddr) {
                memcpy(hwaddr, ent->hwaddr, 8);
            }
            return 0;
        }
    }
    return 1;
}

/* ================= LAN / Special Address Bypass ================= */

static bool fs_ipv4_is_special_anydir(uint32_t ip_be)
{
    uint32_t ip_h = ntohl(ip_be);

    /* 127.0.0.0/8 loopback */
    if ((ip_h & 0xff000000U) == 0x7f000000U) {
        return true;
    }
    /* 169.254.0.0/16 link-local */
    if ((ip_h & 0xffff0000U) == 0xa9fe0000U) {
        return true;
    }
    /* 224.0.0.0/4 multicast */
    if ((ip_h & 0xf0000000U) == 0xe0000000U) {
        return true;
    }
    /* 255.255.255.255 limited broadcast */
    if (ip_h == 0xffffffffU) {
        return true;
    }
    return false;
}

static bool fs_ipv4_is_private(uint32_t ip_be)
{
    uint32_t ip_h = ntohl(ip_be);

    /* 10.0.0.0/8 */
    if ((ip_h & 0xff000000U) == 0x0a000000U) {
        return true;
    }
    /* 172.16.0.0/12 */
    if ((ip_h & 0xfff00000U) == 0xac100000U) {
        return true;
    }
    /* 192.168.0.0/16 */
    if ((ip_h & 0xffff0000U) == 0xc0a80000U) {
        return true;
    }
    return false;
}

static bool fs_ipv6_is_special_anydir(const struct in6_addr *a6)
{
    if (!a6) {
        return false;
    }
    /* ::1 loopback */
    if (IN6_IS_ADDR_LOOPBACK(a6)) {
        return true;
    }
    /* fe80::/10 link-local */
    if (IN6_IS_ADDR_LINKLOCAL(a6)) {
        return true;
    }
    /* ff00::/8 multicast */
    if (IN6_IS_ADDR_MULTICAST(a6)) {
        return true;
    }
    return false;
}

static bool fs_ipv6_is_private(const struct in6_addr *a6)
{
    if (!a6) {
        return false;
    }
    /* fc00::/7 Unique Local Address (ULA) */
    return (a6->s6_addr[0] & 0xfeU) == 0xfcU;
}

static bool fs_should_bypass_by_dir(const struct sockaddr *saddr,
                                    const struct sockaddr *daddr,
                                    uint8_t pkttype)
{
    if (!g_ctx.bypass_lan) {
        return false;
    }
    if (!saddr || !daddr || saddr->sa_family != daddr->sa_family) {
        return false;
    }

    if (saddr->sa_family == AF_INET) {
        uint32_t s_be = ((const struct sockaddr_in *)saddr)->sin_addr.s_addr;
        uint32_t d_be = ((const struct sockaddr_in *)daddr)->sin_addr.s_addr;
        bool s_priv = fs_ipv4_is_private(s_be);
        bool d_priv = fs_ipv4_is_private(d_be);

        if (fs_ipv4_is_special_anydir(s_be) || fs_ipv4_is_special_anydir(d_be)) {
            return true;
        }
        if (pkttype == PACKET_OUTGOING) {
            return d_priv;
        }
        if (pkttype == PACKET_HOST) {
            return s_priv;
        }
        return s_priv && d_priv;
    }

    if (saddr->sa_family == AF_INET6) {
        const struct in6_addr *s6 = &((const struct sockaddr_in6 *)saddr)->sin6_addr;
        const struct in6_addr *d6 = &((const struct sockaddr_in6 *)daddr)->sin6_addr;
        bool s_priv = fs_ipv6_is_private(s6);
        bool d_priv = fs_ipv6_is_private(d6);

        if (fs_ipv6_is_special_anydir(s6) || fs_ipv6_is_special_anydir(d6)) {
            return true;
        }
        if (pkttype == PACKET_OUTGOING) {
            return d_priv;
        }
        if (pkttype == PACKET_HOST) {
            return s_priv;
        }
        return s_priv && d_priv;
    }

    return false;
}

/* ================= Packet Parsing & Construction ================= */

static uint16_t fs_csum16(const void *data, size_t len, uint32_t init_sum)
{
    const uint8_t *p = (const uint8_t *)data;
    uint32_t sum = init_sum;

    while (len > 1) {
        uint16_t w;
        memcpy(&w, p, sizeof(w));
        sum += ntohs(w);
        p += 2;
        len -= 2;
    }
    if (len == 1) {
        sum += (uint32_t)(p[0] << 8);
    }
    while (sum >> 16) {
        sum = (sum & 0xffffU) + (sum >> 16);
    }
    return htons((uint16_t)(~sum & 0xffffU));
}

static int fs_pkt4_parse(const uint8_t *pkt, int pkt_len,
                         struct sockaddr *saddr, struct sockaddr *daddr,
                         uint8_t *ttl, struct udphdr **udph_out,
                         int *payload_len_out)
{
    const struct iphdr *iph;
    size_t ihl, udp_off, udp_len;

    if (!pkt || pkt_len < (int)(sizeof(struct iphdr) + sizeof(struct udphdr))) {
        return -1;
    }

    iph = (const struct iphdr *)pkt;
    if (iph->version != 4 || iph->protocol != IPPROTO_UDP) {
        return -1;
    }

    ihl = (size_t)iph->ihl * 4;
    if (ihl < sizeof(struct iphdr) || pkt_len < (int)(ihl + sizeof(struct udphdr))) {
        return -1;
    }

    udp_off = ihl;
    udp_len = (size_t)pkt_len - udp_off;

    if (saddr) {
        struct sockaddr_in *sin = (struct sockaddr_in *)saddr;
        memset(sin, 0, sizeof(*sin));
        sin->sin_family = AF_INET;
        sin->sin_addr.s_addr = iph->saddr;
    }
    if (daddr) {
        struct sockaddr_in *din = (struct sockaddr_in *)daddr;
        memset(din, 0, sizeof(*din));
        din->sin_family = AF_INET;
        din->sin_addr.s_addr = iph->daddr;
    }
    if (ttl) {
        *ttl = iph->ttl;
    }
    if (udph_out) {
        *udph_out = (struct udphdr *)(pkt + udp_off);
    }
    if (payload_len_out) {
        *payload_len_out = (int)(udp_len - sizeof(struct udphdr));
    }
    return 0;
}

static int fs_pkt4_make(uint8_t *buf, size_t buf_sz,
                        const struct sockaddr *saddr,
                        const struct sockaddr *daddr, uint8_t ttl,
                        uint16_t sport_be, uint16_t dport_be,
                        const uint8_t *payload, size_t payload_len)
{
    const struct sockaddr_in *sin = (const struct sockaddr_in *)saddr;
    const struct sockaddr_in *din = (const struct sockaddr_in *)daddr;
    size_t total_len = sizeof(struct iphdr) + sizeof(struct udphdr) + payload_len;
    struct iphdr *iph;
    struct udphdr *udph;
    uint8_t *pl_dst;
    uint32_t psum = 0;
    uint8_t pseudo[12];
    uint16_t ulen_host;

    if (!buf || buf_sz < total_len || payload_len > UINT16_MAX - 64) {
        return -1;
    }

    memset(buf, 0, total_len);
    iph = (struct iphdr *)buf;
    udph = (struct udphdr *)(buf + sizeof(struct iphdr));
    pl_dst = buf + sizeof(struct iphdr) + sizeof(struct udphdr);

    iph->version = 4;
    iph->ihl = sizeof(struct iphdr) / 4;
    iph->tos = 0;
    iph->tot_len = htons((uint16_t)total_len);
    iph->id = htons((uint16_t)(rand() & 0xffff));
    iph->frag_off = 0;
    iph->ttl = ttl;
    iph->protocol = IPPROTO_UDP;
    iph->check = 0;
    iph->saddr = sin->sin_addr.s_addr;
    iph->daddr = din->sin_addr.s_addr;
    iph->check = fs_csum16(iph, sizeof(struct iphdr), 0);

    ulen_host = (uint16_t)(sizeof(struct udphdr) + payload_len);
    udph->source = sport_be;
    udph->dest = dport_be;
    udph->len = htons(ulen_host);
    udph->check = 0;

    if (payload_len > 0 && payload) {
        memcpy(pl_dst, payload, payload_len);
    }

    memcpy(pseudo, &iph->saddr, 4);
    memcpy(pseudo + 4, &iph->daddr, 4);
    pseudo[8] = 0;
    pseudo[9] = IPPROTO_UDP;
    pseudo[10] = (uint8_t)((ulen_host >> 8) & 0xff);
    pseudo[11] = (uint8_t)(ulen_host & 0xff);

    for (int i = 0; i < 12; i += 2) {
        psum += (uint32_t)((pseudo[i] << 8) | pseudo[i + 1]);
    }
    udph->check = fs_csum16(udph, ulen_host, psum);
    if (udph->check == 0) {
        udph->check = 0xffffU;
    }

    return (int)total_len;
}

static int fs_pkt6_parse(const uint8_t *pkt, int pkt_len,
                         struct sockaddr *saddr, struct sockaddr *daddr,
                         uint8_t *ttl, struct udphdr **udph_out,
                         int *payload_len_out)
{
    const struct ip6_hdr *ip6h;
    size_t off = sizeof(struct ip6_hdr);
    uint8_t nxt;
    size_t udp_len;

    if (!pkt || pkt_len < (int)(sizeof(struct ip6_hdr) + sizeof(struct udphdr))) {
        return -1;
    }

    ip6h = (const struct ip6_hdr *)pkt;
    if (((ip6h->ip6_vfc >> 4) & 0x0f) != 6) {
        return -1;
    }

    nxt = ip6h->ip6_nxt;
    while (nxt != IPPROTO_UDP) {
        if (nxt == 0 || nxt == 43 || nxt == 44 || nxt == 60) {
            if (off + 2 > (size_t)pkt_len) {
                return -1;
            }
            uint8_t next_hdr = pkt[off];
            size_t ext_len = (nxt == 44) ? 8 : (((size_t)pkt[off + 1] + 1) * 8);
            if (ext_len == 0 || off + ext_len > (size_t)pkt_len) {
                return -1;
            }
            nxt = next_hdr;
            off += ext_len;
        } else {
            return -1;
        }
    }

    if ((size_t)pkt_len < off + sizeof(struct udphdr)) {
        return -1;
    }

    udp_len = (size_t)pkt_len - off;

    if (saddr) {
        struct sockaddr_in6 *sin6 = (struct sockaddr_in6 *)saddr;
        memset(sin6, 0, sizeof(*sin6));
        sin6->sin6_family = AF_INET6;
        sin6->sin6_addr = ip6h->ip6_src;
    }
    if (daddr) {
        struct sockaddr_in6 *din6 = (struct sockaddr_in6 *)daddr;
        memset(din6, 0, sizeof(*din6));
        din6->sin6_family = AF_INET6;
        din6->sin6_addr = ip6h->ip6_dst;
    }
    if (ttl) {
        *ttl = ip6h->ip6_hlim;
    }
    if (udph_out) {
        *udph_out = (struct udphdr *)(pkt + off);
    }
    if (payload_len_out) {
        *payload_len_out = (int)(udp_len - sizeof(struct udphdr));
    }
    return 0;
}

static int fs_pkt6_make(uint8_t *buf, size_t buf_sz,
                        const struct sockaddr *saddr,
                        const struct sockaddr *daddr, uint8_t hlim,
                        uint16_t sport_be, uint16_t dport_be,
                        const uint8_t *payload, size_t payload_len)
{
    const struct sockaddr_in6 *sin6 = (const struct sockaddr_in6 *)saddr;
    const struct sockaddr_in6 *din6 = (const struct sockaddr_in6 *)daddr;
    uint16_t ulen_host = (uint16_t)(sizeof(struct udphdr) + payload_len);
    size_t total_len = sizeof(struct ip6_hdr) + ulen_host;
    struct ip6_hdr *ip6h;
    struct udphdr *udph;
    uint8_t *pl_dst;
    uint8_t pseudo[40];
    uint32_t psum = 0;

    if (!buf || buf_sz < total_len || payload_len > UINT16_MAX - 128) {
        return -1;
    }

    memset(buf, 0, total_len);
    ip6h = (struct ip6_hdr *)buf;
    udph = (struct udphdr *)(buf + sizeof(struct ip6_hdr));
    pl_dst = buf + sizeof(struct ip6_hdr) + sizeof(struct udphdr);

    ip6h->ip6_flow = htonl(0x60000000U);
    ip6h->ip6_plen = htons(ulen_host);
    ip6h->ip6_nxt = IPPROTO_UDP;
    ip6h->ip6_hlim = hlim;
    ip6h->ip6_src = sin6->sin6_addr;
    ip6h->ip6_dst = din6->sin6_addr;

    udph->source = sport_be;
    udph->dest = dport_be;
    udph->len = htons(ulen_host);
    udph->check = 0;

    if (payload_len > 0 && payload) {
        memcpy(pl_dst, payload, payload_len);
    }

    memcpy(pseudo, &ip6h->ip6_src, 16);
    memcpy(pseudo + 16, &ip6h->ip6_dst, 16);
    pseudo[32] = (uint8_t)((ulen_host >> 24) & 0xff);
    pseudo[33] = (uint8_t)((ulen_host >> 16) & 0xff);
    pseudo[34] = (uint8_t)((ulen_host >> 8) & 0xff);
    pseudo[35] = (uint8_t)(ulen_host & 0xff);
    pseudo[36] = 0;
    pseudo[37] = 0;
    pseudo[38] = 0;
    pseudo[39] = IPPROTO_UDP;

    for (int i = 0; i < 40; i += 2) {
        psum += (uint32_t)((pseudo[i] << 8) | pseudo[i + 1]);
    }
    udph->check = fs_csum16(udph, ulen_host, psum);
    if (udph->check == 0) {
        udph->check = 0xffffU;
    }

    return (int)total_len;
}

/* ================= Firewall Rules (nftables / iptables) ================= */

static int fs_nft_available(void)
{
    char *cmd[] = {"nft", "--version", NULL};
    return fs_execute_command(cmd, 1, NULL) == 0;
}

static const char *fs_resolve_nft_ifname(const char *name, char out[IF_NAMESIZE])
{
    char sys_dev[PATH_MAX];
    char state_file[PATH_MAX];
    FILE *fp;

    if (!name || name[0] == '\0') {
        return name;
    }

    if (if_nametoindex(name) != 0) {
        return name;
    }

    snprintf(sys_dev, sizeof(sys_dev), "/sys/class/net/%s/device", name);
    if (access(sys_dev, F_OK) == 0) {
        return name;
    }

    snprintf(state_file, sizeof(state_file), "/var/run/netifd/%s.json", name);
    fp = fopen(state_file, "r");
    if (fp) {
        char line[256];
        while (fgets(line, sizeof(line), fp)) {
            char *p = strstr(line, "\"l3_device\"");
            if (!p) {
                p = strstr(line, "\"device\"");
            }
            if (p) {
                char *q = strchr(p, ':');
                if (q) {
                    char *s = strchr(q, '"');
                    if (s) {
                        s++;
                        char *e = strchr(s, '"');
                        if (e && e > s && (size_t)(e - s) < IF_NAMESIZE) {
                            memcpy(out, s, (size_t)(e - s));
                            out[e - s] = '\0';
                            fclose(fp);
                            return out;
                        }
                    }
                }
            }
        }
        fclose(fp);
    }

    return name;
}

static void fs_append_nft_iface_filter(char *buf, size_t sz, const char *dir_kw)
{
    char resolved[IF_NAMESIZE];

    if (g_ctx.alliface || g_ctx.iface_cnt == 0) {
        return;
    }
    strncat(buf, " ", sz - strlen(buf) - 1);
    strncat(buf, dir_kw, sz - strlen(buf) - 1);
    if (g_ctx.iface_cnt == 1) {
        const char *dev = fs_resolve_nft_ifname(g_ctx.iface[0], resolved);
        strncat(buf, " \"", sz - strlen(buf) - 1);
        strncat(buf, dev, sz - strlen(buf) - 1);
        strncat(buf, "\"", sz - strlen(buf) - 1);
    } else {
        strncat(buf, " { ", sz - strlen(buf) - 1);
        for (size_t i = 0; i < g_ctx.iface_cnt; i++) {
            const char *dev = fs_resolve_nft_ifname(g_ctx.iface[i], resolved);
            if (i > 0) {
                strncat(buf, ", ", sz - strlen(buf) - 1);
            }
            strncat(buf, "\"", sz - strlen(buf) - 1);
            strncat(buf, dev, sz - strlen(buf) - 1);
            strncat(buf, "\"", sz - strlen(buf) - 1);
        }
        strncat(buf, " }", sz - strlen(buf) - 1);
    }
}

static void fs_nft_family_cleanup(const char *family_kw, const char *table_name)
{
    char *cmd[] = {
        "nft", "delete", "table", (char *)family_kw, (char *)table_name, NULL
    };
    fs_execute_command(cmd, 1, NULL);
}

static int fs_nft_family_setup(const char *family_kw, const char *table_name)
{
    char rules[RULE_BUF_SIZE];
    char if_in[256] = "";
    char if_out[256] = "";
    char *cmd[] = {"nft", "-f", "-", NULL};

    fs_nft_family_cleanup(family_kw, table_name);

    fs_append_nft_iface_filter(if_in, sizeof(if_in), "iifname");
    fs_append_nft_iface_filter(if_out, sizeof(if_out), "oifname");

    snprintf(rules, sizeof(rules),
             "table %s %s {\n"
             "  chain prerouting {\n"
             "    type filter hook prerouting priority mangle - 5; policy accept;\n"
             "    meta l4proto udp ct packets 1-5 mark and 0x%" PRIx32 " != 0x%" PRIx32 "%s queue num %" PRIu32 " bypass\n"
             "  }\n"
             "  chain postrouting {\n"
             "    type filter hook postrouting priority mangle - 5; policy accept;\n"
             "    meta l4proto udp ct packets 1-5 mark and 0x%" PRIx32 " != 0x%" PRIx32 "%s queue num %" PRIu32 " bypass\n"
             "  }\n"
             "}\n",
             family_kw, table_name,
             g_ctx.fwmask, g_ctx.fwmark, if_in, g_ctx.nfqnum,
             g_ctx.fwmask, g_ctx.fwmark, if_out, g_ctx.nfqnum);

    return fs_execute_command(cmd, 0, rules);
}

static int fs_ipt_family_setup(const char *bin, int is_v6)
{
    char mark_arg[64];
    char qnum_arg[32];
    char connbytes_arg[64];

    snprintf(mark_arg, sizeof(mark_arg), "0x%" PRIx32 "/0x%" PRIx32,
             g_ctx.fwmark, g_ctx.fwmask);
    snprintf(qnum_arg, sizeof(qnum_arg), "%" PRIu32, g_ctx.nfqnum);
    snprintf(connbytes_arg, sizeof(connbytes_arg), "1:5");

    if (g_ctx.alliface || g_ctx.iface_cnt == 0) {
        char *pre_cmd[] = {
            (char *)bin, "-t", "mangle", "-I", "PREROUTING", "-p", "udp",
            "-m", "conntrack", "--ctstate", "NEW,ESTABLISHED,RELATED",
            "-m", "connbytes", "--connbytes", connbytes_arg,
            "--connbytes-dir", "both", "--connbytes-mode", "packets",
            "-m", "mark", "!", "--mark", mark_arg,
            "-j", "NFQUEUE", "--queue-num", qnum_arg, "--queue-bypass",
            NULL
        };
        char *post_cmd[] = {
            (char *)bin, "-t", "mangle", "-I", "POSTROUTING", "-p", "udp",
            "-m", "conntrack", "--ctstate", "NEW,ESTABLISHED,RELATED",
            "-m", "connbytes", "--connbytes", connbytes_arg,
            "--connbytes-dir", "both", "--connbytes-mode", "packets",
            "-m", "mark", "!", "--mark", mark_arg,
            "-j", "NFQUEUE", "--queue-num", qnum_arg, "--queue-bypass",
            NULL
        };
        if (fs_execute_command(pre_cmd, 0, NULL) < 0 ||
            fs_execute_command(post_cmd, 0, NULL) < 0) {
            return -1;
        }
    } else {
        for (size_t i = 0; i < g_ctx.iface_cnt; i++) {
            char *pre_cmd[] = {
                (char *)bin, "-t", "mangle", "-I", "PREROUTING",
                "-i", (char *)g_ctx.iface[i], "-p", "udp",
                "-m", "conntrack", "--ctstate", "NEW,ESTABLISHED,RELATED",
                "-m", "connbytes", "--connbytes", connbytes_arg,
                "--connbytes-dir", "both", "--connbytes-mode", "packets",
                "-m", "mark", "!", "--mark", mark_arg,
                "-j", "NFQUEUE", "--queue-num", qnum_arg, "--queue-bypass",
                NULL
            };
            char *post_cmd[] = {
                (char *)bin, "-t", "mangle", "-I", "POSTROUTING",
                "-o", (char *)g_ctx.iface[i], "-p", "udp",
                "-m", "conntrack", "--ctstate", "NEW,ESTABLISHED,RELATED",
                "-m", "connbytes", "--connbytes", connbytes_arg,
                "--connbytes-dir", "both", "--connbytes-mode", "packets",
                "-m", "mark", "!", "--mark", mark_arg,
                "-j", "NFQUEUE", "--queue-num", qnum_arg, "--queue-bypass",
                NULL
            };
            if (fs_execute_command(pre_cmd, 0, NULL) < 0 ||
                fs_execute_command(post_cmd, 0, NULL) < 0) {
                return -1;
            }
        }
    }

    (void)is_v6;
    return 0;
}

static void fs_ipt_family_cleanup(const char *bin)
{
    char mark_arg[64];
    char qnum_arg[32];

    snprintf(mark_arg, sizeof(mark_arg), "0x%" PRIx32 "/0x%" PRIx32,
             g_ctx.fwmark, g_ctx.fwmask);
    snprintf(qnum_arg, sizeof(qnum_arg), "%" PRIu32, g_ctx.nfqnum);

    if (g_ctx.alliface || g_ctx.iface_cnt == 0) {
        char *pre_del[] = {
            (char *)bin, "-t", "mangle", "-D", "PREROUTING", "-p", "udp",
            "-m", "conntrack", "--ctstate", "NEW,ESTABLISHED,RELATED",
            "-m", "connbytes", "--connbytes", "1:5",
            "--connbytes-dir", "both", "--connbytes-mode", "packets",
            "-m", "mark", "!", "--mark", mark_arg,
            "-j", "NFQUEUE", "--queue-num", qnum_arg, "--queue-bypass",
            NULL
        };
        char *post_del[] = {
            (char *)bin, "-t", "mangle", "-D", "POSTROUTING", "-p", "udp",
            "-m", "conntrack", "--ctstate", "NEW,ESTABLISHED,RELATED",
            "-m", "connbytes", "--connbytes", "1:5",
            "--connbytes-dir", "both", "--connbytes-mode", "packets",
            "-m", "mark", "!", "--mark", mark_arg,
            "-j", "NFQUEUE", "--queue-num", qnum_arg, "--queue-bypass",
            NULL
        };
        fs_execute_command(pre_del, 1, NULL);
        fs_execute_command(post_del, 1, NULL);
    } else {
        for (size_t i = 0; i < g_ctx.iface_cnt; i++) {
            char *pre_del[] = {
                (char *)bin, "-t", "mangle", "-D", "PREROUTING",
                "-i", (char *)g_ctx.iface[i], "-p", "udp",
                "-m", "conntrack", "--ctstate", "NEW,ESTABLISHED,RELATED",
                "-m", "connbytes", "--connbytes", "1:5",
                "--connbytes-dir", "both", "--connbytes-mode", "packets",
                "-m", "mark", "!", "--mark", mark_arg,
                "-j", "NFQUEUE", "--queue-num", qnum_arg, "--queue-bypass",
                NULL
            };
            char *post_del[] = {
                (char *)bin, "-t", "mangle", "-D", "POSTROUTING",
                "-o", (char *)g_ctx.iface[i], "-p", "udp",
                "-m", "conntrack", "--ctstate", "NEW,ESTABLISHED,RELATED",
                "-m", "connbytes", "--connbytes", "1:5",
                "--connbytes-dir", "both", "--connbytes-mode", "packets",
                "-m", "mark", "!", "--mark", mark_arg,
                "-j", "NFQUEUE", "--queue-num", qnum_arg, "--queue-bypass",
                NULL
            };
            fs_execute_command(pre_del, 1, NULL);
            fs_execute_command(post_del, 1, NULL);
        }
    }
}

static int fs_nfrules_setup(void)
{
    if (g_ctx.skipfw) {
        E_INFO("skipping firewall rules (-f)");
        return 0;
    }

    if (!g_ctx.use_iptables && !fs_nft_available()) {
        E("nft not available, falling back to iptables/ip6tables");
        g_ctx.use_iptables = 1;
    }

    if (g_ctx.use_iptables) {
        if (g_ctx.use_ipv4 && fs_ipt_family_setup("iptables", 0) < 0) {
            return -1;
        }
        if (g_ctx.use_ipv6 && fs_ipt_family_setup("ip6tables", 1) < 0) {
            return -1;
        }
    } else {
        if (g_ctx.use_ipv4 && fs_nft_family_setup("ip", "fakesip") < 0) {
            return -1;
        }
        if (g_ctx.use_ipv6 && fs_nft_family_setup("ip6", "fakesip") < 0) {
            return -1;
        }
    }

    return 0;
}

static void fs_nfrules_cleanup(void)
{
    if (g_ctx.skipfw) {
        return;
    }
    if (g_ctx.use_iptables) {
        if (g_ctx.use_ipv4) {
            fs_ipt_family_cleanup("iptables");
        }
        if (g_ctx.use_ipv6) {
            fs_ipt_family_cleanup("ip6tables");
        }
    } else {
        if (g_ctx.use_ipv4) {
            fs_nft_family_cleanup("ip", "fakesip");
        }
        if (g_ctx.use_ipv6) {
            fs_nft_family_cleanup("ip6", "fakesip");
        }
    }
}

/* ================= Raw Packet Sending ================= */

static int fs_hop_estimate(uint8_t ttl)
{
    if (ttl == 0) {
        return 0;
    }
    if (ttl <= 64) {
        return 64 - (int)ttl;
    }
    if (ttl <= 128) {
        return 128 - (int)ttl;
    }
    return 255 - (int)ttl;
}

static uint8_t fs_calc_snd_ttl(int hops)
{
    if (g_ctx.dynamic_pct > 0 && hops > 0) {
        int dyn = (hops * g_ctx.dynamic_pct) / 100;
        if (dyn > (int)g_ctx.ttl) {
            return (uint8_t)(dyn > 255 ? 255 : dyn);
        }
    }
    return g_ctx.ttl;
}

static void fs_ipaddr_to_str(const struct sockaddr *addr,
                             char out[INET6_ADDRSTRLEN])
{
    if (!addr) {
        snprintf(out, INET6_ADDRSTRLEN, "INVALID");
        return;
    }
    if (addr->sa_family == AF_INET) {
        const struct sockaddr_in *sin = (const struct sockaddr_in *)addr;
        if (!inet_ntop(AF_INET, &sin->sin_addr, out, INET_ADDRSTRLEN)) {
            snprintf(out, INET6_ADDRSTRLEN, "INVALID");
        }
    } else if (addr->sa_family == AF_INET6) {
        const struct sockaddr_in6 *sin6 = (const struct sockaddr_in6 *)addr;
        if (!inet_ntop(AF_INET6, &sin6->sin6_addr, out, INET6_ADDRSTRLEN)) {
            snprintf(out, INET6_ADDRSTRLEN, "INVALID");
        }
    } else {
        snprintf(out, INET6_ADDRSTRLEN, "UNKNOWN");
    }
}

static int fs_bind_raw_iface(int fd, int ifindex)
{
    char ifname[IF_NAMESIZE];

    if (ifindex <= 0) {
        return 0;
    }
    if (setsockopt(fd, SOL_SOCKET, SO_BINDTOIFINDEX, &ifindex,
                   sizeof(ifindex)) == 0) {
        return 0;
    }
    if (!if_indextoname((unsigned int)ifindex, ifname)) {
        E("if_indextoname(%d): %s", ifindex, strerror(errno));
        return -1;
    }
    if (setsockopt(fd, SOL_SOCKET, SO_BINDTODEVICE, ifname,
                   strlen(ifname)) < 0) {
        E("setsockopt(SO_BINDTODEVICE, %s): %s", ifname, strerror(errno));
        return -1;
    }
    return 0;
}

static int fs_rawsock_create(int af, int type, int proto)
{
    int fd = socket(af, type, proto);
    int prio = 7;
    int rcvbuf = 128;

    if (fd < 0) {
        E("socket(%d, %d, %d): %s", af, type, proto, strerror(errno));
        return -1;
    }

    if (setsockopt(fd, SOL_SOCKET, SO_MARK, &g_ctx.fwmark,
                   sizeof(g_ctx.fwmark)) < 0) {
        E("setsockopt(SO_MARK): %s", strerror(errno));
        close(fd);
        return -1;
    }

    setsockopt(fd, SOL_SOCKET, SO_PRIORITY, &prio, sizeof(prio));
    setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &rcvbuf, sizeof(rcvbuf));
    return fd;
}

static int fs_rawsend_setup(void)
{
    g_sock_pkt = fs_rawsock_create(AF_PACKET, SOCK_DGRAM, htons(ETH_P_ALL));
    if (g_sock_pkt < 0) {
        fs_rawsend_cleanup();
        return -1;
    }

    if (g_ctx.use_ipv4) {
        g_sock_v4 = fs_rawsock_create(AF_INET, SOCK_RAW, IPPROTO_RAW);
        if (g_sock_v4 < 0) {
            fs_rawsend_cleanup();
            return -1;
        }
    }

    if (g_ctx.use_ipv6) {
        g_sock_v6 = fs_rawsock_create(AF_INET6, SOCK_RAW, IPPROTO_RAW);
        if (g_sock_v6 < 0) {
            fs_rawsend_cleanup();
            return -1;
        }
    }

    return 0;
}

static void fs_rawsend_cleanup(void)
{
    if (g_sock_pkt >= 0) {
        close(g_sock_pkt);
        g_sock_pkt = -1;
    }
    if (g_sock_v4 >= 0) {
        close(g_sock_v4);
        g_sock_v4 = -1;
    }
    if (g_sock_v6 >= 0) {
        close(g_sock_v6);
        g_sock_v6 = -1;
    }
    g_sock_v4_if = -1;
    g_sock_v6_if = -1;
}

static int fs_sendto_raw_ip(const struct sockaddr_ll *sll,
                            const struct sockaddr *daddr,
                            const uint8_t *pkt, size_t pkt_len)
{
    int fd;
    socklen_t addrlen;
    ssize_t sent;

    if (daddr->sa_family == AF_INET) {
        fd = g_sock_v4;
        addrlen = sizeof(struct sockaddr_in);
        if (fd < 0) {
            return -1;
        }
        if (sll->sll_ifindex > 0 && sll->sll_ifindex != g_sock_v4_if) {
            if (fs_bind_raw_iface(fd, sll->sll_ifindex) < 0) {
                return -1;
            }
            g_sock_v4_if = sll->sll_ifindex;
        }
    } else if (daddr->sa_family == AF_INET6) {
        fd = g_sock_v6;
        addrlen = sizeof(struct sockaddr_in6);
        if (fd < 0) {
            return -1;
        }
        if (sll->sll_ifindex > 0 && sll->sll_ifindex != g_sock_v6_if) {
            if (fs_bind_raw_iface(fd, sll->sll_ifindex) < 0) {
                return -1;
            }
            g_sock_v6_if = sll->sll_ifindex;
        }
    } else {
        return -1;
    }

    sent = sendto(fd, pkt, pkt_len, 0, daddr, addrlen);
    if (sent < 0 && errno != EPERM) {
        E("sendto(raw): %s", strerror(errno));
        return -1;
    }
    return 0;
}

static int fs_emit_spoof_pkt(const struct sockaddr_ll *sll,
                             const struct sockaddr *src_ip,
                             const struct sockaddr *dst_ip,
                             uint8_t ttl, uint16_t sport_be,
                             uint16_t dport_be, int use_raw_ip)
{
    uint8_t pkt_buf[1600];
    uint8_t *payload = NULL;
    size_t payload_len = 0;
    int built_len = -1;

    fs_payload_get(&payload, &payload_len);
    if (!payload || payload_len == 0) {
        return -1;
    }

    if (dst_ip->sa_family == AF_INET) {
        built_len = fs_pkt4_make(pkt_buf, sizeof(pkt_buf), src_ip, dst_ip,
                                 ttl, sport_be, dport_be, payload, payload_len);
    } else if (dst_ip->sa_family == AF_INET6) {
        built_len = fs_pkt6_make(pkt_buf, sizeof(pkt_buf), src_ip, dst_ip,
                                 ttl, sport_be, dport_be, payload, payload_len);
    }

    if (built_len < 0) {
        E("failed to construct spoof UDP packet");
        return -1;
    }

    if (use_raw_ip) {
        return fs_sendto_raw_ip(sll, dst_ip, pkt_buf, (size_t)built_len);
    }

    if (sll->sll_ifindex > 0 && g_sock_pkt >= 0) {
        ssize_t n = sendto(g_sock_pkt, pkt_buf, (size_t)built_len, 0,
                           (const struct sockaddr *)sll, sizeof(*sll));
        if (n < 0 && errno != EPERM) {
            E("sendto(packet): %s", strerror(errno));
            return -1;
        }
    }
    return 0;
}

static int fs_rawsend_handle(struct sockaddr_ll *sll, const uint8_t *pkt_data,
                           int pkt_len, int *modified)
{
    uint16_t ethertype = ntohs(sll->sll_protocol);
    struct sockaddr_storage s_store, d_store;
    struct sockaddr *saddr = (struct sockaddr *)&s_store;
    struct sockaddr *daddr = (struct sockaddr *)&d_store;
    struct udphdr *udph = NULL;
    uint8_t src_ttl = 0;
    int udp_payload_len = 0;
    char src_str[INET6_ADDRSTRLEN], dst_str[INET6_ADDRSTRLEN];

    if (modified) {
        *modified = 0;
    }

    if (g_ctx.use_ipv4 && ethertype == ETH_P_IP) {
        if (fs_pkt4_parse(pkt_data, pkt_len, saddr, daddr, &src_ttl,
                          &udph, &udp_payload_len) < 0) {
            return NF_ACCEPT;
        }
    } else if (g_ctx.use_ipv6 && ethertype == ETH_P_IPV6) {
        if (fs_pkt6_parse(pkt_data, pkt_len, saddr, daddr, &src_ttl,
                          &udph, &udp_payload_len) < 0) {
            return NF_ACCEPT;
        }
    } else {
        return NF_ACCEPT;
    }

    if (fs_should_bypass_by_dir(saddr, daddr, sll->sll_pkttype)) {
        return NF_ACCEPT;
    }

    fs_ipaddr_to_str(saddr, src_str);
    fs_ipaddr_to_str(daddr, dst_str);

    if (sll->sll_pkttype == PACKET_HOST) {
        fs_srcinfo_put(saddr, src_ttl, sll->sll_addr);

        if (!g_ctx.inbound) {
            E_INFO("%s:%u -> %s:%u (inbound skipped)",
                   src_str, ntohs(udph->source), dst_str, ntohs(udph->dest));
            return NF_ACCEPT;
        }

        uint8_t send_ttl = g_ctx.ttl;
        if (!g_ctx.nohopest) {
            int hops = fs_hop_estimate(src_ttl);
            if (hops > 0 && hops <= (int)g_ctx.ttl) {
                return NF_ACCEPT;
            }
            send_ttl = fs_calc_snd_ttl(hops);
        }

        for (int i = 0; i < g_ctx.repeat; i++) {
            fs_emit_spoof_pkt(sll, daddr, saddr, send_ttl,
                              udph->dest, udph->source, 0);
        }
        E_INFO("SPOOF IN %s:%u <- %s:%u ttl=%u x%d",
               dst_str, ntohs(udph->dest), src_str, ntohs(udph->source),
               send_ttl, g_ctx.repeat);
    } else if (sll->sll_pkttype == PACKET_OUTGOING) {
        uint8_t cached_ttl = 0;
        uint8_t cached_mac[8];

        if (fs_srcinfo_get(daddr, &cached_ttl, cached_mac) == 0) {
            src_ttl = cached_ttl;
        }

        if (!g_ctx.outbound) {
            E_INFO("%s:%u -> %s:%u (outbound skipped)",
                   src_str, ntohs(udph->source), dst_str, ntohs(udph->dest));
            return NF_ACCEPT;
        }

        uint8_t send_ttl = g_ctx.ttl;
        if (!g_ctx.nohopest) {
            int hops = fs_hop_estimate(src_ttl);
            send_ttl = fs_calc_snd_ttl(hops);
        }

        for (int i = 0; i < g_ctx.repeat; i++) {
            fs_emit_spoof_pkt(sll, saddr, daddr, send_ttl,
                              udph->source, udph->dest, 1);
        }
        E_INFO("SPOOF OUT %s:%u -> %s:%u ttl=%u x%d",
               src_str, ntohs(udph->source), dst_str, ntohs(udph->dest),
               send_ttl, g_ctx.repeat);
    }

    return NF_ACCEPT;
}

/* ================= NFQUEUE Loop ================= */

static int fs_nfq_cb(struct nfq_q_handle *qh, struct nfgenmsg *nfmsg,
                     struct nfq_data *nfa, void *cb_data)
{
    struct nfqnl_msg_packet_hdr *ph;
    struct nfqnl_msg_packet_hw *hwph;
    unsigned char *payload = NULL;
    int payload_len;
    uint32_t pkt_id;
    uint32_t iif = nfq_get_indev(nfa);
    uint32_t oif = nfq_get_outdev(nfa);
    struct sockaddr_ll sll;
    int verdict = NF_ACCEPT;
    int modified = 0;

    (void)nfmsg;
    (void)cb_data;

    ph = nfq_get_msg_packet_hdr(nfa);
    if (!ph) {
        return -1;
    }
    pkt_id = ntohl(ph->packet_id);

    payload_len = nfq_get_payload(nfa, &payload);
    if (payload_len < 0 || !payload) {
        return nfq_set_verdict(qh, pkt_id, NF_ACCEPT, 0, NULL);
    }

    memset(&sll, 0, sizeof(sll));
    sll.sll_family = AF_PACKET;
    sll.sll_protocol = ph->hw_protocol;

    if (oif > 0) {
        sll.sll_pkttype = PACKET_OUTGOING;
        sll.sll_ifindex = (int)oif;
    } else if (iif > 0) {
        sll.sll_pkttype = PACKET_HOST;
        sll.sll_ifindex = (int)iif;
    } else {
        return nfq_set_verdict(qh, pkt_id, NF_ACCEPT, 0, NULL);
    }

    hwph = nfq_get_packet_hw(nfa);
    if (hwph) {
        sll.sll_halen = sizeof(hwph->hw_addr);
        memcpy(sll.sll_addr, hwph->hw_addr, sizeof(hwph->hw_addr));
    }

    verdict = fs_rawsend_handle(&sll, payload, payload_len, &modified);
    if (verdict < 0) {
        verdict = NF_ACCEPT;
    }

    if (modified && verdict != NF_DROP) {
        return nfq_set_verdict(qh, pkt_id, verdict, (uint32_t)payload_len,
                               payload);
    }
    return nfq_set_verdict(qh, pkt_id, verdict, 0, NULL);
}

static int fs_nfq_setup(void)
{
    int rcvbuf = 1048576;

    g_nfq_h = nfq_open();
    if (!g_nfq_h) {
        E("nfq_open(): %s", strerror(errno));
        return -1;
    }

    g_nfq_qh = nfq_create_queue(g_nfq_h, (uint16_t)g_ctx.nfqnum,
                                &fs_nfq_cb, NULL);
    if (!g_nfq_qh) {
        E("nfq_create_queue(%u): %s", g_ctx.nfqnum, strerror(errno));
        nfq_close(g_nfq_h);
        g_nfq_h = NULL;
        return -1;
    }

    if (nfq_set_mode(g_nfq_qh, NFQNL_COPY_PACKET, 0xffff) < 0) {
        E("nfq_set_mode(): %s", strerror(errno));
        nfq_destroy_queue(g_nfq_qh);
        nfq_close(g_nfq_h);
        g_nfq_qh = NULL;
        g_nfq_h = NULL;
        return -1;
    }

    if (nfq_set_queue_flags(g_nfq_qh, NFQA_CFG_F_FAIL_OPEN,
                            NFQA_CFG_F_FAIL_OPEN) < 0) {
        E("nfq_set_queue_flags(FAIL_OPEN): %s", strerror(errno));
    }

    g_nfq_fd = nfq_fd(g_nfq_h);
    setsockopt(g_nfq_fd, SOL_SOCKET, SO_RCVBUFFORCE, &rcvbuf, sizeof(rcvbuf));

    return 0;
}

static void fs_nfq_cleanup(void)
{
    if (g_nfq_qh) {
        nfq_destroy_queue(g_nfq_qh);
        g_nfq_qh = NULL;
    }
    if (g_nfq_h) {
        nfq_close(g_nfq_h);
        g_nfq_h = NULL;
    }
    g_nfq_fd = -1;
}

static int fs_nfq_loop(void)
{
    const size_t buf_sz = 65536;
    char *buf = malloc(buf_sz);
    int err_streak = 0;

    if (!buf) {
        E("malloc() nfq loop buffer: %s", strerror(errno));
        return -1;
    }

    E_INFO("nfqueue loop started on queue=%" PRIu32, g_ctx.nfqnum);

    while (!g_ctx.exit) {
        if (g_ctx.reload_fw) {
            g_ctx.reload_fw = 0;
            fs_logger_reopen_if_stale();
            E_INFO("reloading payloads and firewall rules on SIGHUP...");
            if (fs_payload_setup() < 0) {
                E("Failed to reload payloads on SIGHUP");
            }
            fs_nfrules_cleanup();
            if (fs_nfrules_setup() < 0) {
                E("Failed to reload firewall rules");
            }
        }

        if (err_streak >= 100) {
            E("Too many consecutive NFQUEUE errors, exiting");
            free(buf);
            return -1;
        }

        ssize_t n = recv(g_nfq_fd, buf, buf_sz, 0);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            if (errno == EAGAIN || errno == EWOULDBLOCK ||
                errno == ENOBUFS || errno == ETIMEDOUT) {
                err_streak++;
                usleep(10000);
                continue;
            }
            E("recv(nfq): %s", strerror(errno));
            err_streak++;
            usleep(10000);
            continue;
        }

        if (nfq_handle_packet(g_nfq_h, buf, (int)n) < 0) {
            err_streak++;
            continue;
        }

        err_streak = 0;
    }

    free(buf);
    return 0;
}

/* ================= CLI & Entrypoint ================= */

static void fs_print_usage(const char *prog)
{
    fprintf(stderr,
        "Usage: %s [options]\n"
        "\n"
        "Interface Options:\n"
        "  -a                 work on all network interfaces (ignores -i)\n"
        "  -i <interface>     work on specified network interface\n"
        "\n"
        "Payload Options:\n"
        "  -b <file>          use UDP payload from binary file\n"
        "  -u <uri>           use specified SIP URI\n"
        "\n"
        "General Options:\n"
        "  -0                 process inbound packets\n"
        "  -1                 process outbound packets\n"
        "  -4                 process IPv4 connections\n"
        "  -6                 process IPv6 connections\n"
        "  -B <0|1>           bypass LAN/multicast/broadcast/loopback (default: 1)\n"
        "  -d                 run as a daemon\n"
        "  -k                 kill running fakesip process\n"
        "  -s                 enable silent mode\n"
        "  -w <file>          write log to <file> instead of stderr\n"
        "\n"
        "Advanced Options:\n"
        "  -f                 skip firewall rules\n"
        "  -g                 disable hop count estimation\n"
        "  -m <mark>          fwmark for bypassing the queue (default: 0x10000)\n"
        "  -n <number>        netfilter queue number (default: 513)\n"
        "  -r <repeat>        duplicate generated packets <repeat> times (1..10)\n"
        "  -t <ttl>           TTL for generated packets (1..255)\n"
        "  -x <mask>          fwmark mask (0 or 1..UINT32_MAX)\n"
        "  -y <pct>           dynamic TTL percentage (0 or 1..99)\n"
        "  -z                 use iptables/ip6tables instead of nft\n"
        "\n"
        "Version: %s\n",
        prog ? prog : PROGNAME, VERSION);
}

static int fs_parse_u64_range(const char *arg, unsigned long long min_v,
                              unsigned long long max_v,
                              unsigned long long *out)
{
    char *endptr = NULL;
    unsigned long long val;

    if (!arg || arg[0] == '\0') {
        return -1;
    }
    errno = 0;
    val = strtoull(arg, &endptr, 0);
    if (errno != 0 || !endptr || *endptr != '\0') {
        return -1;
    }
    if (val < min_v || val > max_v) {
        return -1;
    }
    *out = val;
    return 0;
}

int main(int argc, char *argv[])
{
    const char *prog = (argc > 0 && argv[0]) ? argv[0] : PROGNAME;
    size_t pl_cap = MAX_PAYLOADS;
    size_t if_cap = MAX_IFACES;
    int opt;
    unsigned long long tmp = 0;
    int exit_code = EXIT_FAILURE;

    if (argc <= 1) {
        fs_print_usage(prog);
        return EXIT_FAILURE;
    }

    g_ctx.plinfo = calloc(pl_cap, sizeof(*g_ctx.plinfo));
    g_ctx.iface = calloc(if_cap, sizeof(*g_ctx.iface));
    if (!g_ctx.plinfo || !g_ctx.iface) {
        fprintf(stderr, "%s: calloc(): %s\n", prog, strerror(errno));
        goto fail_alloc;
    }

    while ((opt = getopt(argc, argv, "0146aB:b:dfgi:km:n:r:st:u:w:x:y:z")) != -1) {
        switch (opt) {
            case '0':
                g_ctx.inbound = 1;
                break;
            case '1':
                g_ctx.outbound = 1;
                break;
            case '4':
                g_ctx.use_ipv4 = 1;
                break;
            case '6':
                g_ctx.use_ipv6 = 1;
                break;
            case 'a':
                g_ctx.alliface = 1;
                break;
            case 'B':
                if (fs_parse_u64_range(optarg, 0, 1, &tmp) < 0) {
                    fprintf(stderr, "%s: invalid value for -B (0 or 1)\n", prog);
                    goto fail_alloc;
                }
                g_ctx.bypass_lan = (int)tmp;
                break;
            case 'b':
            case 'u':
                if (!optarg || optarg[0] == '\0') {
                    fprintf(stderr, "%s: -%c requires a non-empty value\n",
                            prog, opt);
                    goto fail_alloc;
                }
                if (g_ctx.plinfo_cnt + 1 >= pl_cap) {
                    size_t ncap = pl_cap * 2;
                    struct fs_payload_info *nptr =
                        realloc(g_ctx.plinfo, ncap * sizeof(*nptr));
                    if (!nptr) {
                        fprintf(stderr, "%s: realloc(): %s\n", prog,
                                strerror(errno));
                        goto fail_alloc;
                    }
                    memset(nptr + pl_cap, 0, (ncap - pl_cap) * sizeof(*nptr));
                    g_ctx.plinfo = nptr;
                    pl_cap = ncap;
                }
                g_ctx.plinfo[g_ctx.plinfo_cnt].type =
                    (opt == 'b') ? FS_PAYLOAD_CUSTOM : FS_PAYLOAD_SIP;
                g_ctx.plinfo[g_ctx.plinfo_cnt].info = optarg;
                g_ctx.plinfo_cnt++;
                break;
            case 'd':
                g_ctx.daemon = 1;
                break;
            case 'f':
                g_ctx.skipfw = 1;
                break;
            case 'g':
                g_ctx.nohopest = 1;
                break;
            case 'i':
                if (!optarg || optarg[0] == '\0' ||
                    strlen(optarg) >= IFNAMSIZ) {
                    fprintf(stderr, "%s: invalid interface name: %s\n",
                            prog, optarg ? optarg : "");
                    goto fail_alloc;
                }
                if (g_ctx.iface_cnt + 1 >= if_cap) {
                    size_t ncap = if_cap * 2;
                    const char **nptr =
                        realloc(g_ctx.iface, ncap * sizeof(*nptr));
                    if (!nptr) {
                        fprintf(stderr, "%s: realloc(): %s\n", prog,
                                strerror(errno));
                        goto fail_alloc;
                    }
                    memset(nptr + if_cap, 0, (ncap - if_cap) * sizeof(*nptr));
                    g_ctx.iface = nptr;
                    if_cap = ncap;
                }
                g_ctx.iface[g_ctx.iface_cnt++] = optarg;
                break;
            case 'k':
                g_ctx.killproc = 1;
                break;
            case 'm':
                if (fs_parse_u64_range(optarg, 1, UINT32_MAX, &tmp) < 0) {
                    fprintf(stderr, "%s: invalid value for -m\n", prog);
                    goto fail_alloc;
                }
                g_ctx.fwmark = (uint32_t)tmp;
                break;
            case 'n':
                if (fs_parse_u64_range(optarg, 1, UINT32_MAX, &tmp) < 0) {
                    fprintf(stderr, "%s: invalid value for -n\n", prog);
                    goto fail_alloc;
                }
                g_ctx.nfqnum = (uint32_t)tmp;
                break;
            case 'r':
                if (fs_parse_u64_range(optarg, 1, 10, &tmp) < 0) {
                    fprintf(stderr, "%s: invalid value for -r (1..10)\n",
                            prog);
                    goto fail_alloc;
                }
                g_ctx.repeat = (int)tmp;
                break;
            case 's':
                g_ctx.silent = 1;
                break;
            case 't':
                if (fs_parse_u64_range(optarg, 1, 255, &tmp) < 0) {
                    fprintf(stderr, "%s: invalid value for -t (1..255)\n",
                            prog);
                    goto fail_alloc;
                }
                g_ctx.ttl = (uint8_t)tmp;
                break;
            case 'w':
                if (!optarg || optarg[0] == '\0' ||
                    strlen(optarg) >= PATH_MAX) {
                    fprintf(stderr, "%s: invalid log path\n", prog);
                    goto fail_alloc;
                }
                g_ctx.logpath = optarg;
                break;
            case 'x':
                if (fs_parse_u64_range(optarg, 0, UINT32_MAX, &tmp) < 0) {
                    fprintf(stderr, "%s: invalid value for -x\n", prog);
                    goto fail_alloc;
                }
                g_ctx.fwmask = (uint32_t)tmp;
                break;
            case 'y':
                if (fs_parse_u64_range(optarg, 0, 99, &tmp) < 0) {
                    fprintf(stderr, "%s: invalid value for -y (0..99)\n",
                            prog);
                    goto fail_alloc;
                }
                g_ctx.dynamic_pct = (int)tmp;
                break;
            case 'z':
                g_ctx.use_iptables = 1;
                break;
            default:
                fs_print_usage(prog);
                goto fail_alloc;
        }
    }

    if (g_ctx.killproc) {
        if (fs_logger_setup() < 0) {
            goto fail_alloc;
        }
        int krc = fs_kill_running(SIGTERM);
        fs_logger_cleanup();
        free(g_ctx.plinfo);
        free(g_ctx.iface);
        return (krc == 0) ? EXIT_SUCCESS : EXIT_FAILURE;
    }

    if (!g_ctx.inbound && !g_ctx.outbound) {
        g_ctx.inbound = 1;
        g_ctx.outbound = 1;
    }

    if (!g_ctx.use_ipv4 && !g_ctx.use_ipv6) {
        g_ctx.use_ipv4 = 1;
        g_ctx.use_ipv6 = 1;
    }

    if (g_ctx.fwmask == 0) {
        g_ctx.fwmask = g_ctx.fwmark;
    } else if ((g_ctx.fwmark & g_ctx.fwmask) != g_ctx.fwmark) {
        fprintf(stderr,
                "%s: fwmark/fwmask mismatch: (fwmark & fwmask) != fwmark\n",
                prog);
        goto fail_alloc;
    }

    if (g_ctx.plinfo_cnt == 0) {
        g_ctx.plinfo[0].type = FS_PAYLOAD_SIP;
        g_ctx.plinfo[0].info = NULL;
        g_ctx.plinfo_cnt = 1;
    }

    if (!g_ctx.alliface && g_ctx.iface_cnt == 0) {
        fprintf(stderr, "%s: option -i or -a is required\n", prog);
        goto fail_alloc;
    }

    if (g_ctx.dynamic_pct > 0 && g_ctx.nohopest) {
        fprintf(stderr, "%s: option -y cannot be used together with -g\n",
                prog);
        goto fail_alloc;
    }

    if (g_ctx.daemon) {
        if (daemon(0, 0) < 0) {
            fprintf(stderr, "%s: daemon(): %s\n", prog, strerror(errno));
            goto fail_alloc;
        }
        if (!g_ctx.logpath) {
            g_ctx.silent = 1;
        }
    }

    srand((unsigned int)time(NULL) ^ (unsigned int)getpid());

    if (fs_logger_setup() < 0) {
        goto fail_alloc;
    }

    fs_log_startup_params();

    if (fs_payload_setup() < 0) {
        EE(T(fs_payload_setup));
        goto fail_logger;
    }

    if (fs_srcinfo_setup() < 0) {
        EE(T(fs_srcinfo_setup));
        goto fail_payload;
    }

    if (fs_rawsend_setup() < 0) {
        EE(T(fs_rawsend_setup));
        goto fail_srcinfo;
    }

    if (fs_nfq_setup() < 0) {
        EE(T(fs_nfq_setup));
        goto fail_rawsend;
    }

    if (fs_nfrules_setup() < 0) {
        EE(T(fs_nfrules_setup));
        goto fail_nfq;
    }

    if (fs_signal_setup() < 0) {
        EE(T(fs_signal_setup));
        goto fail_rules;
    }

    if (setpriority(PRIO_PROCESS, getpid(), -20) < 0) {
        E("setpriority(-20): %s", strerror(errno));
    }

    if (fs_nfq_loop() == 0) {
        exit_code = EXIT_SUCCESS;
    }

    E_INFO("stopping %s (exit_code=%d)...", PROGNAME, exit_code);

fail_rules:
    fs_nfrules_cleanup();
fail_nfq:
    fs_nfq_cleanup();
fail_rawsend:
    fs_rawsend_cleanup();
fail_srcinfo:
    fs_srcinfo_cleanup();
fail_payload:
    fs_payload_cleanup();
fail_logger:
    fs_logger_cleanup();
fail_alloc:
    free(g_ctx.plinfo);
    free(g_ctx.iface);
    return exit_code;
}