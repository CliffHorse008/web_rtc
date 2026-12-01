#include "ice/rtc_srflx.h"
#include "ice/rtc_ice.h"

#include <arpa/inet.h>
#include <errno.h>
#include <netdb.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/timerfd.h>
#include <unistd.h>

struct rtc_binding_probe {
    struct sockaddr_in server;
    uint8_t request[RTC_STUN_HEADER_SIZE];
    struct sockaddr_in mapped;
    struct in_addr base;
    int pending;
};

static int same_address(const struct sockaddr_in *a, const struct sockaddr_in *b)
{
    return a->sin_addr.s_addr == b->sin_addr.s_addr && a->sin_port == b->sin_port;
}

int rtc_stun_resolve_servers(rtc_context_t *context, const rtc_ice_server_t *servers, size_t count,
                             struct sockaddr_in **out, size_t *out_count)
{
    struct sockaddr_in *endpoints = NULL;
    size_t n = 0;
    struct addrinfo hints = {.ai_family = AF_INET, .ai_socktype = SOCK_DGRAM};
    for (size_t i = 0; i < count; ++i) {
        if (servers[i].type != RTC_ICE_SERVER_STUN || servers[i].transport != RTC_ICE_TRANSPORT_UDP)
            continue;
        struct addrinfo *addresses;
        int rc = getaddrinfo(servers[i].host, NULL, &hints, &addresses);
        if (rc != 0) {
            rtc_log_write(context, 0, RTC_LOG_WARN, "stun", "跳过 STUN 服务 host=%s 原因=%s",
                          servers[i].host, gai_strerror(rc));
            continue;
        }
        for (struct addrinfo *a = addresses; a; a = a->ai_next) {
            struct sockaddr_in addr = *(const struct sockaddr_in *)a->ai_addr;
            addr.sin_port = htons(servers[i].port ? servers[i].port : 3478);
            size_t j = 0;
            while (j < n && !same_address(&endpoints[j], &addr)) ++j;
            if (j < n) continue;
            struct sockaddr_in *more = NULL;
            /* 扩容前检查元素数，避免加法或字节数乘法溢出。 */
            if (n < SIZE_MAX / sizeof(*endpoints))
                more = realloc(endpoints, (n + 1) * sizeof(*endpoints));
            if (!more) {
                freeaddrinfo(addresses);
                free(endpoints);
                return RTC_ENOMEM;
            }
            endpoints = more;
            endpoints[n++] = addr;
        }
        freeaddrinfo(addresses);
    }
    *out = endpoints;
    *out_count = n;
    return RTC_OK;
}

static void stop_timer(rtc_session_t *s)
{
    if (s->gather_fd >= 0) close(s->gather_fd);
    s->gather_fd = -1;
}

static void finish_probe(rtc_session_t *s, struct rtc_binding_probe *probe)
{
    probe->pending = 0;
    for (size_t i = 0; i < s->probe_count; ++i)
        if (s->probes[i].pending) return;
    stop_timer(s);
}

void rtc_srflx_close(rtc_session_t *s)
{
    stop_timer(s);
    free(s->probes);
    s->probes = NULL;
    s->probe_count = 0;
}

static void transmit(rtc_session_t *s)
{
    uint64_t now = rtc_now_ms();
    size_t active = 0;
    for (size_t i = 0; i < s->probe_count; ++i) {
        struct rtc_binding_probe *p = &s->probes[i];
        if (!p->pending) continue;
        if (now >= s->gather_deadline_ms) {
            char address[INET_ADDRSTRLEN];
            inet_ntop(AF_INET, &p->server.sin_addr, address, sizeof(address));
            RTC_SESSION_LOG(s, RTC_LOG_WARN, "stun", "srflx 探测超时 server=%s:%u attempts=%u",
                            address, ntohs(p->server.sin_port), s->gather_attempt);
            p->pending = 0;
            continue;
        }
        if (sendto(s->ice_fd, p->request, sizeof(p->request), 0,
                   (const struct sockaddr *)&p->server, sizeof(p->server)) < 0)
            RTC_SESSION_LOG(s, RTC_LOG_DEBUG, "stun", "Binding 探测发送失败 server=%zu errno=%d", i, errno);
        ++active;
    }
    if (!active) {
        stop_timer(s);
        return;
    }
    uint64_t delay = 500u << (s->gather_attempt < 3 ? s->gather_attempt : 3);
    if (delay > s->gather_deadline_ms - now) delay = s->gather_deadline_ms - now;
    ++s->gather_attempt;
    RTC_SESSION_LOG(s, RTC_LOG_DEBUG, "stun", "srflx Binding attempt=%u pending=%zu", s->gather_attempt, active);
    struct itimerspec timer = {.it_value = {.tv_sec = delay / 1000, .tv_nsec = delay % 1000 * 1000000}};
    if (timerfd_settime(s->gather_fd, 0, &timer, NULL) < 0) {
        RTC_SESSION_LOG(s, RTC_LOG_WARN, "stun", "srflx 定时失败 errno=%d", errno);
        stop_timer(s);
    }
}

void rtc_srflx_start(rtc_session_t *s)
{
    size_t count = s->context->stun_endpoint_count;
    if (!count || s->probes) return;
    s->probes = calloc(count, sizeof(*s->probes));
    s->gather_fd = timerfd_create(CLOCK_MONOTONIC, TFD_NONBLOCK | TFD_CLOEXEC);
    struct epoll_event event = {.events = EPOLLIN, .data.u64 = rtc_event_tag(s->id, RTC_EVENT_GATHER)};
    if (!s->probes || s->gather_fd < 0 ||
        epoll_ctl(s->context->epoll_fd, EPOLL_CTL_ADD, s->gather_fd, &event) < 0) {
        RTC_SESSION_LOG(s, RTC_LOG_WARN, "stun", "无法启动 srflx 收集，保留 Host 候选");
        rtc_srflx_close(s);
        return;
    }
    s->probe_count = count;
    s->gather_attempt = 0;
    s->gather_deadline_ms = rtc_now_ms() + (s->config.ice_timeout_ms ? s->config.ice_timeout_ms : 5000);
    for (size_t i = 0; i < count; ++i) {
        struct rtc_binding_probe *p = &s->probes[i];
        uint8_t id[RTC_STUN_TRANSACTION_ID_SIZE];
        size_t length;
        p->server = s->context->stun_endpoints[i];
        if (!rtc_stun_generate_transaction_id(id) &&
            !rtc_stun_build_binding_request(id, p->request, sizeof(p->request), &length)) {
            p->pending = 1;
            char address[INET_ADDRSTRLEN];
            inet_ntop(AF_INET, &p->server.sin_addr, address, sizeof(address));
            RTC_SESSION_LOG(s, RTC_LOG_DEBUG, "stun", "启动 srflx 探测 server=%zu %s:%u generation=%u",
                            i, address, ntohs(p->server.sin_port), s->ice_generation);
        } else {
            RTC_SESSION_LOG(s, RTC_LOG_WARN, "stun", "创建 Binding 事务失败 server=%zu", i);
        }
    }
    transmit(s);
}

void rtc_srflx_retry(rtc_session_t *s)
{
    uint64_t ticks;
    if (s->gather_fd >= 0 && read(s->gather_fd, &ticks, sizeof(ticks)) == sizeof(ticks))
        transmit(s);
}

int rtc_srflx_response(rtc_session_t *s, const struct sockaddr_in *from, struct in_addr local,
                       const rtc_stun_message_t *m, const uint8_t *packet)
{
    if (s->gather_fd < 0 || (m->type != RTC_STUN_BINDING_SUCCESS_RESPONSE &&
                             m->type != RTC_STUN_BINDING_ERROR_RESPONSE)) return 0;
    for (size_t i = 0; i < s->probe_count; ++i) {
        struct rtc_binding_probe *p = &s->probes[i];
        if (!p->pending || !same_address(from, &p->server) ||
            memcmp(m->transaction_id, p->request + 8, RTC_STUN_TRANSACTION_ID_SIZE)) continue;
        if (m->fingerprint_offset && !rtc_stun_valid_fingerprint(packet, m)) {
            RTC_SESSION_LOG(s, RTC_LOG_DEBUG, "stun", "忽略指纹错误的收集响应 server=%zu", i);
            return 1;
        }
        if (rtc_now_ms() >= s->gather_deadline_ms) return 1;
        if (m->type == RTC_STUN_BINDING_ERROR_RESPONSE) {
            RTC_SESSION_LOG(s, RTC_LOG_WARN, "stun", "srflx 服务返回错误 code=%u", m->error_code);
            finish_probe(s, p);
            return 1;
        }
        if (!m->has_mapped_address || m->mapped_address_family != 1 || !m->mapped_port ||
            !local.s_addr) return 1;
        p->mapped.sin_family = AF_INET;
        memcpy(&p->mapped.sin_addr, m->mapped_address, sizeof(struct in_addr));
        p->mapped.sin_port = htons(m->mapped_port);
        p->base = local;
        finish_probe(s, p);
        /* 同一基地址和传输地址只公告一次。无 NAT 时保留优先级更高的 Host。 */
        if (!p->mapped.sin_addr.s_addr ||
            (p->mapped.sin_addr.s_addr == local.s_addr && m->mapped_port == s->ice_port)) return 1;
        for (size_t j = 0; j < s->probe_count; ++j) {
            if (j != i && s->probes[j].base.s_addr == local.s_addr &&
                same_address(&s->probes[j].mapped, &p->mapped)) return 1;
        }
        char mapped[INET_ADDRSTRLEN], base[INET_ADDRSTRLEN], candidate[192];
        inet_ntop(AF_INET, &p->mapped.sin_addr, mapped, sizeof(mapped));
        inet_ntop(AF_INET, &local, base, sizeof(base));
        snprintf(candidate, sizeof(candidate), "s%08x%08x 1 UDP 1694498815 %s %u typ srflx raddr %s rport %u",
                 ntohl(local.s_addr), ntohl(from->sin_addr.s_addr), mapped, m->mapped_port, base, s->ice_port);
        RTC_SESSION_LOG(s, RTC_LOG_INFO, "ice", "收集 srflx %s:%u base=%s:%u", mapped, m->mapped_port, base, s->ice_port);
        if (s->config.ice_policy != RTC_ICE_POLICY_RELAY) rtc_ice_emit_candidate(s, candidate);
        return 1;
    }
    return 0;
}
