#include "turn/rtc_turn.h"
#include "core/rtc_tcp.h"
#include "turn/rtc_turn_wire.h"
#include "ice/rtc_ice.h"
#include "security/rtc_dtls.h"

#include <arpa/inet.h>
#include <errno.h>
#include <netdb.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/timerfd.h>
#include <time.h>
#include <unistd.h>
#include <mbedtls/platform_util.h>

struct rtc_turn {
    struct sockaddr_in server, relay, bound_peer, binding_peer;
    struct turn_auth auth;
    char password[513];
    struct rtc_tcp *tcp;
    int timer;
    uint16_t channel, binding_channel;
    unsigned method, attempts, challenges;
    uint8_t request[1664];
    size_t request_len;
    uint64_t deadline, retry_at, refresh_at, bind_at;
};

static int same_peer(const struct sockaddr_in *a, const struct sockaddr_in *b)
{
    return a->sin_family == b->sin_family && a->sin_port == b->sin_port &&
           a->sin_addr.s_addr == b->sin_addr.s_addr;
}

void rtc_turn_configure(rtc_context_t *ctx)
{
    /* 每个会话使用一个分配。配置阶段选择优先级最高的可解析 IPv4 服务。 */
    ctx->turn_server.sin_family = 0;
    for (size_t i = 0; i < ctx->ice_server_count; ++i) {
        rtc_ice_server_t *server = &ctx->ice_servers[i];
        if (server->type != RTC_ICE_SERVER_TURN || (server->transport != RTC_ICE_TRANSPORT_UDP &&
                                                    server->transport != RTC_ICE_TRANSPORT_TCP) ||
            (ctx->turn_server.sin_family && server->priority <= ctx->ice_servers[ctx->turn_server_index].priority))
            continue;
        struct addrinfo hints = {.ai_family = AF_INET, .ai_socktype = server->transport == RTC_ICE_TRANSPORT_TCP ? SOCK_STREAM : SOCK_DGRAM}, *list;
        int rc = getaddrinfo(server->host, NULL, &hints, &list);
        if (rc) {
            rtc_log_write(ctx, 0, RTC_LOG_WARN, "turn", "域名解析失败 host=%s rc=%d", server->host, rc);
            continue;
        }
        ctx->turn_server = *(struct sockaddr_in *)list->ai_addr;
        ctx->turn_server.sin_port = htons(server->port ? server->port : 3478);
        ctx->turn_server_index = i;
        freeaddrinfo(list);
    }
}

static int transmit(rtc_session_t *s)
{
    struct rtc_turn *t = s->turn;
    if (t->tcp) {
        struct iovec iov = {t->request, t->request_len};
        return rtc_tcp_write(t->tcp, &iov, 1) ? RTC_EIO : RTC_OK;
    }
    return sendto(s->ice_fd, t->request, t->request_len, 0, (struct sockaddr *)&t->server,
                  sizeof(t->server)) == (ssize_t)t->request_len ? RTC_OK : RTC_EIO;
}

void rtc_turn_close(rtc_session_t *s)
{
    struct rtc_turn *t = s->turn;
    if (!t) return;
    if (t->relay.sin_family &&
        !turn_build_request(t->request, sizeof(t->request), &t->request_len, TURN_REFRESH,
                            &t->auth, NULL, 0, 0)) {
        int rc = transmit(s);
        RTC_SESSION_LOG(s, rc ? RTC_LOG_WARN : RTC_LOG_DEBUG, "turn", "释放分配 Refresh lifetime=0 rc=%d", rc);
    }
    rtc_tcp_close(t->tcp);
    if (t->timer >= 0) close(t->timer);
    mbedtls_platform_zeroize(t, sizeof(*t));
    free(t);
    s->turn = NULL;
}

static void failed(rtc_session_t *s, const char *reason)
{
    RTC_SESSION_LOG(s, RTC_LOG_WARN, "turn", "%s method=%u attempts=%u",
                    reason, s->turn->method, s->turn->attempts);
    rtc_turn_close(s);
    if (s->relay_check || s->config.ice_policy == RTC_ICE_POLICY_RELAY) {
        rtc_dtls_close(s);
        rtc_ice_cancel_check(s);
        rtc_session_transition(s, RTC_SESSION_FAILED, reason);
    }
}

static int arm(rtc_session_t *s, uint64_t when)
{
    /* 使用同一 CLOCK_MONOTONIC 绝对时间轴，避免处理延迟叠加到租约上。 */
    struct itimerspec timer = {.it_value = {.tv_sec = when / 1000, .tv_nsec = when % 1000 * 1000000}};
    return timerfd_settime(s->turn->timer, TFD_TIMER_ABSTIME, &timer, NULL);
}

static int send_attempt(rtc_session_t *s)
{
    struct rtc_turn *t = s->turn;
    uint64_t now = rtc_now_ms();
    if (now >= t->deadline) return RTC_ETIMEOUT;
    int rc = transmit(s);
    if (rc && (t->tcp || (errno != EAGAIN && errno != EINTR))) return rc;
    /* TCP 保证可靠投递，控制事务只等待截止时间。 */
    if (t->tcp) { ++t->attempts; return arm(s, t->deadline); }
    t->retry_at = now + (500u << (t->attempts < 3 ? t->attempts : 3));
    ++t->attempts;
    RTC_SESSION_LOG(s, RTC_LOG_DEBUG, "turn", "控制事务 method=%u attempt=%u", t->method, t->attempts);
    return arm(s, t->retry_at < t->deadline ? t->retry_at : t->deadline);
}

static int begin(rtc_session_t *s, unsigned method)
{
    struct rtc_turn *t = s->turn;
    t->method = method;
    t->attempts = 0;
    if (turn_build_request(t->request, sizeof(t->request), &t->request_len, method,
                           &t->auth, &t->binding_peer, t->binding_channel, 600)) return RTC_EPROTO;
    return send_attempt(s);
}

static int transaction(rtc_session_t *s, unsigned method)
{
    s->turn->challenges = 0;
    s->turn->deadline = rtc_now_ms() + (s->config.ice_timeout_ms ? s->config.ice_timeout_ms : 5000);
    return begin(s, method);
}

void rtc_turn_start(rtc_session_t *s)
{
    rtc_context_t *ctx = s->context;
    if (s->turn || !ctx->turn_server.sin_family) return;
    if (!ctx->credential_cb) {
        RTC_SESSION_LOG(s, RTC_LOG_WARN, "turn", "缺少 TURN 凭证回调，跳过分配");
        return;
    }
    struct rtc_turn *t = calloc(1, sizeof(*t));
    if (!t) return;
    s->turn = t;
    t->timer = -1;
    t->server = ctx->turn_server;
    uint64_t expiry = 0;
    int rc = ctx->credential_cb(ctx->ice_servers[ctx->turn_server_index].host, ntohs(t->server.sin_port),
                                t->auth.username, sizeof(t->auth.username), t->password, sizeof(t->password),
                                &expiry, ctx->credential_user_data);
    struct timespec wall;
    clock_gettime(CLOCK_REALTIME, &wall);
    uint64_t now = (uint64_t)wall.tv_sec * 1000 + wall.tv_nsec / 1000000;
    if (rc || !t->auth.username[0] || !t->password[0] ||
        !memchr(t->auth.username, 0, sizeof(t->auth.username)) || !memchr(t->password, 0, sizeof(t->password)) ||
        (expiry && expiry <= now)) {
        failed(s, "TURN 凭证不可用");
        return;
    }
    if (ctx->ice_servers[ctx->turn_server_index].transport == RTC_ICE_TRANSPORT_TCP) {
        t->tcp = rtc_tcp_open(s, &t->server, RTC_TCP_TURN);
        if (!t->tcp) { failed(s, "建立 TURN/TCP 连接失败"); return; }
        RTC_SESSION_LOG(s, RTC_LOG_DEBUG, "turn", "开始 TCP 连接 port=%u", ntohs(t->server.sin_port));
    }
    t->timer = timerfd_create(CLOCK_MONOTONIC, TFD_NONBLOCK | TFD_CLOEXEC);
    struct epoll_event event = {.events = EPOLLIN, .data.u64 = rtc_event_tag(s->id, RTC_EVENT_TURN)};
    if (t->timer < 0 || epoll_ctl(ctx->epoll_fd, EPOLL_CTL_ADD, t->timer, &event) ||
        transaction(s, TURN_ALLOCATE)) failed(s, "启动 Allocate 失败");
}

static int schedule(rtc_session_t *s)
{
    struct rtc_turn *t = s->turn;
    if (t->method || !t->relay.sin_family) return RTC_OK;
    uint64_t now = rtc_now_ms();
    if (now >= t->refresh_at) return transaction(s, TURN_REFRESH);
    const struct sockaddr_in *peer = (const struct sockaddr_in *)&s->remote_address;
    if (s->has_remote_candidate && (s->need_relay || s->relay_check) &&
        (!same_peer(peer, &t->bound_peer) || now >= t->bind_at)) {
        t->binding_peer = *peer;
        if (same_peer(peer, &t->bound_peer)) t->binding_channel = t->channel;
        else {
            /* 同一分配内不把仍在服务器有效期内的通道号重用于另一个端点。 */
            if (t->binding_channel == 0x4fff) return RTC_EIO;
            t->binding_channel = t->binding_channel ? t->binding_channel + 1 : 0x4000;
        }
        return transaction(s, TURN_CHANNEL_BIND);
    }
    uint64_t next = t->refresh_at;
    if (s->relay_check && t->bind_at && t->bind_at < next) next = t->bind_at;
    return arm(s, next);
}

int rtc_turn_prepare_peer(rtc_session_t *s)
{
    if (!s->turn) return RTC_EUNSUPPORTED;
    s->need_relay = 1;
    if (schedule(s)) {
        failed(s, "调度 ChannelBind 失败");
        return RTC_EIO;
    }
    return RTC_OK;
}

void rtc_turn_tick(rtc_session_t *s)
{
    uint64_t ticks;
    struct rtc_turn *t = s->turn;
    if (!t || read(t->timer, &ticks, sizeof(ticks)) != sizeof(ticks)) return;
    if (t->method ? send_attempt(s) : schedule(s)) failed(s, "TURN 定时事务失败");
}

int rtc_turn_from_server(rtc_session_t *s, const struct sockaddr_in *peer)
{
    return s->turn && !s->turn->tcp && same_peer(&s->turn->server, peer);
}

ssize_t rtc_turn_send(rtc_session_t *s, const struct sockaddr_in *peer, const uint8_t *data, size_t size)
{
    struct rtc_turn *t = s->turn;
    if (!t || !same_peer(peer, &t->bound_peer) || size > UINT16_MAX) {
        errno = ENOTCONN;
        return -1;
    }
    uint16_t header[] = {htons(t->channel), htons((uint16_t)size)};
    struct iovec vectors[] = {{header, sizeof(header)}, {(void *)data, size}};
    if (t->tcp) {
        static const uint8_t pad[3] = {0};
        struct iovec framed[] = {vectors[0], vectors[1], {(void *)pad, (4 - size % 4) % 4}};
        return rtc_tcp_write(t->tcp, framed, 3) ? -1 : (ssize_t)size;
    }
    struct msghdr msg = {.msg_name = &t->server, .msg_namelen = sizeof(t->server),
                         .msg_iov = vectors, .msg_iovlen = 2};
    return sendmsg(s->ice_fd, &msg, 0) == (ssize_t)(size + 4) ? (ssize_t)size : -1;
}

static int challenge(rtc_session_t *s, unsigned error, const struct turn_result *res)
{
    struct rtc_turn *t = s->turn;
    if (!res->nonce[0] || !res->realm[0] || ++t->challenges > 3) return -1;
    if (error == 401 && t->method == TURN_ALLOCATE && !t->auth.nonce[0]) {
        strcpy(t->auth.realm, res->realm);
        int rc = turn_make_key(&t->auth, t->password);
        mbedtls_platform_zeroize(t->password, sizeof(t->password));
        if (rc) return -1;
    } else if (error != 438 || !t->auth.nonce[0] || strcmp(t->auth.realm, res->realm)) return -1;
    strcpy(t->auth.nonce, res->nonce);
    RTC_SESSION_LOG(s, RTC_LOG_DEBUG, "turn", "收到认证挑战 code=%u method=%u", error, t->method);
    return begin(s, t->method);
}

void rtc_turn_receive(rtc_session_t *s, uint8_t *packet, size_t length)
{
    struct rtc_turn *t = s->turn;
    if (length >= 4 && (packet[0] & 0xc0) == 0x40) {
        uint16_t header[2];
        memcpy(header, packet, sizeof(header));
        size_t n = ntohs(header[1]);
        if (t->bound_peer.sin_family && ntohs(header[0]) == t->channel && n <= length - 4 &&
            length - 4 - n <= 3)
            rtc_ice_handle_peer(s, &t->bound_peer, packet + 4, n, 1);
        return;
    }
    rtc_stun_message_t m;
    if (!t->method || rtc_stun_parse_message(packet, length, &m) ||
        memcmp(m.transaction_id, t->request + 8, 12) ||
        (m.type != (0x100 | t->method) && m.type != (0x110 | t->method))) return;
    if (m.fingerprint_offset && !rtc_stun_valid_fingerprint(packet, &m)) return;
    if (m.integrity_offset && (!t->auth.nonce[0] ||
        rtc_stun_verify_key(packet, &m, t->auth.key, sizeof(t->auth.key)))) return;
    struct turn_result res;
    if (turn_read_result(packet, length, &res)) return;
    unsigned method = t->method;
    if (m.type == (0x110 | method)) {
        /* 初次挑战或过期 nonce 可以没有 HMAC；其他已认证事务错误须验签。 */
        if (!m.integrity_offset && t->auth.nonce[0] && m.error_code != 438) return;
        if (challenge(s, m.error_code, &res)) failed(s, "TURN 服务器拒绝请求");
        return;
    }
    if (!m.integrity_offset) return;
    char candidate[192] = "";
    if (method == TURN_ALLOCATE || method == TURN_REFRESH) {
        if (!res.lifetime) { failed(s, "分配租约无效"); return; }
        t->refresh_at = rtc_now_ms() + (uint64_t)res.lifetime * 500;
        if (method == TURN_ALLOCATE) {
            if (!res.relay.sin_port || !res.relay.sin_addr.s_addr || !m.has_mapped_address ||
                m.mapped_address_family != 1 || !m.mapped_port) return;
            t->relay = res.relay;
            char relay[INET_ADDRSTRLEN], mapped[INET_ADDRSTRLEN];
            inet_ntop(AF_INET, &t->relay.sin_addr, relay, sizeof(relay));
            inet_ntop(AF_INET, m.mapped_address, mapped, sizeof(mapped));
            snprintf(candidate, sizeof(candidate), "t%08x 1 UDP 16777215 %s %u typ relay raddr %s rport %u",
                     ntohl(t->server.sin_addr.s_addr), relay, ntohs(t->relay.sin_port), mapped, m.mapped_port);
        }
    } else {
        t->bound_peer = t->binding_peer;
        t->channel = t->binding_channel;
        /* ChannelBind 同时创建/刷新 300 秒的 IP permission 和 600 秒的通道。 */
        t->bind_at = rtc_now_ms() + 240000;
    }
    t->method = 0;
    RTC_SESSION_LOG(s, RTC_LOG_DEBUG, "turn", "控制事务完成 method=%u lifetime=%u channel=%u",
                    method, res.lifetime, t->channel);
    if (schedule(s)) { failed(s, "TURN 租约调度失败"); return; }
    if (candidate[0] && s->callbacks.on_local_candidate) {
        s->callbacks.on_local_candidate(s, s->tracks ? s->tracks->mid : "0", 0, candidate,
                                        s->callbacks.user_data);
        return;
    }
    if (method == TURN_CHANNEL_BIND && s->need_relay && s->check_timer_fd >= 0 &&
        same_peer(&t->bound_peer, (struct sockaddr_in *)&s->remote_address))
        rtc_ice_use_relay(s);
}


void rtc_turn_stream_event(rtc_session_t *s, uint32_t events)
{
    if (!s->turn || !s->turn->tcp) return;
    uint8_t *frame;
    size_t length;
    int rc = rtc_tcp_event(s->turn->tcp, events, &frame, &length);
    if (rc < 0) failed(s, "TURN/TCP 连接中断");
    else if (rc > 0) rtc_turn_receive(s, frame, length);
}
