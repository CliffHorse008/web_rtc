#include "ice/rtc_ice.h"
#include "turn/rtc_turn.h"
#include "security/rtc_dtls.h"

#include <arpa/inet.h>
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/timerfd.h>
#include <unistd.h>

#define INITIAL_RTO_MS 500u
#define DEFAULT_TIMEOUT_MS 5000u

void rtc_ice_cancel_check(rtc_session_t *session)
{
    /* 最后一个 fd 引用关闭时，内核同时从 epoll 移除计时器。 */
    if (session->check_timer_fd >= 0) close(session->check_timer_fd);
    session->check_timer_fd = -1;
    session->has_remote_candidate = 0;
}

static int send_request(rtc_session_t *session)
{
    uint8_t packet[640];
    size_t length;
    struct itimerspec timer = {0};
    uint64_t now = rtc_now_ms();
    if (now >= session->check_deadline_ms) return RTC_ETIMEOUT;
    uint64_t delay = INITIAL_RTO_MS << (session->check_attempts < 3 ? session->check_attempts : 3);
    if (session->config.direct_tcp || delay > session->check_deadline_ms - now) delay = session->check_deadline_ms - now;
    timer.it_value.tv_sec = delay / 1000;
    timer.it_value.tv_nsec = (delay % 1000) * 1000000;

    /* passive 候选在 accept 之前只等待截止时间。TCP 连接自己负责重传。 */
    if (session->config.direct_tcp && !session->direct_tcp)
        return timerfd_settime(session->check_timer_fd, 0, &timer, NULL) ? RTC_EIO : RTC_OK;
    if (rtc_stun_build_check(session->last_stun_transaction, session->remote_ice.ufrag,
                             session->ice_ufrag, session->remote_ice.password, session->ice_tie_breaker,
                             session->config.role == RTC_ROLE_OFFERER, session->nominating,
                             packet, sizeof(packet), &length) != 0) return RTC_EPROTO;
    const struct sockaddr_in *peer = (const struct sockaddr_in *)&session->remote_address;
    ssize_t sent = rtc_ice_send(session, peer, packet, length, session->relay_check);
    /* 直连无路由时立即申请通道。无响应则在首次重传时并行准备中继。 */
    if (!session->relay_check && session->turn && !session->need_relay &&
        !session->check_succeeded && (sent < 0 || session->check_attempts))
        (void)rtc_turn_prepare_peer(session);
    if ((sent < 0 && !(session->turn && session->need_relay && !session->relay_check)) ||
        timerfd_settime(session->check_timer_fd, 0, &timer, NULL) < 0) {
        RTC_SESSION_LOG(session, RTC_LOG_ERROR, "stun", "发送或调度 Binding 失败 errno=%d", errno);
        return RTC_EIO;
    }
    session->check_attempts++;
    if (session->check_attempts > 1) session->stats.retransmissions++;
    RTC_SESSION_LOG(session, RTC_LOG_DEBUG, "stun", "已发 Binding Request attempt=%u timer_ms=%llu",
                    session->check_attempts, (unsigned long long)delay);
    return RTC_OK;
}

int rtc_ice_start_check(rtc_session_t *session, const struct sockaddr_in *peer)
{
    struct epoll_event event = {.events = EPOLLIN};
    uint32_t timeout = session->config.ice_timeout_ms;
    uint8_t transaction[RTC_STUN_TRANSACTION_ID_SIZE];
    if (session->has_remote_candidate &&
        memcmp(&session->remote_address, peer, sizeof(*peer)) == 0) return RTC_OK;
    if (rtc_stun_generate_transaction_id(transaction) != 0) return RTC_EIO;
    int fd = timerfd_create(CLOCK_MONOTONIC, TFD_NONBLOCK | TFD_CLOEXEC);
    if (fd < 0) return RTC_EIO;
    event.data.u64 = rtc_event_tag(session->id, RTC_EVENT_TIMER);
    if (epoll_ctl(session->context->epoll_fd, EPOLL_CTL_ADD, fd, &event) < 0) {
        close(fd);
        return RTC_EIO;
    }
    rtc_dtls_close(session);
    rtc_ice_cancel_check(session);
    session->relay_check = 0;
    session->need_relay = 0;
    session->check_timer_fd = fd;
    session->nominating = 0;
    session->check_succeeded = 0;
    session->check_attempts = 0;
    session->check_deadline_ms = rtc_now_ms() + (timeout ? timeout : DEFAULT_TIMEOUT_MS);
    memcpy(&session->remote_address, peer, sizeof(*peer));
    memcpy(session->last_stun_transaction, transaction, sizeof(transaction));
    session->remote_address_length = sizeof(*peer);
    session->has_remote_candidate = 1;

    char address[INET_ADDRSTRLEN];
    inet_ntop(AF_INET, &peer->sin_addr, address, sizeof(address));
    RTC_SESSION_LOG(session, RTC_LOG_DEBUG, "ice", "检查远端 host address=%s port=%u",
                    address, ntohs(peer->sin_port));
    if (session->config.ice_policy == RTC_ICE_POLICY_RELAY) {
        session->need_relay = 1;
        if (!session->turn || rtc_turn_prepare_peer(session) != RTC_OK) {
            rtc_ice_cancel_check(session);
            return RTC_EUNSUPPORTED;
        }
        rtc_session_transition(session, RTC_SESSION_CHECKING, "等待 TURN relay");
        return RTC_OK;
    }
    int result = send_request(session);
    if (result != RTC_OK) {
        rtc_ice_cancel_check(session);
        return result;
    }
    rtc_session_transition(session, RTC_SESSION_CHECKING, "开始候选连通性检查");
    return RTC_OK;
}

void rtc_ice_use_relay(rtc_session_t *s)
{
    /* 中继候选是独立的本地路径，重新生成检查事务并单独提名。 */
    s->relay_check = 1;
    s->need_relay = 0;
    s->nominating = 0;
    s->check_succeeded = 0;
    s->check_attempts = 0;
    s->check_deadline_ms = rtc_now_ms() + (s->config.ice_timeout_ms ? s->config.ice_timeout_ms : DEFAULT_TIMEOUT_MS);
    RTC_SESSION_LOG(s, RTC_LOG_INFO, "ice", "使用本地 relay 检查对端");
    if (rtc_stun_generate_transaction_id(s->last_stun_transaction) || send_request(s)) {
        rtc_ice_cancel_check(s);
        rtc_session_transition(s, RTC_SESSION_FAILED, "中继连通性检查失败");
    }
}

void rtc_ice_on_timer(rtc_session_t *session)
{
    uint64_t expirations;
    if (session->check_timer_fd < 0 ||
        read(session->check_timer_fd, &expirations, sizeof(expirations)) != sizeof(expirations)) return;
    int result = send_request(session);
    if (result == RTC_OK) return;
    RTC_SESSION_LOG(session, RTC_LOG_WARN, "ice", "候选检查结束 rc=%d attempts=%u", result,
                    session->check_attempts);
    rtc_ice_cancel_check(session);
    rtc_session_transition(session, RTC_SESSION_FAILED,
                           result == RTC_ETIMEOUT ? "Binding 响应超时" : "Binding 重传失败");
}

static int same_endpoint(const struct sockaddr_in *a, const struct sockaddr_in *b)
{
    return a->sin_family == b->sin_family && a->sin_addr.s_addr == b->sin_addr.s_addr &&
           a->sin_port == b->sin_port;
}

static void selected(rtc_session_t *session)
{
    /* 保留选中的端点，让重复 Trickle 不会再次发起提名。 */
    rtc_ice_cancel_check(session);
    session->has_remote_candidate = 1;
    session->nominated_peer.sin_family = 0;
    session->stats.ice_connected_ms = rtc_now_ms();
    RTC_SESSION_LOG(session, RTC_LOG_INFO, "ice", "候选对已通过认证和提名 local=%s", session->relay_check ? "relay" : session->config.direct_tcp ? "tcp" : "udp");
    if (session->config.security_mode == RTC_SECURITY_DTLS_SRTP) rtc_dtls_start(session);
    else if (session->config.security_mode == RTC_SECURITY_PLAINTEXT) rtc_ice_media_ready(session);
}

void rtc_ice_media_ready(rtc_session_t *session)
{
    if (session->callbacks.on_track_state_changed) {
        rtc_context_t *ctx = session->context;
        uint64_t id = session->id;
        rtc_session_state_t initial = session->state;
        for (rtc_track_t *track = session->tracks; track; track = track->next)
            track->notify_ready = track->ready;
        /* 回调可以移除任意轨道或挂断。按会话编号重新查找，避免沿用失效指针。 */
        for (;;) {
            rtc_track_t *track = session->tracks;
            while (track && !track->notify_ready) track = track->next;
            if (!track) break;
            track->notify_ready = 0;
            session->callbacks.on_track_state_changed(track, 1, session->callbacks.user_data);
            session = ctx->sessions;
            while (session && session->id != id) session = session->next;
            if (!session || session->state != initial) return;
        }
    }
    rtc_session_transition(session, RTC_SESSION_CONNECTED, "媒体传输已就绪");
}

void rtc_ice_on_nomination(rtc_session_t *session, const struct sockaddr_in *peer)
{
    session->nominated_peer = *peer;
    if (session->check_timer_fd >= 0 && session->check_succeeded &&
        session->nominated_relay == session->relay_check &&
        same_endpoint(peer, (const struct sockaddr_in *)&session->remote_address))
        selected(session);
}

void rtc_ice_accept_response(rtc_session_t *session, const struct sockaddr_in *peer,
                             const rtc_stun_message_t *response)
{
    const struct sockaddr_in *expected = (const struct sockaddr_in *)&session->remote_address;
    if (session->check_timer_fd < 0 || peer->sin_addr.s_addr != expected->sin_addr.s_addr ||
        peer->sin_port != expected->sin_port ||
        memcmp(response->transaction_id, session->last_stun_transaction,
               RTC_STUN_TRANSACTION_ID_SIZE) != 0) {
        RTC_SESSION_LOG(session, RTC_LOG_DEBUG, "stun", "忽略无匹配事务的 Binding 响应");
        return;
    }
    session->check_succeeded = 1;
    session->need_relay = 0;
    if (session->nominating || (session->nominated_relay == session->relay_check &&
                                same_endpoint(peer, &session->nominated_peer))) {
        selected(session);
        return;
    }
    /* 控制方完成普通检查后以新事务正式提名；受控方继续等待对端的提名。 */
    if (session->config.role == RTC_ROLE_OFFERER) {
        session->nominating = 1;
        session->check_attempts = 0;
        RTC_SESSION_LOG(session, RTC_LOG_DEBUG, "ice", "发送 USE-CANDIDATE 提名");
        if (rtc_stun_generate_transaction_id(session->last_stun_transaction) || send_request(session)) {
            rtc_ice_cancel_check(session);
            rtc_session_transition(session, RTC_SESSION_FAILED, "候选对提名发送失败");
        }
    }
}
