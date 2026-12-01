#include "ice/rtc_ice_tcp.h"
#include "ice/rtc_ice.h"
#include "security/rtc_dtls.h"
#include "core/rtc_tcp.h"
#include <arpa/inet.h>
#include <errno.h>
#include <sys/epoll.h>
#include <unistd.h>

void rtc_ice_tcp_close(rtc_session_t *s)
{
    rtc_tcp_close(s->direct_tcp);
    s->direct_tcp = NULL;
    if (s->listen_fd >= 0) close(s->listen_fd);
    s->listen_fd = -1;
    s->tcp_expected.sin_family = 0;
    s->tcp_peer.sin_family = 0;
}

int rtc_ice_tcp_prepare(rtc_session_t *s)
{
    if (s->config.direct_tcp == RTC_ICE_TCP_ACTIVE) {
        s->ice_port = 9; /* RFC 6544 active 候选的占位端口。 */
        return RTC_OK;
    }
    struct sockaddr_in addr = {.sin_family = AF_INET};
    socklen_t len = sizeof(addr);
    int fd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, IPPROTO_TCP);
    if (fd < 0) return RTC_EIO;
    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) || getsockname(fd, (struct sockaddr *)&addr, &len) ||
        listen(fd, 4)) {
        close(fd);
        return RTC_EIO;
    }
    s->listen_fd = fd;
    s->ice_port = ntohs(addr.sin_port);
    return RTC_OK;
}

static void disconnected(rtc_session_t *s)
{
    rtc_tcp_close(s->direct_tcp);
    s->direct_tcp = NULL;
    s->tcp_expected.sin_family = 0;
    rtc_dtls_close(s);
    rtc_ice_candidate_failed(s, "ICE-TCP 连接结束");
}

int rtc_ice_tcp_pair(rtc_session_t *s, const struct sockaddr_in *peer)
{
    if (s->tcp_expected.sin_family && s->tcp_expected.sin_addr.s_addr == peer->sin_addr.s_addr &&
        s->tcp_expected.sin_port == peer->sin_port) return RTC_OK;
    if (s->state == RTC_SESSION_CONNECTED) return RTC_EBUSY;
    rtc_ice_cancel_check(s);
    s->nominated_peer.sin_family = 0;
    rtc_tcp_close(s->direct_tcp);
    s->direct_tcp = NULL;
    s->tcp_expected = *peer;
    s->tcp_peer = *peer;
    if (s->config.direct_tcp == RTC_ICE_TCP_ACTIVE) {
        s->direct_tcp = rtc_tcp_open(s, peer, RTC_TCP_RFC4571);
        if (!s->direct_tcp) { s->tcp_expected.sin_family = 0; return RTC_EIO; }
    }
    if (s->config.direct_tcp == RTC_ICE_TCP_PASSIVE) {
        struct epoll_event ev = {.events = EPOLLIN, .data.u64 = rtc_event_tag(s->id, RTC_EVENT_ACCEPT)};
        if (epoll_ctl(s->context->epoll_fd, EPOLL_CTL_ADD, s->listen_fd, &ev) && errno != EEXIST) {
            s->tcp_expected.sin_family = 0;
            return RTC_EIO;
        }
    }
    int rc = rtc_ice_start_check(s, peer);
    if (rc) {
        s->tcp_expected.sin_family = 0;
        rtc_tcp_close(s->direct_tcp);
        s->direct_tcp = NULL;
    }
    return rc;
}

void rtc_ice_tcp_accept(rtc_session_t *s)
{
    if (s->listen_fd < 0 || !s->tcp_expected.sin_family) return;
    struct sockaddr_in peer;
    socklen_t len = sizeof(peer);
    int fd = accept4(s->listen_fd, (struct sockaddr *)&peer, &len, SOCK_NONBLOCK | SOCK_CLOEXEC);
    if (fd < 0) return;
    if (peer.sin_addr.s_addr != s->tcp_expected.sin_addr.s_addr || s->direct_tcp || s->check_timer_fd < 0) {
        close(fd);
        return;
    }
    s->direct_tcp = rtc_tcp_adopt(s, fd);
    if (!s->direct_tcp) { disconnected(s); return; }
    s->tcp_peer = peer;
    /* 实际源端口从已接受的连接取得。之后的检查和提名均绑定同一连接。 */
    rtc_ice_cancel_check(s);
    if (rtc_ice_start_check(s, &peer)) disconnected(s);
}

ssize_t rtc_ice_tcp_send(rtc_session_t *s, const uint8_t *packet, size_t size)
{
    if (!s->direct_tcp || size > UINT16_MAX) { errno = ENOTCONN; return -1; }
    uint16_t prefix = htons((uint16_t)size);
    struct iovec iov[] = {{&prefix, sizeof(prefix)}, {(void *)packet, size}};
    return rtc_tcp_write(s->direct_tcp, iov, 2) ? -1 : (ssize_t)size;
}

void rtc_ice_tcp_event(rtc_session_t *s, uint32_t events)
{
    if (!s->direct_tcp) return;
    uint8_t *packet;
    size_t length;
    int rc = rtc_tcp_event(s->direct_tcp, events, &packet, &length);
    if (rc < 0) { disconnected(s); return; }
    if (rc > 0 && length) rtc_ice_handle_peer(s, &s->tcp_peer, packet, length, 0);
}
