#include "core/rtc_tcp.h"
#include "stun/rtc_stun.h"
#include <errno.h>
#include <netinet/tcp.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <unistd.h>

/* TCP 连接按需分配发送队列。上限限制慢连接上的内存与排队时延。 */
#define TX_LIMIT (32u * 1024u)

struct rtc_tcp {
    int fd, epoll_fd, connecting, writable_interest;
    uint64_t tag;
    enum rtc_tcp_framing framing;
    uint8_t *tx, *rx;
    size_t tx_capacity, tx_offset, tx_end;
    size_t rx_capacity, rx_used, rx_target;
};

void rtc_tcp_close(struct rtc_tcp *tcp)
{
    if (!tcp) return;
    if (tcp->fd >= 0) close(tcp->fd);
    free(tcp->rx);
    free(tcp->tx);
    free(tcp);
}

static struct rtc_tcp *attach(rtc_session_t *s, int fd, int connecting, enum rtc_tcp_framing framing)
{
    struct rtc_tcp *tcp = calloc(1, sizeof(*tcp));
    if (!tcp) { close(fd); return NULL; }
    tcp->fd = fd;
    tcp->connecting = connecting;
    tcp->framing = framing;
    tcp->tag = rtc_event_tag(s->id, framing == RTC_TCP_TURN ? RTC_EVENT_TURN_TCP : RTC_EVENT_ICE_TCP);
    tcp->epoll_fd = s->context->epoll_fd;
    int enabled = 1;
    if (setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &enabled, sizeof(enabled)) < 0) goto error;
    struct epoll_event event = {.events = EPOLLIN | EPOLLRDHUP, .data.u64 = tcp->tag};
    if (tcp->connecting) event.events |= EPOLLOUT;
    tcp->writable_interest = tcp->connecting;
    if (epoll_ctl(tcp->epoll_fd, EPOLL_CTL_ADD, tcp->fd, &event) < 0) goto error;
    return tcp;
error:
    rtc_tcp_close(tcp);
    return NULL;
}

struct rtc_tcp *rtc_tcp_open(rtc_session_t *s, const struct sockaddr_in *server, enum rtc_tcp_framing framing)
{
    int fd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, IPPROTO_TCP);
    if (fd < 0) return NULL;
    int rc = connect(fd, (const struct sockaddr *)server, sizeof(*server));
    if (rc < 0 && errno != EINPROGRESS) { close(fd); return NULL; }
    return attach(s, fd, rc < 0, framing);
}

struct rtc_tcp *rtc_tcp_adopt(rtc_session_t *s, int fd)
{
    return attach(s, fd, 0, RTC_TCP_RFC4571);
}

static int flush(struct rtc_tcp *tcp)
{
    while (!tcp->connecting && tcp->tx_offset < tcp->tx_end) {
        ssize_t n = send(tcp->fd, tcp->tx + tcp->tx_offset, tcp->tx_end - tcp->tx_offset, MSG_NOSIGNAL);
        if (n < 0 && errno == EINTR) continue;
        if (n < 0 && errno == EAGAIN) break;
        if (n <= 0) return -1;
        tcp->tx_offset += (size_t)n;
    }
    if (tcp->tx_offset == tcp->tx_end) tcp->tx_offset = tcp->tx_end = 0;
    int want_write = tcp->connecting || tcp->tx_end > 0;
    if (want_write != tcp->writable_interest) {
        struct epoll_event event = {.events = EPOLLIN | EPOLLRDHUP, .data.u64 = tcp->tag};
        if (want_write) event.events |= EPOLLOUT;
        if (epoll_ctl(tcp->epoll_fd, EPOLL_CTL_MOD, tcp->fd, &event) < 0) return -1;
        tcp->writable_interest = want_write;
    }
    return 0;
}

int rtc_tcp_write(struct rtc_tcp *tcp, const struct iovec *iov, size_t count)
{
    size_t pending = tcp->tx_end - tcp->tx_offset, needed = pending;
    for (size_t i = 0; i < count; ++i) {
        if (iov[i].iov_len > TX_LIMIT - needed) { errno = EAGAIN; return -1; }
        needed += iov[i].iov_len;
    }
    if (needed > tcp->tx_capacity) {
        size_t cap = needed > 2048 ? needed : 2048;
        uint8_t *more = realloc(tcp->tx, cap);
        if (!more) return -1;
        tcp->tx = more;
        tcp->tx_capacity = cap;
    }
    if (tcp->tx_offset && needed - pending > tcp->tx_capacity - tcp->tx_end) {
        memmove(tcp->tx, tcp->tx + tcp->tx_offset, pending);
        tcp->tx_offset = 0;
        tcp->tx_end = pending;
    }
    for (size_t i = 0; i < count; ++i) {
        memcpy(tcp->tx + tcp->tx_end, iov[i].iov_base, iov[i].iov_len);
        tcp->tx_end += iov[i].iov_len;
    }
    return flush(tcp);
}

static int read_frame(struct rtc_tcp *tcp, uint8_t **frame, size_t *length)
{
    size_t header = tcp->framing == RTC_TCP_RFC4571 ? 2 : 4;
    if (!tcp->rx_target) tcp->rx_target = header;
    for (;;) {
        if (tcp->rx_target > tcp->rx_capacity) {
            size_t cap = tcp->rx_target > 2048 ? tcp->rx_target : 2048;
            uint8_t *more = realloc(tcp->rx, cap);
            if (!more) return -1;
            tcp->rx = more;
            tcp->rx_capacity = cap;
        }
        if (tcp->rx_used < tcp->rx_target) {
            ssize_t n = recv(tcp->fd, tcp->rx + tcp->rx_used, tcp->rx_target - tcp->rx_used, 0);
            if (n < 0 && errno == EINTR) continue;
            if (n < 0 && errno == EAGAIN) return 0;
            if (n <= 0) return -1;
            tcp->rx_used += (size_t)n;
            continue;
        }
        if (header == 2 && tcp->rx_target == header) {
            tcp->rx_target = 2 + (((size_t)tcp->rx[0] << 8) | tcp->rx[1]);
            if (tcp->rx_target > 2) continue;
        } else if (header == 4 && tcp->rx_target == 4) {
            size_t payload = ((size_t)tcp->rx[2] << 8) | tcp->rx[3];
            if ((tcp->rx[0] >> 6) == 1) {
                /* RFC 8656：TCP 上的 ChannelData 必须补齐到四字节边界。 */
                tcp->rx_target = 4 + ((payload + 3) & ~(size_t)3);
            } else if ((tcp->rx[0] >> 6) == 0 && !(payload & 3)) {
                tcp->rx_target = RTC_STUN_HEADER_SIZE + payload;
            } else { errno = EPROTO; return -1; }
            if (tcp->rx_target > 4) continue;
        }
        *frame = tcp->rx;
        *length = tcp->rx_used;
        if (header == 2) { *frame += 2; *length -= 2; }
        tcp->rx_used = tcp->rx_target = 0;
        return 1;
    }
}

int rtc_tcp_event(struct rtc_tcp *tcp, uint32_t events, uint8_t **frame, size_t *length)
{
    if (events & EPOLLERR || (tcp->connecting && events & EPOLLOUT)) {
        int error = 0;
        socklen_t len = sizeof(error);
        if (getsockopt(tcp->fd, SOL_SOCKET, SO_ERROR, &error, &len) < 0) return -1;
        if (error) { errno = error; return -1; }
        tcp->connecting = 0;
    }
    if ((events & EPOLLOUT) && flush(tcp) < 0) return -1;
    if (events & (EPOLLIN | EPOLLRDHUP | EPOLLHUP)) return read_frame(tcp, frame, length);
    return 0;
}
