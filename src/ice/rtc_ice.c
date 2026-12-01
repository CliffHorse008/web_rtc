#include "ice/rtc_ice.h"
#include "media/rtc_receiver.h"
#include "ice/rtc_ice_tcp.h"
#include "ice/rtc_srflx.h"
#include "turn/rtc_turn.h"
#include "stun/rtc_stun.h"
#include "security/rtc_dtls.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/socket.h>
#include <sys/ioctl.h>
#include <unistd.h>
#include <time.h>

static int random_bytes(uint8_t *data, size_t size)
{
    int fd;
    ssize_t received;
    size_t offset = 0;

    fd = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
    if (fd < 0) return RTC_EIO;
    while (offset < size) {
        received = read(fd, data + offset, size - offset);
        if (received < 0 && errno == EINTR) continue;
        if (received <= 0) {
            close(fd);
            return RTC_EIO;
        }
        offset += (size_t)received;
    }
    close(fd);
    return RTC_OK;
}

static char random_alnum(uint8_t value)
{
    static const char alphabet[] =
        "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
    return alphabet[value % (sizeof(alphabet) - 1)];
}

static int make_credentials(rtc_session_t *session)
{
    uint8_t random_data[24 + 48];
    size_t i;
    int result;

    result = random_bytes(random_data, sizeof(random_data));
    if (result != RTC_OK) return result;
    for (i = 0; i < 24; ++i) {
        session->ice_ufrag[i] = random_alnum(random_data[i]);
    }
    session->ice_ufrag[24] = '\0';
    for (i = 0; i < 48; ++i) {
        session->ice_pwd[i] = random_alnum(random_data[24 + i]);
    }
    session->ice_pwd[48] = '\0';
    return RTC_OK;
}

static int make_socket(rtc_session_t *session)
{
    struct sockaddr_in address;
    struct epoll_event event;
    socklen_t address_size = sizeof(address);
    int flags;

    session->ice_fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (session->ice_fd < 0) return RTC_EIO;
    flags = fcntl(session->ice_fd, F_GETFL, 0);
    if (flags < 0 || fcntl(session->ice_fd, F_SETFL, flags | O_NONBLOCK) < 0) {
        close(session->ice_fd);
        session->ice_fd = -1;
        return RTC_EIO;
    }
    memset(&address, 0, sizeof(address));
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = htonl(INADDR_ANY);
    address.sin_port = htons(0);
    int enable = 1;
    if (setsockopt(session->ice_fd, IPPROTO_IP, IP_PKTINFO, &enable, sizeof(enable)) != 0 ||
        bind(session->ice_fd, (struct sockaddr *)&address, sizeof(address)) != 0 ||
        getsockname(session->ice_fd, (struct sockaddr *)&address, &address_size) != 0) {
        close(session->ice_fd);
        session->ice_fd = -1;
        return RTC_EIO;
    }
    session->ice_port = ntohs(address.sin_port);
    memset(&event, 0, sizeof(event));
    event.events = EPOLLIN;
    event.data.u64 = rtc_event_tag(session->id, RTC_EVENT_UDP);
    if (epoll_ctl(session->context->epoll_fd, EPOLL_CTL_ADD,
                  session->ice_fd, &event) != 0) {
        close(session->ice_fd);
        session->ice_fd = -1;
        return RTC_EIO;
    }
    return RTC_OK;
}

int rtc_ice_prepare(rtc_session_t *session)
{
    int result;
    if (!session) return RTC_EINVAL;
    if (session->state == RTC_SESSION_CLOSED) return RTC_ESTATE;
    if (session->ice_prepared) return RTC_OK;
    session->ice_fd = -1;
    result = make_credentials(session);
    if (result != RTC_OK) return result;
    result = random_bytes((uint8_t *)&session->ice_tie_breaker, sizeof(session->ice_tie_breaker));
    if (result != RTC_OK) return result;
    result = session->config.direct_tcp ? rtc_ice_tcp_prepare(session) : make_socket(session);
    if (result != RTC_OK) {
        RTC_SESSION_LOG(session, RTC_LOG_ERROR, "ice", "初始化 ICE 传输失败 errno=%d", errno);
        return result;
    }
    session->ice_prepared = 1;
    session->ice_generation++;
    RTC_SESSION_LOG(session, RTC_LOG_DEBUG, "ice", "ICE 传输已就绪 generation=%u port=%u",
                    session->ice_generation, session->ice_port);
    return RTC_OK;
}

static int emit_candidate(rtc_session_t *session, const char *address)
{
    int length;

    if (session->config.direct_tcp) {
        const char *role = session->config.direct_tcp == RTC_ICE_TCP_ACTIVE ? "active" : "passive";
        length = snprintf(session->host_candidate, sizeof(session->host_candidate),
                          "tcp1 1 TCP 2128609279 %s %u typ host tcptype %s", address, session->ice_port, role);
    } else {
        length = snprintf(session->host_candidate, sizeof(session->host_candidate),
                          "1 1 UDP 2130706431 %s %u typ host", address, session->ice_port);
    }
    if (length < 0 || (size_t)length >= sizeof(session->host_candidate)) {
        return RTC_EPROTO;
    }
    if (!session->stats.first_candidate_ms) session->stats.first_candidate_ms = rtc_now_ms();
    RTC_SESSION_LOG(session, RTC_LOG_DEBUG, "ice", "收集 host 候选 address=%s port=%u",
                    address, session->ice_port);
    if (session->callbacks.on_local_candidate) {
        session->callbacks.on_local_candidate(
            session, session->tracks ? session->tracks->mid : "0", 0, session->host_candidate,
            session->callbacks.user_data);
    }
    return RTC_OK;
}

int rtc_ice_gather_host_candidates(rtc_session_t *session)
{
    struct ifaddrs *interfaces;
    struct ifaddrs *current;
    char address[INET_ADDRSTRLEN];
    struct sockaddr_in *sockaddr;
    int emitted = 0;

    if (!session || !session->ice_prepared) return RTC_ESTATE;
    if (getifaddrs(&interfaces) != 0) return RTC_EIO;
    for (current = interfaces; current; current = current->ifa_next) {
        if (!current->ifa_addr || current->ifa_addr->sa_family != AF_INET ||
            !(current->ifa_flags & IFF_UP) || (current->ifa_flags & IFF_LOOPBACK)) {
            continue;
        }
        sockaddr = (struct sockaddr_in *)current->ifa_addr;
        if (!inet_ntop(AF_INET, &sockaddr->sin_addr, address, sizeof(address))) {
            continue;
        }
        if (emit_candidate(session, address) == RTC_OK) emitted++;
    }
    if (emitted == 0) {
        if (emit_candidate(session, "127.0.0.1") == RTC_OK) emitted++;
    }
    freeifaddrs(interfaces);
    if (emitted > 0 && !session->config.direct_tcp) {
        rtc_srflx_start(session);
        rtc_turn_start(session);
    }
    return emitted > 0 ? RTC_OK : RTC_EIO;
}

ssize_t rtc_ice_send(rtc_session_t *s, const struct sockaddr_in *peer, const uint8_t *data,
                     size_t size, int relay)
{
    if (s->config.direct_tcp) return rtc_ice_tcp_send(s, data, size);
    if (relay) return rtc_turn_send(s, peer, data, size);
    return sendto(s->ice_fd, data, size, 0, (const struct sockaddr *)peer, sizeof(*peer));
}

static void handle_binding(rtc_session_t *session, const struct sockaddr_in *peer, uint8_t *buffer,
                           const rtc_stun_message_t *parsed, int relay)
{
    uint8_t response[128];
    size_t response_length;
    if (!session->remote_ice.ufrag[0]) return;
    if (parsed->type == RTC_STUN_BINDING_REQUEST) {
        char username[sizeof(session->ice_ufrag) + sizeof(session->remote_ice.ufrag)];
        size_t length = (size_t)snprintf(username, sizeof(username), "%s:%s",
                                         session->ice_ufrag, session->remote_ice.ufrag);
        if (parsed->username_length != length || memcmp(parsed->username, username, length) ||
            rtc_stun_verify(buffer, parsed, session->ice_pwd)) {
            RTC_SESSION_LOG(session, RTC_LOG_DEBUG, "stun", "忽略未通过短期凭证校验的请求");
            return;
        }
        int peer_controlling = session->config.role == RTC_ROLE_ANSWERER;
        if (!parsed->has_priority ||
            parsed->role_attribute != (peer_controlling ? RTC_STUN_CONTROLLING : RTC_STUN_CONTROLLED) ||
            (parsed->nominated && !peer_controlling)) return;
        if (rtc_stun_build_binding_success(parsed, (const struct sockaddr *)peer,
                                           sizeof(*peer), response, sizeof(response),
                                           &response_length) == 0 &&
            rtc_stun_sign(response, sizeof(response), &response_length, session->ice_pwd) == 0) {
            if (rtc_ice_send(session, peer, response, response_length, relay) < 0) {
                RTC_SESSION_LOG(session, RTC_LOG_WARN, "stun", "发送 Binding 响应失败 errno=%d", errno);
            } else {
                RTC_SESSION_LOG(session, RTC_LOG_DEBUG, "stun", "已回复 Binding Request bytes=%zu",
                                response_length);
                if (parsed->nominated) {
                    session->nominated_relay = relay;
                    rtc_ice_on_nomination(session, peer);
                    return;
                }
            }
        }
    } else if (parsed->type == RTC_STUN_BINDING_SUCCESS_RESPONSE && parsed->has_mapped_address) {
        if (rtc_stun_verify(buffer, parsed, session->remote_ice.password)) {
            RTC_SESSION_LOG(session, RTC_LOG_DEBUG, "stun", "忽略未通过完整性校验的响应");
            return;
        }
        if (relay == session->relay_check) rtc_ice_accept_response(session, peer, parsed);
        return;
    }
}

void rtc_ice_handle_peer(rtc_session_t *s, const struct sockaddr_in *peer, uint8_t *data, size_t size, int relay)
{
    if (size && (data[0] >> 6) == 2) {
        rtc_receive_media(s, peer, relay, data, size);
        return;
    }
    if (size && data[0] >= 20 && data[0] <= 63) {
        rtc_dtls_receive(s, peer, relay, data, size);
        return;
    }
    rtc_stun_message_t m;
    if (!rtc_stun_parse_message(data, size, &m)) handle_binding(s, peer, data, &m, relay);
}

static void receive_datagram(rtc_session_t *session, uint8_t *buffer, size_t capacity)
{
    struct sockaddr_storage peer;
    ssize_t received;
    rtc_stun_message_t message;
    /* 通配地址绑定时，通过 IP_PKTINFO 取得该响应实际到达的本地 IPv4。 */
    union { struct cmsghdr align; char bytes[CMSG_SPACE(sizeof(struct in_pktinfo))]; } control;
    struct iovec iov = {.iov_base = buffer, .iov_len = capacity};
    struct msghdr datagram = {.msg_name = &peer, .msg_namelen = sizeof(peer),
        .msg_iov = &iov, .msg_iovlen = 1, .msg_control = control.bytes, .msg_controllen = sizeof(control.bytes)};
    received = recvmsg(session->ice_fd, &datagram, MSG_DONTWAIT);
    if (received < 0) {
        if (errno == EAGAIN || errno == EWOULDBLOCK) return;
        return;
    }
    if (datagram.msg_flags & MSG_TRUNC) return;
    if (rtc_turn_from_server(session, (const struct sockaddr_in *)&peer) &&
        received >= 2 && ((buffer[0] & 0xc0) || (buffer[1] & 0x0f) != RTC_STUN_BINDING_REQUEST)) {
        rtc_turn_receive(session, buffer, (size_t)received);
        return;
    }
    if (received && ((buffer[0] >> 6) == 2 || (buffer[0] >= 20 && buffer[0] <= 63))) {
        rtc_ice_handle_peer(session, (const struct sockaddr_in *)&peer, buffer, (size_t)received, 0);
        return;
    }
    if (rtc_stun_parse_message(buffer, (size_t)received, &message)) return;
    if (session->gather_fd >= 0 && message.type != RTC_STUN_BINDING_REQUEST) {
        struct in_addr local = {0};
        for (struct cmsghdr *c = CMSG_FIRSTHDR(&datagram); c; c = CMSG_NXTHDR(&datagram, c)) {
            if (c->cmsg_level == IPPROTO_IP && c->cmsg_type == IP_PKTINFO &&
                c->cmsg_len >= CMSG_LEN(sizeof(struct in_pktinfo))) {
                local = ((const struct in_pktinfo *)CMSG_DATA(c))->ipi_spec_dst;
                break;
            }
        }
        if (rtc_srflx_response(session, (const struct sockaddr_in *)&peer, local, &message, buffer))
            return; /* 回调可关闭会话，其余数据报由下次 epoll 分发。 */
    }
    handle_binding(session, (const struct sockaddr_in *)&peer, buffer, &message, 0);
    return;
}

void rtc_ice_drain_socket(rtc_session_t *session)
{
    if (!session || session->ice_fd < 0) return;
    uint8_t local[2048];
    int pending = 0;
    if ((session->callbacks.on_rtp_packet || session->callbacks.on_rtcp_packet ||
         session->callbacks.on_need_keyframe) && ioctl(session->ice_fd, FIONREAD, &pending) < 0) return;
    if (pending <= (int)sizeof(local)) {
        receive_datagram(session, local, sizeof(local));
        return;
    }
    /* Linux FIONREAD 给出下一 UDP 报文大小。大包临时分配，常见 MTU 走栈。 */
    uint8_t *large = malloc((size_t)pending);
    if (large) {
        receive_datagram(session, large, (size_t)pending);
        free(large);
    } else {
        (void)recv(session->ice_fd, local, sizeof(local), MSG_DONTWAIT);
    }
}

void rtc_ice_cleanup(rtc_session_t *session)
{
    if (!session) return;
    rtc_dtls_close(session);
    rtc_ice_tcp_close(session);
    rtc_turn_close(session);
    session->relay_check = 0;
    session->need_relay = 0;
    rtc_srflx_close(session);
    rtc_ice_cancel_check(session);
    if (session->ice_fd >= 0) {
        epoll_ctl(session->context->epoll_fd, EPOLL_CTL_DEL, session->ice_fd, NULL);
        close(session->ice_fd);
        session->ice_fd = -1;
    }
    session->nominated_peer.sin_family = 0;
    session->pending_peer.sin_family = 0;
    session->check_succeeded = 0;
    session->stats.ice_connected_ms = 0;
    session->ice_prepared = 0;
    session->host_candidate[0] = '\0';
}

int rtc_ice_add_remote_candidate(rtc_session_t *session, const char *candidate)
{
    char foundation[64];
    char transport[16];
    char address[INET_ADDRSTRLEN];
    unsigned int component;
    unsigned int priority;
    unsigned int port;
    struct sockaddr_in endpoint = {0};

    if (!session || !candidate || !session->ice_prepared) return RTC_EINVAL;
    if (strncmp(candidate, "candidate:", 10) == 0) candidate += 10;
    int consumed = 0;
    if (sscanf(candidate, "%63s %u %15s %u %15s %u%n",
               foundation, &component, transport, &priority,
               address, &port, &consumed) != 6 || component != 1 ||
        port == 0 || port > 65535u) {
        return RTC_EPROTO;
    }
    if (session->config.direct_tcp) {
        if (strcasecmp(transport, "TCP")) return RTC_EUNSUPPORTED;
        char name[64], value[256];
        int matched = 0, step;
        const char *attrs = candidate + consumed;
        while (sscanf(attrs, "%63s %255s%n", name, value, &step) == 2) {
            if (!strcasecmp(name, "tcptype")) {
                const char *expected = session->config.direct_tcp == RTC_ICE_TCP_ACTIVE ? "passive" : "active";
                if (matched || strcasecmp(expected, value)) return RTC_EUNSUPPORTED;
                matched = 1;
            }
            attrs += step;
        }
        if (!matched) return RTC_EPROTO;
    } else if (strcasecmp(transport, "UDP")) return RTC_EUNSUPPORTED;
    endpoint.sin_family = AF_INET;
    endpoint.sin_port = htons((uint16_t)port);
    if (inet_pton(AF_INET, address, &endpoint.sin_addr) != 1) return RTC_EPROTO;
    if (!session->local_sdp || !session->remote_ice.ufrag[0]) {
        session->pending_peer = endpoint;
        RTC_SESSION_LOG(session, RTC_LOG_DEBUG, "ice", "远端候选等待本地及远端 SDP");
        return RTC_OK;
    }
    return session->config.direct_tcp ? rtc_ice_tcp_pair(session, &endpoint) : rtc_ice_start_check(session, &endpoint);
}

int rtc_ice_check_pending(rtc_session_t *session)
{
    if (!session->local_sdp || !session->remote_ice.ufrag[0] || !session->pending_peer.sin_family)
        return RTC_OK;
    struct sockaddr_in peer = session->pending_peer;
    session->pending_peer.sin_family = 0;
    return session->config.direct_tcp ? rtc_ice_tcp_pair(session, &peer) : rtc_ice_start_check(session, &peer);
}
