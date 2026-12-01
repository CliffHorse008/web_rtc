#include "media/rtc_receiver.h"
#include "security/rtc_dtls.h"
#include <arpa/inet.h>
#include <stdlib.h>
#include <string.h>

static uint32_t read_ssrc(const uint8_t *p)
{
    uint32_t value;
    memcpy(&value, p, sizeof(value));
    return ntohl(value);
}

static void receive_rtp(rtc_session_t *s, uint8_t *p, size_t len)
{
    if (!s->callbacks.on_rtp_packet || len < 12) return;
    uint8_t pt = p[1] & 127;
    rtc_source_info_t *format = NULL;
    for (rtc_track_t *t = s->tracks; t; t = t->next) {
        if (!t->receive_rtp || t->rtp.payload_type != pt) continue;
        if (format && format->codec != t->source->info.codec) return;
        format = &t->source->info;
    }
    if (!format) return;
    size_t header = 12 + 4 * (p[0] & 15);
    if (header > len) return;
    if (p[0] & 0x10) {
        if (len - header < 4) return;
        header += 4 + 4 * ((p[header+2] << 8) | p[header+3]);
        if (header > len) return;
    }
    if (s->config.security_mode == RTC_SECURITY_DTLS_SRTP &&
        rtc_dtls_open_rtp(s, p, header, &len)) {
        RTC_SESSION_LOG(s, RTC_LOG_DEBUG, "srtp", "忽略未通过认证或重放检查的 RTP");
        return;
    }
    if ((p[0] & 0x20) && (!p[len-1] || p[len-1] > len - header)) return;
    uint8_t *copy = NULL;
    if (s->direct_tcp || s->relay_check) {
        /* 宿主在回调内挂断会释放连接缓冲；交付独立视图至回调返回。 */
        copy = malloc(len);
        if (!copy) return;
        memcpy(copy, p, len);
        p = copy;
    }
    s->callbacks.on_rtp_packet(s, format->media_type, format->codec, read_ssrc(p+8),
                               p, len, s->callbacks.user_data);
    free(copy);
}

/* 先检查整个复合包的边界，再通知宿主，避免交付被截断的后续子包。 */
static size_t block_length(const uint8_t *p)
{
    return 4 * (1u + ((p[2] << 8) | p[3]));
}

static int valid_rtcp(const uint8_t *p, size_t len)
{
    while (len) {
        if (len < 4 || (p[0] >> 6) != 2 || p[1] < 192 || p[1] > 223) return 0;
        size_t block = block_length(p), content = block;
        if (block > len) return 0;
        if (p[0] & 0x20) {
            if (block != len || !p[block-1] || p[block-1] > block - 4) return 0;
            content -= p[block-1];
        }
        unsigned count = p[0] & 31;
        if ((p[1] == 200 && content < 28 + count * 24) ||
            (p[1] == 201 && content < 8 + count * 24) ||
            ((p[1] == 205 || p[1] == 206) && content < 12) ||
            (p[1] == 206 && count == 1 && content != 12)) return 0;
        len -= block;
        p += block;
    }
    return 1;
}

static rtc_session_t *find_connected(rtc_context_t *ctx, uint64_t id)
{
    for (rtc_session_t *s = ctx->sessions; s; s = s->next)
        if (s->id == id && s->state == RTC_SESSION_CONNECTED) return s;
    return NULL;
}

static void receive_rtcp(rtc_session_t *s, uint8_t *p, size_t len)
{
    if (!s->callbacks.on_rtcp_packet && !s->callbacks.on_need_keyframe) return;
    if (s->config.security_mode == RTC_SECURITY_DTLS_SRTP && rtc_dtls_open_rtcp(s, p, &len)) {
        RTC_SESSION_LOG(s, RTC_LOG_DEBUG, "srtcp", "忽略未通过认证或重放检查的 RTCP");
        return;
    }
    if (!valid_rtcp(p, len)) return;
    /* TCP 接收缓冲归连接所有。独立副本允许回调同步挂断或移除轨道。 */
    uint8_t *copy = malloc(len);
    if (!copy) return;
    memcpy(copy, p, len);
    rtc_context_t *ctx = s->context;
    uint64_t id = s->id;
    if (s->callbacks.on_rtcp_packet) {
        s->callbacks.on_rtcp_packet(s, copy, len, s->callbacks.user_data);
        s = find_connected(ctx, id);
    }
    for (size_t offset = 0; s && s->callbacks.on_need_keyframe && offset < len;) {
        const uint8_t *block = copy + offset;
        offset += block_length(block);
        if ((block[0] & 31) != 1 || block[1] != 206) continue;
        uint32_t target = read_ssrc(block + 8);
        for (rtc_track_t *t = s->tracks; t; t = t->next) {
            if (!t->receive_pli || t->rtp.ssrc != target || t->source->info.media_type != RTC_MEDIA_VIDEO) continue;
            RTC_SESSION_LOG(s, RTC_LOG_DEBUG, "rtcp", "收到 PLI mid=%s ssrc=%u", t->mid, target);
            s->callbacks.on_need_keyframe(t, s->callbacks.user_data);
            s = find_connected(ctx, id);
            break;
        }
    }
    free(copy);
}

void rtc_receive_media(rtc_session_t *s, const struct sockaddr_in *peer, int relay,
                       uint8_t *packet, size_t len)
{
    const struct sockaddr_in *expected = (const struct sockaddr_in *)&s->remote_address;
    if (s->state != RTC_SESSION_CONNECTED || !s->has_remote_candidate || relay != s->relay_check ||
        peer->sin_addr.s_addr != expected->sin_addr.s_addr || peer->sin_port != expected->sin_port ||
        len < 2 || (packet[0] >> 6) != 2 ||
        (s->config.security_mode != RTC_SECURITY_PLAINTEXT && s->config.security_mode != RTC_SECURITY_DTLS_SRTP)) return;
    if (packet[1] >= 192 && packet[1] <= 223) receive_rtcp(s, packet, len);
    else receive_rtp(s, packet, len);
}
