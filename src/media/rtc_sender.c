#include "ice/rtc_ice.h"
#include "rtp/rtc_rtp.h"
#include "security/rtc_dtls.h"
#include <string.h>

#include <errno.h>
#include <sys/random.h>

int rtc_track_init_sender(rtc_track_t *track)
{
    /* Linux 安全随机源分别初始化 SSRC、序号和时间戳偏移。 */
    uint32_t seed[3];
    ssize_t n;
    do {
        n = getrandom(seed, sizeof(seed), 0);
    } while (n < 0 && errno == EINTR);
    if (n != sizeof(seed)) return RTC_EIO;
    track->rtp.ssrc = seed[0];
    track->rtp.sequence = (uint16_t)seed[1];
    track->timestamp_offset = seed[2];
    track->srtp_index = track->rtp.sequence;
    track->rtp.mtu = 1200;
    rtc_source_info_t *fmt = &track->source->info;
    const uint8_t defaults[] = {96, 98, 97, 111};
    if ((unsigned)fmt->codec >= sizeof(defaults) || fmt->payload_type > 127) return RTC_EINVAL;
    track->rtp.payload_type = fmt->payload_type ? fmt->payload_type : defaults[fmt->codec];
    return RTC_OK;
}

static int send_packet(const uint8_t *packet, size_t size, void *user)
{
    rtc_track_t *track = user;
    rtc_session_t *s = track->session;
    uint8_t protected_packet[1210];
    if (s->config.security_mode == RTC_SECURITY_DTLS_SRTP) {
        if (size > sizeof(protected_packet) - 10) return RTC_EINVAL;
        memcpy(protected_packet, packet, size);
        int rc = rtc_dtls_protect(s, track->srtp_index, protected_packet, size);
        if (rc) return rc;
        packet = protected_packet;
        size += 10;
    }
    ssize_t n;
    do {
        n = rtc_ice_send(s, (const struct sockaddr_in *)&s->remote_address, packet, size, s->relay_check);
    } while (n < 0 && errno == EINTR);
    if (n != (ssize_t)size) return errno == EAGAIN ? RTC_EAGAIN : RTC_EIO;
    track->srtp_index++;
    s->stats.bytes_sent += size;
    s->stats.packets_sent++;
    if (!s->stats.first_rtp_ms) {
        s->stats.first_rtp_ms = rtc_now_ms();
        RTC_SESSION_LOG(s, RTC_LOG_INFO, "rtp", "首个 RTP 包已发送 bytes=%zu", size);
    }
    return RTC_OK;
}

static int send_frame(rtc_track_t *track, const rtc_encoded_frame_t *frame)
{
    rtc_source_info_t *fmt = &track->source->info;
    uint32_t rate = fmt->media_type == RTC_MEDIA_VIDEO ? 90000 : fmt->clock_rate;
    if (fmt->codec == RTC_CODEC_OPUS) rate = 48000;
    if (!rate) return RTC_EINVAL;
    /* 分别换算整秒与余数，长时间运行时仅在 RTP 的 32 位边界自然回绕。 */
    track->rtp.timestamp = track->timestamp_offset +
        (uint32_t)(frame->timestamp / frame->timestamp_rate) * rate +
        (uint32_t)((frame->timestamp % frame->timestamp_rate) * rate / frame->timestamp_rate);
    typedef int (*packetizer)(rtc_rtp_packetizer_config_t *, const uint8_t *, size_t,
                              rtc_rtp_packet_cb, void *);
    static const packetizer encode[] = {rtc_rtp_packetize_h264, rtc_rtp_packetize_h265,
                                         rtc_rtp_packetize_aac, rtc_rtp_packetize_opus};
    return encode[fmt->codec](&track->rtp, frame->data, frame->size, send_packet, track);
}

int rtc_source_push_frame(rtc_source_t *source, const rtc_encoded_frame_t *frame)
{
    if (!source || !frame || !frame->data || !frame->size || !frame->timestamp_rate)
        return RTC_EINVAL;
    int delivered = 0, error = RTC_OK;
    for (rtc_session_t *s = source->context->sessions; s; s = s->next) {
        if (s->config.security_mode == RTC_SECURITY_PRESHARED_SRTP ||
            s->state != RTC_SESSION_CONNECTED || !s->has_remote_candidate) continue;
        for (rtc_track_t *t = s->tracks; t; t = t->next) {
            if (t->source != source || !t->ready) continue;
            int rc = send_frame(t, frame);
            if (rc == RTC_OK) delivered = 1;
            else error = rc;
        }
    }
    if (error != RTC_OK) return error;
    return delivered ? RTC_OK : RTC_EAGAIN;
}
