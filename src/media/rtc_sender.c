#include "ice/rtc_ice.h"
#include "media/rtc_rtcp.h"
#include "rtp/rtc_rtp.h"
#include "security/rtc_media_keys.h"
#include <string.h>

#include <errno.h>
#include <stdlib.h>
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
    track->rtcp_index = 1;
    track->rtp.mtu = 1200;
    rtc_source_info_t *fmt = &track->source->info;
    const uint8_t defaults[] = {96, 98, 97, 111};
    if ((unsigned)fmt->codec >= sizeof(defaults) || fmt->payload_type > 127 ||
        (fmt->payload_type >= 64 && fmt->payload_type <= 95)) return RTC_EINVAL;
    track->preferred_pt = fmt->payload_type ? fmt->payload_type : defaults[fmt->codec];
    track->rtp.payload_type = track->preferred_pt;
    return RTC_OK;
}

unsigned rtc_track_clock_rate(const rtc_track_t *track)
{
    const rtc_source_info_t *format = &track->source->info;
    if (format->codec == RTC_CODEC_OPUS) return 48000;
    return format->media_type == RTC_MEDIA_VIDEO ? 90000 : format->clock_rate;
}

void rtc_source_free_parameter_sets(rtc_source_t *source)
{
    for (size_t i = 0; i < 3; ++i) free(source->parameter_sets[i].data);
}

static int cache_sets(rtc_source_t *source, const uint8_t *data, size_t size, rtc_nal_span_t sets[3])
{
    rtc_rtp_parameter_sets(data, size, source->info.codec == RTC_CODEC_H265, sets);
    for (size_t i = 0; i < 3; ++i) {
        if (!sets[i].size) continue;
        if (sets[i].size > 4096) return RTC_EPROTO;
        if (source->parameter_sets[i].size == sets[i].size &&
            !memcmp(source->parameter_sets[i].data, sets[i].data, sets[i].size)) continue;
        uint8_t *copy = malloc(sets[i].size);
        if (!copy) return RTC_ENOMEM;
        memcpy(copy, sets[i].data, sets[i].size);
        free(source->parameter_sets[i].data);
        source->parameter_sets[i].data = copy;
        source->parameter_sets[i].size = sets[i].size;
    }
    return RTC_OK;
}

static int send_packet(const uint8_t *packet, size_t size, void *user)
{
    rtc_track_t *track = user;
    rtc_session_t *s = track->session;
    size_t payload_octets = size - 12;
    uint8_t protected_packet[1210];
    if (s->config.security_mode != RTC_SECURITY_PLAINTEXT) {
        if (size > sizeof(protected_packet) - 10) return RTC_EINVAL;
        memcpy(protected_packet, packet, size);
        int rc = rtc_media_protect_rtp(s, track->srtp_index, protected_packet, size);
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
    track->sent_rtp = 1;
    track->sent_rtp_packets++;
    track->sent_rtp_octets += (uint32_t)payload_octets;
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
    uint32_t rate = rtc_track_clock_rate(track);
    if (!rate) return RTC_EINVAL;
    /* 分别换算整秒与余数，长时间运行时仅在 RTP 的 32 位边界自然回绕。 */
    track->rtp.timestamp = track->timestamp_offset +
        (uint32_t)(frame->timestamp / frame->timestamp_rate) * rate +
        (uint32_t)((frame->timestamp % frame->timestamp_rate) * rate / frame->timestamp_rate);
    typedef int (*packetizer)(rtc_rtp_packetizer_config_t *, const uint8_t *, size_t,
                              rtc_rtp_packet_cb, void *);
    static const packetizer encode[] = {rtc_rtp_packetize_h264, rtc_rtp_packetize_h265,
                                         rtc_rtp_packetize_aac, rtc_rtp_packetize_opus};
    uint32_t sent = track->sent_rtp_packets;
    int rc = encode[fmt->codec](&track->rtp, frame->data, frame->size, send_packet, track);
    if (track->sent_rtp_packets != sent) rtc_rtcp_record_rtp(track, frame);
    return rc;
}

static int prepare_keyframe(rtc_source_t *source, const rtc_encoded_frame_t *frame,
                            const rtc_nal_span_t sets[3], rtc_encoded_frame_t *output, uint8_t **memory)
{
    size_t prefix = 0;
    size_t count = source->info.codec == RTC_CODEC_H265 ? 3 : 2;
    for (size_t i = 0; i < count; ++i) {
        if (!source->parameter_sets[i].size) return RTC_EAGAIN;
        if (!sets[i].size) prefix += 4 + source->parameter_sets[i].size;
    }
    if (!prefix) return RTC_OK;
    /* 参数缺失时按规范顺序在 IDR 前补全整组，保持整帧只有一个 RTP Marker。 */
    prefix = 0;
    for (size_t i = 0; i < count; ++i) prefix += 4 + source->parameter_sets[i].size;
    int annex_b = frame->size >= 3 && !frame->data[0] && !frame->data[1] &&
                  (frame->data[2] == 1 ||
                   (frame->size >= 4 && !frame->data[2] && frame->data[3] == 1));
    if (!annex_b) prefix += 4;
    if (frame->size > SIZE_MAX - prefix) return RTC_EINVAL;
    *memory = malloc(prefix + frame->size);
    if (!*memory) return RTC_ENOMEM;
    uint8_t *write = *memory;
    const uint8_t start[] = {0, 0, 0, 1};
    for (size_t i = 0; i < count; ++i) {
        memcpy(write, start, sizeof(start));
        write += sizeof(start);
        memcpy(write, source->parameter_sets[i].data, source->parameter_sets[i].size);
        write += source->parameter_sets[i].size;
    }
    if (!annex_b) { memcpy(write, start, sizeof(start)); write += sizeof(start); }
    memcpy(write, frame->data, frame->size);
    output->data = *memory;
    output->size = prefix + frame->size;
    return RTC_OK;
}

int rtc_source_push_frame(rtc_source_t *source, const rtc_encoded_frame_t *frame)
{
    if (!source || !frame || !frame->data || !frame->size || !frame->timestamp_rate)
        return RTC_EINVAL;
    int video = source->info.media_type == RTC_MEDIA_VIDEO;
    rtc_nal_span_t sets[3] = {0};
    if (video && (frame->flags & (RTC_FRAME_KEY | RTC_FRAME_CONFIG))) {
        if (!source->parameter_sets[0].size && source->info.codec_config_size) {
            int rc = cache_sets(source, source->codec_config, source->info.codec_config_size, sets);
            if (rc) return rc;
        }
        int rc = cache_sets(source, frame->data, frame->size, sets);
        if (rc) return rc;
    }
    int delivered = 0, error = RTC_OK, prepared = 0, preparation = RTC_OK;
    uint8_t *memory = NULL;
    rtc_encoded_frame_t keyframe = *frame;
    for (rtc_session_t *s = source->context->sessions; s; s = s->next) {
        if (s->state != RTC_SESSION_CONNECTED || !s->has_remote_candidate) continue;
        for (rtc_track_t *t = s->tracks; t; t = t->next) {
            if (t->source != source || !t->ready) continue;
            const rtc_encoded_frame_t *output = frame;
            if (video && t->waiting_keyframe) {
                if (!(frame->flags & RTC_FRAME_KEY)) continue;
                if (s->config.security_mode != RTC_SECURITY_PLAINTEXT) {
                    if (!prepared) {
                        preparation = prepare_keyframe(source, frame, sets, &keyframe, &memory);
                        prepared = 1;
                    }
                    if (preparation != RTC_OK) { error = preparation; continue; }
                    output = &keyframe;
                }
            }
            int rc = send_frame(t, output);
            if (rc == RTC_OK) {
                delivered = 1;
                t->waiting_keyframe = 0;
            }
            else error = rc;
        }
    }
    free(memory);
    if (error != RTC_OK) return error;
    return delivered ? RTC_OK : RTC_EAGAIN;
}
