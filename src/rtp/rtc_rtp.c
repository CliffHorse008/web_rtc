#include "rtp/rtc_rtp.h"

#include <stdlib.h>
#include <string.h>

#define RTP_HEADER_SIZE 12

/* 一个 Access Unit 共用一个时间戳，每个成功输出的包单独消耗一个序号。 */
static int emit(rtc_rtp_packetizer_config_t *cfg, const uint8_t *prefix, size_t prefix_size,
                const uint8_t *data, size_t size, int marker, rtc_rtp_packet_cb cb, void *user)
{
    if (cfg->mtu <= RTP_HEADER_SIZE + prefix_size || size > cfg->mtu - RTP_HEADER_SIZE - prefix_size)
        return RTC_EINVAL;
    size_t length = RTP_HEADER_SIZE + prefix_size + size;
    uint8_t *packet = malloc(length);
    if (!packet) return RTC_ENOMEM;
    packet[0] = 0x80;
    packet[1] = cfg->payload_type | (marker ? 0x80 : 0);
    packet[2] = (uint8_t)(cfg->sequence >> 8);
    packet[3] = (uint8_t)cfg->sequence;
    for (int i = 0; i < 4; ++i) {
        packet[4+i] = (uint8_t)(cfg->timestamp >> (24 - 8*i));
        packet[8+i] = (uint8_t)(cfg->ssrc >> (24 - 8*i));
    }
    if (prefix_size) memcpy(packet + RTP_HEADER_SIZE, prefix, prefix_size);
    memcpy(packet + RTP_HEADER_SIZE + prefix_size, data, size);
    int result = cb(packet, length, user);
    free(packet);
    if (result == RTC_OK) cfg->sequence++;
    return result;
}

/* 找到 Annex-B 分隔符，跳过它前面的所有零字节。 */
static size_t start_code(const uint8_t *data, size_t size, size_t *after)
{
    size_t zeros = 0;
    for (size_t i = 0; i < size; ++i) {
        if (data[i] == 1 && zeros >= 2) {
            *after = i + 1;
            return i - zeros;
        }
        zeros = data[i] == 0 ? zeros + 1 : 0;
    }
    *after = size;
    return size;
}

void rtc_rtp_parameter_sets(const uint8_t *data, size_t size, int hevc, rtc_nal_span_t sets[3])
{
    memset(sets, 0, 3 * sizeof(*sets));
    if (!data || !size) return;
    size_t pos;
    size_t first = start_code(data, size, &pos);
    if (first == size) pos = 0;
    else if (first) return;
    while (pos < size) {
        size_t next;
        size_t length = start_code(data + pos, size - pos, &next);
        if (length >= (hevc ? 2u : 1u)) {
            int kind = hevc ? ((data[pos] >> 1) & 63) - 32 : (data[pos] & 31) - 7;
            if (kind >= 0 && kind < (hevc ? 3 : 2))
                sets[kind] = (rtc_nal_span_t){data + pos, length};
        }
        pos += next;
    }
}

static int video_nal(rtc_rtp_packetizer_config_t *cfg, const uint8_t *nal, size_t size,
                     int hevc, int last_nal, rtc_rtp_packet_cb cb, void *user)
{
    size_t header = hevc ? 2 : 1;
    if (size < header) return RTC_EPROTO;
    if (size <= cfg->mtu - RTP_HEADER_SIZE)
        return emit(cfg, NULL, 0, nal, size, last_nal, cb, user);

    uint8_t fu[3];
    uint8_t type;
    if (hevc) {
        fu[0] = (nal[0] & 0x81) | (49 << 1);
        fu[1] = nal[1];
        type = (nal[0] >> 1) & 63;
    } else {
        fu[0] = (nal[0] & 0xe0) | 28;
        type = nal[0] & 31;
    }
    size_t limit = cfg->mtu - RTP_HEADER_SIZE - header - 1;
    for (size_t pos = header; pos < size;) {
        size_t bytes = size - pos;
        if (bytes > limit) bytes = limit;
        int end = pos + bytes == size;
        fu[header] = type | (pos == header ? 0x80 : 0) | (end ? 0x40 : 0);
        int rc = emit(cfg, fu, header + 1, nal + pos, bytes, last_nal && end, cb, user);
        if (rc != RTC_OK) return rc;
        pos += bytes;
    }
    return RTC_OK;
}

static int video(rtc_rtp_packetizer_config_t *cfg, const uint8_t *data, size_t size,
                 int hevc, rtc_rtp_packet_cb cb, void *user)
{
    if (!cfg || !data || !cb || !size || cfg->mtu <= RTP_HEADER_SIZE + 3) return RTC_EINVAL;
    size_t pos;
    size_t first = start_code(data, size, &pos);
    if (first == size) return video_nal(cfg, data, size, hevc, 1, cb, user);
    if (first || pos == size) return RTC_EPROTO;
    while (pos < size) {
        size_t next;
        size_t length = start_code(data + pos, size - pos, &next);
        int last = length == size - pos;
        if (!last && next == size - pos) return RTC_EPROTO;
        int rc = video_nal(cfg, data + pos, length, hevc, last, cb, user);
        if (rc != RTC_OK) return rc;
        pos += next;
    }
    return RTC_OK;
}

int rtc_rtp_packetize_h264(rtc_rtp_packetizer_config_t *cfg, const uint8_t *data, size_t size,
                           rtc_rtp_packet_cb cb, void *user)
{
    return video(cfg, data, size, 0, cb, user);
}

int rtc_rtp_packetize_h265(rtc_rtp_packetizer_config_t *cfg, const uint8_t *data, size_t size,
                           rtc_rtp_packet_cb cb, void *user)
{
    return video(cfg, data, size, 1, cb, user);
}

int rtc_rtp_packetize_aac(rtc_rtp_packetizer_config_t *cfg, const uint8_t *data, size_t size,
                          rtc_rtp_packet_cb cb, void *user)
{
    if (!cfg || !data || !cb || !size || size > 8191) return RTC_EINVAL;
    uint8_t au[4] = {0, 16, (uint8_t)(size >> 5), (uint8_t)(size << 3)};
    return emit(cfg, au, sizeof(au), data, size, 1, cb, user);
}

int rtc_rtp_packetize_opus(rtc_rtp_packetizer_config_t *cfg, const uint8_t *data, size_t size,
                           rtc_rtp_packet_cb cb, void *user)
{
    if (!cfg || !data || !cb || !size) return RTC_EINVAL;
    return emit(cfg, NULL, 0, data, size, 0, cb, user);
}
