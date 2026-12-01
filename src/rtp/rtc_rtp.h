#ifndef RTC_RTP_H
#define RTC_RTP_H

#include "rtc/rtc.h"

typedef struct {
    const uint8_t *data;
    size_t size;
} rtc_nal_span_t;

/* 输出 H.264 SPS/PPS 或 H.265 VPS/SPS/PPS，范围只在输入有效期间使用。 */
void rtc_rtp_parameter_sets(const uint8_t *data, size_t size, int hevc, rtc_nal_span_t sets[3]);

#include <stddef.h>
#include <stdint.h>

/* RTP 封包输出回调。packet 仅在回调期间有效。 */
typedef int (*rtc_rtp_packet_cb)(
    const uint8_t *packet,
    size_t packet_size,
    void *user_data);

typedef struct {
    uint8_t payload_type;
    uint32_t ssrc;
    uint16_t sequence;
    uint32_t timestamp;
    size_t mtu;
} rtc_rtp_packetizer_config_t;

/* 将一个 H.264 Access Unit 按 RFC 6184 封装为 RTP。 */
int rtc_rtp_packetize_h264(
    rtc_rtp_packetizer_config_t *config,
    const uint8_t *access_unit,
    size_t access_unit_size,
    rtc_rtp_packet_cb callback,
    void *user_data);

/* 将一个 H.265 Access Unit 按 RFC 7798 封装为 RTP。 */
int rtc_rtp_packetize_h265(
    rtc_rtp_packetizer_config_t *config,
    const uint8_t *access_unit,
    size_t access_unit_size,
    rtc_rtp_packet_cb callback,
    void *user_data);

/* 将一个 AAC Access Unit 按 RFC 3640 MPEG4-GENERIC 封装为 RTP。 */
int rtc_rtp_packetize_aac(
    rtc_rtp_packetizer_config_t *config,
    const uint8_t *access_unit,
    size_t access_unit_size,
    rtc_rtp_packet_cb callback,
    void *user_data);

/* 将一个 Opus packet 按 RFC 7587 封装为单个 RTP 包。 */
int rtc_rtp_packetize_opus(
    rtc_rtp_packetizer_config_t *config,
    const uint8_t *packet,
    size_t packet_size,
    rtc_rtp_packet_cb callback,
    void *user_data);

#endif
