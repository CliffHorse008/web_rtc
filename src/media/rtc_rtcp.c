#include "media/rtc_rtcp.h"
#include "ice/rtc_ice.h"
#include "security/rtc_media_keys.h"
#include <string.h>
#include <time.h>

static uint64_t micros(clockid_t clock)
{
    struct timespec now;
    if (clock_gettime(clock, &now)) return 0;
    return (uint64_t)now.tv_sec * 1000000 + now.tv_nsec / 1000;
}

void rtc_rtcp_record_rtp(rtc_track_t *track, const rtc_encoded_frame_t *frame)
{
    rtc_session_t *session = track->session;
    if (session->media_monotonic_us) return;
    session->media_capture_us = frame->timestamp / frame->timestamp_rate * 1000000 +
                                frame->timestamp % frame->timestamp_rate * 1000000 / frame->timestamp_rate;
    session->media_monotonic_us = micros(CLOCK_MONOTONIC);
    session->media_ntp = micros(CLOCK_REALTIME);
    session->rtcp_next_ms = session->media_monotonic_us / 1000 + 1000;
}

static void put32(uint8_t *out, uint32_t value)
{
    uint32_t wire = htonl(value);
    memcpy(out, &wire, sizeof(wire));
}

static void send_report(rtc_track_t *track, uint64_t wall_us, uint64_t capture_us)
{
    rtc_session_t *session = track->session;
    const char *cname = session->rtcp_cname;
    size_t cname_length = strlen(cname);
    size_t sdes_length = (11 + cname_length + 3) & ~(size_t)3;
    uint8_t packet[96] = {0x80, 200, 0, 6};
    unsigned rate = rtc_track_clock_rate(track);
    uint32_t timestamp = track->timestamp_offset +
                         (uint32_t)(capture_us / 1000000) * rate +
                         (uint32_t)(capture_us % 1000000 * rate / 1000000);
    put32(packet + 4, track->rtp.ssrc);
    put32(packet + 8, (uint32_t)(wall_us / 1000000 + UINT64_C(2208988800)));
    put32(packet + 12, (uint32_t)(((wall_us % 1000000) << 32) / 1000000));
    put32(packet + 16, timestamp);
    put32(packet + 20, track->sent_rtp_packets);
    put32(packet + 24, track->sent_rtp_octets);
    packet[28] = 0x81;
    packet[29] = 202;
    packet[31] = (uint8_t)(sdes_length / 4 - 1);
    put32(packet + 32, track->rtp.ssrc);
    packet[36] = 1; /* SDES CNAME */
    packet[37] = (uint8_t)cname_length;
    memcpy(packet + 38, cname, cname_length);
    size_t length = 28 + sdes_length;
    if (session->config.security_mode != RTC_SECURITY_PLAINTEXT) {
        if (rtc_media_protect_rtcp(session, track->rtcp_index, packet, length)) return;
        ++track->rtcp_index; /* 一旦保护即消耗索引，包括非阻塞发送失败。 */
        length += 14;
    }
    const struct sockaddr_in *peer = (const struct sockaddr_in *)&session->remote_address;
    if (rtc_ice_send(session, peer, packet, length, session->relay_check) == (ssize_t)length)
        RTC_SESSION_LOG(session, RTC_LOG_DEBUG, "rtcp", "已发 SR/SDES mid=%s ssrc=%u",
                        track->mid, track->rtp.ssrc);
}

void rtc_rtcp_tick(rtc_session_t *session, uint64_t now)
{
    if (!session->media_monotonic_us || now < session->rtcp_next_ms) return;
    uint64_t elapsed = micros(CLOCK_MONOTONIC) - session->media_monotonic_us;
    session->rtcp_next_ms = now + 2000;
    for (rtc_track_t *track = session->tracks; track; track = track->next)
        if (track->ready && track->sent_rtp)
            send_report(track, session->media_ntp + elapsed, session->media_capture_us + elapsed);
}
