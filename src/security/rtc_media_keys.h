#ifndef RTC_MEDIA_KEYS_H
#define RTC_MEDIA_KEYS_H

#include "core/rtc_internal.h"

#ifdef RTC_ENABLE_DTLS
int rtc_media_keys_install(rtc_session_t *s, const rtc_srtp_master_t *tx,
                           const rtc_srtp_master_t *rx, uint64_t expiration);
void rtc_media_keys_close(rtc_session_t *s);
int rtc_media_keys_ready(const rtc_session_t *s);
int rtc_media_protect_rtp(rtc_session_t *s, uint64_t index, uint8_t *packet, size_t len);
int rtc_media_protect_rtcp(rtc_session_t *s, uint32_t index, uint8_t *packet, size_t len);
int rtc_media_open_rtcp(rtc_session_t *s, uint8_t *packet, size_t *len);
int rtc_media_open_rtp(rtc_session_t *s, uint8_t *packet, size_t header, size_t *len);
#else
#define rtc_media_keys_close(s) ((void)0)
#define rtc_media_keys_ready(s) 0
#define rtc_media_protect_rtp(s, index, packet, len) RTC_EUNSUPPORTED
#define rtc_media_protect_rtcp(s, index, packet, len) RTC_EUNSUPPORTED
#define rtc_media_open_rtcp(s, packet, len) RTC_EUNSUPPORTED
#define rtc_media_open_rtp(s, packet, header, len) RTC_EUNSUPPORTED
#endif
#endif
