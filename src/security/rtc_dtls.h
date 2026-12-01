#ifndef RTC_DTLS_H
#define RTC_DTLS_H
#include "core/rtc_internal.h"
#ifdef RTC_ENABLE_DTLS
const char *rtc_identity_fingerprint(rtc_context_t *ctx);
void rtc_identity_close(rtc_context_t *ctx);
void rtc_dtls_start(rtc_session_t *s);
void rtc_dtls_tick(rtc_session_t *s);
void rtc_dtls_close(rtc_session_t *s);
void rtc_dtls_receive(rtc_session_t *s, const struct sockaddr_in *peer, int relay, const uint8_t *data, size_t size);
int rtc_dtls_open_rtp(rtc_session_t *s, uint8_t *packet, size_t header, size_t *len);
int rtc_dtls_open_rtcp(rtc_session_t *s, uint8_t *packet, size_t *len);
int rtc_dtls_protect(rtc_session_t *s, uint64_t index, uint8_t *packet, size_t len);
#else
#define rtc_identity_fingerprint(ctx) ((const char *)0)
#define rtc_identity_close(ctx) ((void)0)
#define rtc_dtls_start(s) ((void)0)
#define rtc_dtls_tick(s) ((void)0)
#define rtc_dtls_close(s) ((void)0)
#define rtc_dtls_receive(s, peer, relay, data, size) ((void)0)
#define rtc_dtls_open_rtp(s, packet, header, len) RTC_EUNSUPPORTED
#define rtc_dtls_open_rtcp(s, packet, len) RTC_EUNSUPPORTED
#define rtc_dtls_protect(s, index, packet, len) RTC_EUNSUPPORTED
#endif
#endif
