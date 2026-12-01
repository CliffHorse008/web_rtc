#ifndef RTC_ICE_TCP_H
#define RTC_ICE_TCP_H
#include "core/rtc_internal.h"

int rtc_ice_tcp_prepare(rtc_session_t *s);
int rtc_ice_tcp_pair(rtc_session_t *s, const struct sockaddr_in *peer);
void rtc_ice_tcp_accept(rtc_session_t *s);
void rtc_ice_tcp_event(rtc_session_t *s, uint32_t events);
ssize_t rtc_ice_tcp_send(rtc_session_t *s, const uint8_t *packet, size_t size);
void rtc_ice_tcp_close(rtc_session_t *s);
#endif
