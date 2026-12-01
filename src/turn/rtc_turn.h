#ifndef RTC_TURN_H
#define RTC_TURN_H
#include "core/rtc_internal.h"

/* TURN 控制报文与 ChannelData 共用所选 UDP socket 或 TCP 流，由 epoll 串行分派。 */
#ifdef RTC_ENABLE_TURN
void rtc_turn_configure(rtc_context_t *ctx);
void rtc_turn_start(rtc_session_t *s);
void rtc_turn_close(rtc_session_t *s);
void rtc_turn_stream_event(rtc_session_t *s, uint32_t events);
void rtc_turn_tick(rtc_session_t *s);
int rtc_turn_from_server(rtc_session_t *s, const struct sockaddr_in *peer);
void rtc_turn_receive(rtc_session_t *s, uint8_t *packet, size_t length);
int rtc_turn_prepare_peer(rtc_session_t *s);
ssize_t rtc_turn_send(rtc_session_t *s, const struct sockaddr_in *peer, const uint8_t *data, size_t size);
#else
#define rtc_turn_configure(ctx) ((void)0)
#define rtc_turn_start(s) ((void)0)
#define rtc_turn_close(s) ((void)0)
#define rtc_turn_stream_event(s, events) ((void)0)
#define rtc_turn_tick(s) ((void)0)
#define rtc_turn_from_server(s, peer) 0
#define rtc_turn_receive(s, packet, size) ((void)0)
#define rtc_turn_prepare_peer(s) RTC_EUNSUPPORTED
#define rtc_turn_send(s, peer, packet, size) ((ssize_t)-1)
#endif
#endif
