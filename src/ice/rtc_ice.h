#ifndef RTC_ICE_H
#define RTC_ICE_H

#include "core/rtc_internal.h"
#include "stun/rtc_stun.h"
#include <netinet/in.h>

ssize_t rtc_ice_send(rtc_session_t *s, const struct sockaddr_in *peer, const uint8_t *data,
                     size_t size, int relay);
void rtc_ice_handle_peer(rtc_session_t *s, const struct sockaddr_in *peer, uint8_t *data,
                         size_t size, int relay);
void rtc_ice_media_ready(rtc_session_t *session);
void rtc_ice_use_relay(rtc_session_t *s);
int rtc_ice_prepare(rtc_session_t *session);
int rtc_ice_gather_host_candidates(rtc_session_t *session);
void rtc_ice_emit_candidate(rtc_session_t *session, const char *candidate);
void rtc_ice_drain_socket(rtc_session_t *session);
int rtc_ice_add_remote_candidate(rtc_session_t *session, const char *candidate);
int rtc_ice_queue_candidate(rtc_session_t *session, const char *candidate);
int rtc_ice_check_pending(rtc_session_t *session);
int rtc_ice_try_next(rtc_session_t *session);
void rtc_ice_candidate_failed(rtc_session_t *session, const char *reason);
int rtc_ice_transaction_matches(const rtc_session_t *session, const struct sockaddr_in *peer,
                               const rtc_stun_message_t *response);
void rtc_ice_retry_role(rtc_session_t *session);
void rtc_ice_cleanup(rtc_session_t *session);

/* 一个 Host 候选对应一个待确认的 STUN 事务。timerfd 由 Context 的 epoll 驱动。 */
int rtc_ice_start_check(rtc_session_t *session, const struct sockaddr_in *peer);
void rtc_ice_cancel_check(rtc_session_t *session);
void rtc_ice_on_timer(rtc_session_t *session);
void rtc_ice_on_nomination(rtc_session_t *session, const struct sockaddr_in *peer);
void rtc_ice_accept_response(rtc_session_t *session, const struct sockaddr_in *peer,
                             const rtc_stun_message_t *response);

#endif
