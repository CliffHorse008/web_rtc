#ifndef RTC_SRFLX_H
#define RTC_SRFLX_H

#include "core/rtc_internal.h"
#include "stun/rtc_stun.h"

/* 配置阶段解析域名。每个 ICE 代次复制端点快照，独立于对端检查事务。 */
int rtc_stun_resolve_servers(rtc_context_t *context, const rtc_ice_server_t *servers, size_t count,
                             struct sockaddr_in **out, size_t *out_count);
void rtc_srflx_start(rtc_session_t *session);
void rtc_srflx_retry(rtc_session_t *session);
void rtc_srflx_close(rtc_session_t *session);
int rtc_srflx_response(rtc_session_t *session, const struct sockaddr_in *from,
                       struct in_addr local, const rtc_stun_message_t *message,
                       const uint8_t *packet);
#endif
