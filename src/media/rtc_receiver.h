#ifndef RTC_RECEIVER_H
#define RTC_RECEIVER_H
#include "core/rtc_internal.h"

/* 只交付已提名路径上的已协商 RTP 和 RTCP；安全模式先验证再回调。 */
void rtc_receive_media(rtc_session_t *s, const struct sockaddr_in *peer, int relay,
                       uint8_t *packet, size_t len);
#endif
