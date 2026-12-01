#ifndef RTC_RTCP_H
#define RTC_RTCP_H

#include "core/rtc_internal.h"

/* 所有媒体源的采集时间戳属于同一时间轴，RTP 和 NTP 的映射在首包时建立。 */
void rtc_rtcp_record_rtp(rtc_track_t *track, const rtc_encoded_frame_t *frame);
void rtc_rtcp_tick(rtc_session_t *session, uint64_t now);

#endif
