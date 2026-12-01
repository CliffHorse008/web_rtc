#include "rtc/rtc.h"
#include <stdio.h>
#include <string.h>

static void on_description(rtc_session_t *session, rtc_sdp_type_t type,
                           const char *sdp, void *user_data)
{
    (void)session;
    (void)user_data;
    printf("description type=%d size=%zu\n", type, strlen(sdp));
}

int main(void)
{
    rtc_context_config_t context_config = {0};
    rtc_source_config_t source_config = {0};
    rtc_session_config_t session_config = {0};
    rtc_callbacks_t callbacks = {0};
    rtc_context_t *context;
    rtc_source_t *source;
    rtc_track_t *track;
    rtc_session_t *session;

    context = rtc_context_create(&context_config);
    if (!context) return 1;
    source_config.source_id = "camera-front";
    source_config.source_name = "前置摄像头";
    source_config.format.media_type = RTC_MEDIA_VIDEO;
    source_config.format.codec = RTC_CODEC_H264;
    source_config.format.clock_rate = 90000;
    source_config.format.width = 1920;
    source_config.format.height = 1080;
    source_config.format.fps = 25;
    source_config.format.payload_type = 96;
    if (rtc_source_register(context, &source_config, &source) != RTC_OK) return 2;

    session_config.role = RTC_ROLE_OFFERER;
    session_config.security_mode = RTC_SECURITY_DTLS_SRTP;
    session_config.trickle_ice = 1;
    session_config.rtcp_mux = 1;
    session_config.bundle = 1;
    callbacks.on_local_description = on_description;
    session = rtc_session_create(context, &session_config, &callbacks);
#ifndef RTC_ENABLE_DTLS
    if (session) return 3;
    session_config.security_mode = RTC_SECURITY_PLAINTEXT;
    session = rtc_session_create(context, &session_config, &callbacks);
#endif
    if (!session) return 3;
    if (rtc_session_add_source(session, source, &track) != RTC_OK) return 4;
    if (rtc_session_create_offer(session) != RTC_OK) return 5;

    rtc_session_destroy(session);
    rtc_source_unregister(source);
    rtc_context_destroy(context);
    return 0;
}
