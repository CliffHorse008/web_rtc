#include "rtc/rtc.h"
#include <stdio.h>
#include <string.h>

static void on_log(const rtc_log_record_t *record, void *user_data)
{
    int *version_logged = user_data;
    if (record->session_id == 0 && record->level == RTC_LOG_INFO &&
        !strcmp(record->module, "context") && strstr(record->message, "version=" RTC_VERSION))
        *version_logged = 1;
}

static void on_description(rtc_session_t *session, rtc_sdp_type_t type,
                           const char *sdp, void *user_data)
{
    (void)session;
    int *valid_msid = user_data;
    *valid_msid = type == RTC_SDP_OFFER &&
                  strstr(sdp, "a=msid-semantic: WMS *\r\n") &&
                  strstr(sdp, "a=msid:device-live camera-front\r\n") &&
                  strstr(sdp, "a=msid:rtc-") && strstr(sdp, " cname:rtc-") &&
                  !strstr(sdp, "a=msid:temporary ");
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
    rtc_track_t *default_track;
    rtc_session_t *session;

    context = rtc_context_create(&context_config);
    if (!context) return 1;
    int version_logged = 0;
    if (strcmp(rtc_get_version(), RTC_VERSION) ||
        rtc_context_set_log_callback(context, RTC_LOG_INFO, on_log, &version_logged) != RTC_OK ||
        !version_logged) return 1;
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
    int valid_msid = 0;
    callbacks.user_data = &valid_msid;
    session = rtc_session_create(context, &session_config, &callbacks);
#ifndef RTC_ENABLE_DTLS
    if (session) return 3;
    session_config.security_mode = RTC_SECURITY_PLAINTEXT;
    session = rtc_session_create(context, &session_config, &callbacks);
#endif
    if (!session) return 3;
    if (rtc_session_add_source(session, source, &track) != RTC_OK) return 4;
    if (rtc_session_add_source(session, source, &default_track) != RTC_OK) return 4;
    char stream_id[] = "device-live";
    char track_id[] = "camera-front";
    if (rtc_track_set_msid(track, stream_id, track_id) != RTC_OK) return 6;
    stream_id[0] = 'X';
    track_id[0] = 'X';
    if (rtc_track_set_msid(track, "bad\r\na=inactive", "new") != RTC_EINVAL ||
        rtc_track_set_msid(track, NULL, "new") != RTC_EINVAL ||
        rtc_track_set_msid(default_track, "other-stream", "camera-front") != RTC_EBUSY) return 6;
    char max_id[65];
    memset(max_id, 'a', sizeof(max_id) - 1);
    max_id[64] = '\0';
    if (rtc_track_set_msid(default_track, "temporary", max_id) != RTC_OK ||
        rtc_track_set_msid(default_track, NULL, NULL) != RTC_OK) return 6;
    if (rtc_session_create_offer(session) != RTC_OK) return 5;
    if (!valid_msid || rtc_track_set_msid(track, "other", "new") != RTC_ESTATE) return 6;

    rtc_session_destroy(session);
    rtc_source_unregister(source);
    rtc_context_destroy(context);
    return 0;
}
