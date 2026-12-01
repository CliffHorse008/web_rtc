#define _POSIX_C_SOURCE 200809L
#include "rtc/rtc.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#define CHECK(x) do { if (!(x)) { fprintf(stderr, "line %d: %s\n", __LINE__, #x); return 1; } } while (0)

struct peer {
    char *sdp;
    char candidate[256];
    rtc_session_state_t state;
    unsigned received, sps, pps;
};

static void description(rtc_session_t *session, rtc_sdp_type_t type,
                        const char *sdp, void *user)
{
    struct peer *peer = user;
    (void)session;
    (void)type;
    free(peer->sdp);
    peer->sdp = strdup(sdp);
}

static void candidate(rtc_session_t *session, const char *mid, int index,
                      const char *value, void *user)
{
    struct peer *peer = user;
    (void)session;
    (void)mid;
    (void)index;
    snprintf(peer->candidate, sizeof(peer->candidate), "%s", value);
}

static void state(rtc_session_t *session, rtc_session_state_t value, void *user)
{
    (void)session;
    ((struct peer *)user)->state = value;
}

static void incoming(rtc_session_t *s, rtc_media_type_t media, rtc_codec_t codec, uint32_t ssrc,
                     const uint8_t *p, size_t len, void *user)
{
    (void)s;
    uint32_t wire_ssrc;
    struct peer *peer = user;
    if (len >= 13 && (p[12] & 31) == 7) { ++peer->sps; return; }
    if (len >= 13 && (p[12] & 31) == 8) { ++peer->pps; return; }
    if (len != 16 || media != RTC_MEDIA_VIDEO || codec != RTC_CODEC_H264 ||
        p[1] != (128 | 96) || memcmp(p + 12, (uint8_t[]){0x65,0x88,0x84,0x21}, 4)) abort();
    memcpy(&wire_ssrc, p + 8, 4);
    if (ntohl(wire_ssrc) != ssrc) abort();
    ++peer->received;
}

static void count_timeouts(const rtc_log_record_t *log, void *user)
{
    if (!strcmp(log->module, "stun") && strstr(log->message, "srflx 探测超时"))
        ++*(unsigned *)user;
}

int main(int argc, char **argv)
{
    rtc_context_t *context = rtc_context_create(NULL);
    struct peer offerer = {0}, answerer = {0};
    rtc_callbacks_t callbacks = {
        .on_local_description = description,
        .on_local_candidate = candidate,
        .on_state_changed = state,
        .user_data = &offerer,
    };
    rtc_session_config_t config = {
        .role = RTC_ROLE_OFFERER,
        .security_mode = RTC_SECURITY_PLAINTEXT,
        .trickle_ice = 1,
        .rtcp_mux = 1,
        .bundle = 1,
        .ice_timeout_ms = 1200,
    };
    int preshared = argc == 2 && !strcmp(argv[1], "preshared");
    if (preshared) config.security_mode = RTC_SECURITY_PRESHARED_SRTP;
    rtc_source_config_t source_config = {
        .source_id = "camera",
        .format = {
            .media_type = RTC_MEDIA_VIDEO,
            .codec = RTC_CODEC_H264,
            .clock_rate = 90000,
            .payload_type = 96,
        },
    };
    rtc_source_t *source;
    rtc_track_t *track;
    CHECK(context);
    /* 两端均配置只接收不应答的 STUN 服务，验证收集超时前后同一 Host 路径可出流。 */
    int silent = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in endpoint = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    socklen_t size = sizeof(endpoint);
    CHECK(silent >= 0 && bind(silent, (struct sockaddr *)&endpoint, size) == 0);
    CHECK(getsockname(silent, (struct sockaddr *)&endpoint, &size) == 0);
    rtc_ice_server_t server = {.host = "127.0.0.1", .port = ntohs(endpoint.sin_port)};
    unsigned timeouts = 0;
    CHECK(!rtc_context_set_log_callback(context, RTC_LOG_WARN, count_timeouts, &timeouts));
    CHECK(!rtc_context_set_ice_servers(context, &server, 1, NULL, NULL));
    CHECK(rtc_source_register(context, &source_config, &source) == RTC_OK);
    rtc_session_t *a = rtc_session_create(context, &config, &callbacks);
    CHECK(a && rtc_session_add_source(a, source, &track) == RTC_OK);
    CHECK(rtc_session_create_offer(a) == RTC_OK);

    config.role = RTC_ROLE_ANSWERER;
    callbacks.user_data = &answerer;
    callbacks.on_rtp_packet = incoming;
    rtc_session_t *b = rtc_session_create(context, &config, &callbacks);
    CHECK(b && rtc_session_add_source(b, source, &track) == RTC_OK);
    CHECK(rtc_session_add_remote_candidate(b, "v0", 0, offerer.candidate) == RTC_OK);
    CHECK(rtc_session_set_remote_description(b, RTC_SDP_OFFER, offerer.sdp) == RTC_OK);
    CHECK(rtc_session_create_answer(b) == RTC_OK);
    CHECK(strstr(offerer.sdp, "a=sendonly") && strstr(answerer.sdp, "a=recvonly"));
    CHECK(rtc_session_set_remote_description(a, RTC_SDP_ANSWER, answerer.sdp) == RTC_OK);
    CHECK(rtc_session_add_remote_candidate(a, "v0", 0, answerer.candidate) == RTC_OK);
    rtc_srtp_master_t ak = {{0x10}, {0x20}}, bk = {{0x30}, {0x40}};
    rtc_srtp_key_info_t key_info = {.key_epoch = 1};
    if (preshared) {
        for (int i = 0; i < 10; ++i) CHECK(rtc_context_run_once(context, 5) >= 0);
        CHECK(offerer.state == RTC_SESSION_CHECKING && answerer.state == RTC_SESSION_CHECKING);
        CHECK(rtc_session_set_srtp_keys(a, RTC_SRTP_AES128_CM_SHA1_80, &ak, &ak, &key_info) == RTC_ESECURITY);
        CHECK(!rtc_session_set_srtp_key(a, RTC_SRTP_AES128_CM_SHA1_80, ak.key, sizeof(ak.key),
                                       ak.salt, sizeof(ak.salt), &key_info));
        CHECK(!rtc_session_set_srtp_keys(b, RTC_SRTP_AES128_CM_SHA1_80, &bk, &ak, &key_info));
    }
    for (int i = 0; i < 30 && offerer.state != RTC_SESSION_CONNECTED; ++i)
        CHECK(rtc_context_run_once(context, 50) >= 0);
    CHECK(offerer.state == RTC_SESSION_CONNECTED && answerer.state == RTC_SESSION_CONNECTED);

    uint8_t h264[] = {0x00, 0x00, 0x01, 0x65, 0x88, 0x84, 0x21};
    rtc_encoded_frame_t frame = {
        .data = h264,
        .size = sizeof(h264),
        .timestamp = 0,
        .timestamp_rate = 90000,
        .flags = RTC_FRAME_KEY | RTC_FRAME_CONFIG,
    };
    if (preshared) {
        const uint8_t params[] = {0,0,1,0x67,0x42,0xe0,0x1f,0,0,1,0x68,0x01};
        rtc_encoded_frame_t parameter_frame = frame;
        parameter_frame.data = params;
        parameter_frame.size = sizeof(params);
        parameter_frame.flags = RTC_FRAME_CONFIG;
        CHECK(rtc_source_push_frame(source, &parameter_frame) == RTC_EAGAIN);
        frame.flags = 0;
        CHECK(rtc_source_push_frame(source, &frame) == RTC_EAGAIN);
        frame.flags = RTC_FRAME_KEY;
    }
    /* 当前会话的候选已绑定到对端 Session，编码帧入口至少应报告已投递。 */
    CHECK(rtc_source_push_frame(source, &frame) == RTC_OK);
    CHECK(timeouts == 0);
    for (int i = 0; i < 50 && timeouts < 2; ++i)
        CHECK(rtc_context_run_once(context, 50) >= 0);
    CHECK(timeouts == 2 && offerer.state == RTC_SESSION_CONNECTED && answerer.state == RTC_SESSION_CONNECTED);
    if (preshared) {
        CHECK(answerer.received == 1 && answerer.sps == 1 && answerer.pps == 1);
        CHECK(rtc_session_set_srtp_keys(b, RTC_SRTP_AES128_CM_SHA1_80, &bk, &ak, &key_info) == RTC_ESTATE);
        ++key_info.key_epoch;
        CHECK(rtc_session_set_srtp_keys(b, RTC_SRTP_AES128_CM_SHA1_80, &bk, &ak, &key_info) == RTC_ESECURITY);
        ++ak.key[0];
        ++bk.key[0];
        CHECK(!rtc_session_set_srtp_keys(a, RTC_SRTP_AES128_CM_SHA1_80, &ak, &bk, &key_info));
        CHECK(!rtc_session_set_srtp_keys(b, RTC_SRTP_AES128_CM_SHA1_80, &bk, &ak, &key_info));
    }
    CHECK(rtc_source_push_frame(source, &frame) == RTC_OK);
    for (int i = 0; i < 20 && answerer.received < 2; ++i)
        CHECK(rtc_context_run_once(context, 20) >= 0);
    CHECK(answerer.received == 2);
    rtc_session_stats_t stats;
    CHECK(rtc_session_get_stats(a, &stats) == RTC_OK && stats.packets_sent > 0);
    CHECK(rtc_session_get_stats(b, &stats) == RTC_OK && stats.packets_sent == 0);
    rtc_session_destroy(a);
    rtc_session_destroy(b);
    rtc_source_unregister(source);
    rtc_context_destroy(context);
    close(silent);
    free(offerer.sdp);
    free(answerer.sdp);
    puts("media frame RTP send path ok");
    return 0;
}
