/* 仅用公共 API 驱动发送端。标准输入输出作为测试信令，日志写到 stderr。 */
#define _POSIX_C_SOURCE 200809L
#include "rtc/rtc.h"
#include <time.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void description(rtc_session_t *s, rtc_sdp_type_t type, const char *sdp, void *user)
{
    (void)s; (void)type; (void)user;
    fputs(sdp, stdout);
    puts("END");
    fflush(stdout);
}

struct signal_state {
    rtc_session_state_t current;
    int mapped, audio, video, pli, rtcp_pli;
    rtc_track_t *camera;
};

static void candidate(rtc_session_t *s, const char *mid, int index, const char *value, void *user)
{
    (void)s; (void)mid; (void)index;
    if (!strstr(value, " typ srflx ") && !strstr(value, " typ relay ")) return;
    puts(value);
    fflush(stdout);
    ((struct signal_state *)user)->mapped = 1;
}

static void state(rtc_session_t *s, rtc_session_state_t next, void *user)
{
    (void)s;
    ((struct signal_state *)user)->current = next;
}

/* 独立对端从其 SRTP 发送上下文回送带 CSRC、扩展和填充的确定性样包。 */
static void incoming_rtp(rtc_session_t *s, rtc_media_type_t media, rtc_codec_t codec, uint32_t ssrc,
                         const uint8_t *p, size_t n, void *user)
{
    (void)s;
    struct signal_state *signals = user;
    const uint8_t body[] = {0,0,0,1,0xbe,0xde,0,1,0x10,0x37,0,0,0xfa,0xce,0,2};
    if (n != 28 || p[0] != 0xb1 || p[2] != 0x12 || p[3] != 0x34 ||
        memcmp(p+4, (uint8_t[]){0,0,0,7}, 4) || memcmp(p+12, body, sizeof(body))) return;
    if (p[1] == 0xe0 && media == RTC_MEDIA_VIDEO && codec == RTC_CODEC_H264 && ssrc == 0x01020304)
        ++signals->video;
    if (p[1] == 0xef && media == RTC_MEDIA_AUDIO && codec == RTC_CODEC_OPUS && ssrc == 0x05060708)
        ++signals->audio;
}

static void incoming_rtcp(rtc_session_t *s, const uint8_t *p, size_t n, void *user)
{
    (void)s;
    if (n == 12 && p[0] == 0x81 && p[1] == 206) ++((struct signal_state *)user)->rtcp_pli;
}

static void keyframe(rtc_track_t *t, void *user)
{
    struct signal_state *signals = user;
    if (t == signals->camera) ++signals->pli;
}

static int credential(const char *host, uint16_t port, char *user, size_t user_size,
                      char *password, size_t capacity, uint64_t *expiry, void *data)
{
    (void)host; (void)port; (void)data;
    const char *secret = getenv("COTURN_PASSWORD");
    if (!secret || user_size < sizeof("rtc-test") || strlen(secret) >= capacity) return -1;
    strcpy(user, "rtc-test");
    strcpy(password, secret);
    *expiry = 0;
    return 0;
}

static void diagnostic(const rtc_log_record_t *log, void *user)
{
    (void)user;
    if (!strcmp(log->module, "turn") || !strcmp(log->module, "dtls") || log->level <= RTC_LOG_WARN)
        fprintf(stderr, "device %s: %s\n", log->module, log->message);
}

static uint64_t now_ms(void)
{
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (uint64_t)t.tv_sec * 1000 + t.tv_nsec / 1000000;
}

static int stream(rtc_context_t *ctx, const uint8_t *au, size_t length, const char *host, const char *mode)
{
    int relay = !strcmp(mode, "turn") || !strcmp(mode, "turn-tcp");
    int secure = !strncmp(mode, "dtls", 4);
    if (!strcmp(mode, "dtls-turn-tcp")) relay = 1;
    rtc_ice_tcp_mode_t direct_tcp = RTC_ICE_TCP_DISABLED;
    if (!strcmp(mode, "tcp-active") || !strcmp(mode, "dtls-tcp-active")) direct_tcp = RTC_ICE_TCP_ACTIVE;
    if (!strcmp(mode, "tcp-passive") || !strcmp(mode, "dtls-tcp-passive")) direct_tcp = RTC_ICE_TCP_PASSIVE;
    struct signal_state signals = {.current = RTC_SESSION_NEW};
    rtc_callbacks_t cb = {.on_local_description = description, .on_state_changed = state,
                          .on_local_candidate = candidate, .user_data = &signals};
    if (secure) {
        cb.on_rtp_packet = incoming_rtp;
        cb.on_rtcp_packet = incoming_rtcp;
        cb.on_need_keyframe = keyframe;
    }
    rtc_session_config_t cfg = {.role = RTC_ROLE_OFFERER, .security_mode = secure ? RTC_SECURITY_DTLS_SRTP : RTC_SECURITY_PLAINTEXT,
                                .direct_tcp = direct_tcp, .bundle = 1, .rtcp_mux = 1, .trickle_ice = 1,
                                .ice_policy = relay ? RTC_ICE_POLICY_RELAY : RTC_ICE_POLICY_ALL};
    rtc_source_config_t camera = {.source_id = "camera", .format = {.codec = RTC_CODEC_H264,
        .media_type = RTC_MEDIA_VIDEO, .clock_rate = 90000, .payload_type = 96, .fmtp = "packetization-mode=1;level-asymmetry-allowed=1;profile-level-id=42e01f"}};
    rtc_source_t *source;
    rtc_track_t *track;
    if (host && !direct_tcp) {
        rtc_ice_server_t server = {.type = relay ? RTC_ICE_SERVER_TURN : RTC_ICE_SERVER_STUN, .host = host,
            .transport = (!strcmp(mode, "turn-tcp") || !strcmp(mode, "dtls-turn-tcp")) ? RTC_ICE_TRANSPORT_TCP : RTC_ICE_TRANSPORT_UDP};
        if (rtc_context_set_ice_servers(ctx, &server, 1, relay ? credential : NULL, NULL)) return 1;
    }
    rtc_session_t *s = rtc_session_create(ctx, &cfg, &cb);
    if (secure) {
        rtc_source_config_t mic = {.source_id = "mic", .format = {.media_type = RTC_MEDIA_AUDIO,
            .codec = RTC_CODEC_OPUS, .clock_rate = 48000, .channels = 2, .payload_type = 111}};
        rtc_source_t *audio;
        if (!s || rtc_source_register(ctx, &mic, &audio) || rtc_session_add_source(s, audio, &track)) return 1;
    }
    if (!s || rtc_source_register(ctx, &camera, &source) || rtc_session_add_source(s, source, &track) ||
        rtc_session_create_offer(s)) return 1;
    signals.camera = track;
    /* NAT 用例通过测试信令只交付映射候选，外层用例限制总等待时间。 */
    while (host && !direct_tcp && !signals.mapped && signals.current != RTC_SESSION_FAILED)
        if (rtc_context_run_once(ctx, -1) < 0) return 1;

    char answer[4096] = "", line[1024];
    while (fgets(line, sizeof(line), stdin) && strcmp(line, "END\n")) {
        if (strlen(answer) + strlen(line) >= sizeof(answer)) return 1;
        strcat(answer, line);
    }
    if (!fgets(line, sizeof(line), stdin) || rtc_session_set_remote_description(s, RTC_SDP_ANSWER, answer) ||
        rtc_session_add_remote_candidate(s, "v0", 0, line)) return 1;
    while (signals.current != RTC_SESSION_CONNECTED && signals.current != RTC_SESSION_FAILED)
        if (rtc_context_run_once(ctx, 500) < 0) return 1;
    if (secure && signals.current == RTC_SESSION_CONNECTED) {
        if (signals.pli != 1) return 1;
        signals.pli = 0; /* 此后只统计对端请求。 */
    }
    rtc_encoded_frame_t frame = {.data = au, .size = length, .timestamp_rate = 90000,
                                 .flags = RTC_FRAME_KEY};
    if (signals.current == RTC_SESSION_FAILED) {
        rtc_session_stats_t failed;
        if (rtc_source_push_frame(source, &frame) == RTC_EAGAIN &&
            !rtc_session_get_stats(s, &failed) && !failed.packets_sent)
            fprintf(stderr, "device: failed packets=0\n");
        return 1;
    }
    if (rtc_source_push_frame(source, &frame)) return 1;
    if (secure) {
        /* 解码器收到下一时间戳才释放上一帧。按 25 fps 投入独立 IDR。 */
        for (int i = 0; i < 4; ++i) {
            uint64_t end = now_ms() + 40;
            while (now_ms() < end)
                if (rtc_context_run_once(ctx, 10) < 0) return 1;
            frame.timestamp += 3600;
            if (rtc_source_push_frame(source, &frame)) return 1;
        }
    }
    if (secure) {
        uint64_t deadline = now_ms() + 3000;
        while (now_ms() < deadline && !(signals.video && signals.audio && signals.pli))
            if (rtc_context_run_once(ctx, 50) < 0) return 1;
        fprintf(stderr, "device: callback audio=%d video=%d rtcp_pli=%d keyframe=%d\n",
                signals.audio, signals.video, signals.rtcp_pli, signals.pli);
        if (signals.audio != 1 || signals.video != 1 || signals.rtcp_pli != 1 || signals.pli != 1) return 1;
    }
    if (relay && !secure) {
        /* coturn 将租约限制为四秒。首包后继续驱动事件循环，跨过原始租约再发一帧。 */
        uint64_t end = now_ms() + 5100;
        while (now_ms() < end)
            if (rtc_context_run_once(ctx, 100) < 0) return 1;
        frame.timestamp += 90000;
        if (rtc_source_push_frame(source, &frame)) return 1;
        if (!fgets(line, sizeof(line), stdin) || strcmp(line, "CLOSE\n")) return 1;
    }
    rtc_session_stats_t stats;
    if (rtc_session_get_stats(s, &stats) || stats.packets_sent < 2) return 1;
    if (secure)
        fprintf(stderr, "device: ice_to_dtls_ms=%llu\n",
                (unsigned long long)(stats.dtls_connected_ms - stats.ice_connected_ms));
    fprintf(stderr, "device: packets=%llu first_rtp_ms_since_create=%llu\n",
            (unsigned long long)stats.packets_sent,
            (unsigned long long)(stats.first_rtp_ms - stats.session_create_ms));
    return 0;
}

int main(int argc, char **argv)
{
    if (argc < 2 || argc > 4) return 1;
    FILE *f = fopen(argv[1], "rb");
    if (!f) return 1;
    uint8_t au[65536];
    size_t length = fread(au, 1, sizeof(au), f);
    fclose(f);
    if (!length || length == sizeof(au)) return 1;
    rtc_context_t *ctx = rtc_context_create(NULL);
    if (!ctx) return 1;
    rtc_context_set_log_callback(ctx, RTC_LOG_DEBUG, diagnostic, NULL);
    int result = stream(ctx, au, length, argc >= 3 && strcmp(argv[2], "-") ? argv[2] : NULL, argc == 4 ? argv[3] : "");
    rtc_context_destroy(ctx);
    return result;
}
