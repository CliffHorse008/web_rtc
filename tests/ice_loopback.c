#define _POSIX_C_SOURCE 200809L
#include "rtc/rtc.h"
#include "core/rtc_internal.h"
#include "stun/rtc_stun.h"

#include <arpa/inet.h>
#include <dirent.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

/* 始终执行检查，使 Release 构建也能验证回调和真实 UDP 往返。 */
#define CHECK(expr) do { if (!(expr)) { \
    fprintf(stderr, "line %d: %s\n", __LINE__, #expr); exit(1); \
} } while (0)

struct peer {
    char *sdp;
    char candidate[256];
    rtc_session_state_t state;
};

struct log_capture {
    unsigned count;
    unsigned debug;
    unsigned warn;
    unsigned connected;
    uint64_t first_session;
    int multiple_sessions;
    rtc_log_level_t limit;
};

static void on_log(const rtc_log_record_t *record, void *user)
{
    struct log_capture *log = user;
    CHECK(record->level <= log->limit);
    CHECK(record->module && record->message);
    CHECK(!strstr(record->message, "ice-pwd:"));
    ++log->count;
    if (record->level == RTC_LOG_DEBUG) ++log->debug;
    if (record->level == RTC_LOG_WARN) ++log->warn;
    if (!strcmp(record->module, "session") && strstr(record->message, " -> CONNECTED"))
        ++log->connected;
    if (record->session_id) {
        if (!log->first_session) log->first_session = record->session_id;
        if (record->session_id != log->first_session) log->multiple_sessions = 1;
    }
}

static void on_description(rtc_session_t *session, rtc_sdp_type_t type,
                           const char *sdp, void *user)
{
    struct peer *peer = user;
    (void)session;
    (void)type;
    free(peer->sdp);
    peer->sdp = strdup(sdp);
    CHECK(peer->sdp);
}

static void on_candidate(rtc_session_t *session, const char *mid, int index,
                         const char *candidate, void *user)
{
    struct peer *peer = user;
    (void)session;
    CHECK(strcmp(mid, "v0") == 0 && index == 0);
    snprintf(peer->candidate, sizeof(peer->candidate), "%s", candidate);
}

static void on_state(rtc_session_t *session, rtc_session_state_t state, void *user)
{
    (void)session;
    ((struct peer *)user)->state = state;
}

static void on_rtp(rtc_session_t *s, rtc_media_type_t media, rtc_codec_t codec, uint32_t ssrc,
                   const uint8_t *packet, size_t size, void *user)
{
    (void)s; (void)media; (void)codec; (void)ssrc; (void)packet; (void)size; (void)user;
}

static int run(int argc, char **argv)
{
    int consent = argc == 2 && !strcmp(argv[1], "consent");
    int slow = argc == 2 && !strcmp(argv[1], "slow");
    int tcp = argc >= 2 && !consent;
    rtc_context_t *context = rtc_context_create(NULL);
    struct peer caller = {0}, callee = {0};
    rtc_callbacks_t callbacks = {.on_local_description = on_description,
        .on_local_candidate = on_candidate, .on_state_changed = on_state, .user_data = &caller};
    rtc_source_config_t camera = {.source_id = "cam", .format = {
        .media_type = RTC_MEDIA_VIDEO, .codec = RTC_CODEC_H264, .clock_rate = 90000}};
    rtc_session_config_t config = {.role = RTC_ROLE_OFFERER, .security_mode = RTC_SECURITY_PLAINTEXT,
        .ice_timeout_ms = 1200, .trickle_ice = 1, .rtcp_mux = 1, .bundle = 1};
    if (tcp)
        config.direct_tcp = !strcmp(argv[1], "active") ? RTC_ICE_TCP_ACTIVE : RTC_ICE_TCP_PASSIVE;
    if (argc == 3 && !strcmp(argv[2], "dtls")) config.security_mode = RTC_SECURITY_DTLS_SRTP;
    struct log_capture all = {.limit = RTC_LOG_DEBUG}, warnings = {.limit = RTC_LOG_WARN};
    rtc_source_t *source;
    rtc_track_t *track;

    CHECK(context && rtc_context_set_log_callback(context, all.limit, on_log, &all) == RTC_OK);
    CHECK(rtc_source_register(context, &camera, &source) == RTC_OK);
    rtc_session_t *a = rtc_session_create(context, &config, &callbacks);
    CHECK(a && rtc_session_add_source(a, source, &track) == RTC_OK);
    CHECK(rtc_session_create_offer(a) == RTC_OK && caller.sdp);

    config.role = RTC_ROLE_ANSWERER;
    if (tcp)
        config.direct_tcp = config.direct_tcp == RTC_ICE_TCP_ACTIVE ? RTC_ICE_TCP_PASSIVE : RTC_ICE_TCP_ACTIVE;
    callbacks.user_data = &callee;
    callbacks.on_rtp_packet = on_rtp;
    rtc_session_t *b = rtc_session_create(context, &config, &callbacks);
    CHECK(b && rtc_session_add_source(b, source, &track) == RTC_OK);
    int silent = -1;
    if (consent) {
        /* 优先检查绑定但从不应答的端口，再回退正常候选。 */
        silent = socket(AF_INET, SOCK_DGRAM, 0);
        struct sockaddr_in addr = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
        socklen_t size = sizeof(addr);
        CHECK(silent >= 0 && !bind(silent, (struct sockaddr *)&addr, sizeof(addr)));
        CHECK(!getsockname(silent, (struct sockaddr *)&addr, &size));
        char dead[128];
        snprintf(dead, sizeof(dead), "dead 1 UDP 2130706432 127.0.0.1 %u typ host", ntohs(addr.sin_port));
        CHECK(!rtc_session_add_remote_candidate(a, "v0", 0, dead));
        b->ice_controlling = 1; /* 双 controlling 由 STUN tie-breaker/487 收敛。 */
    }
    /* 常规路径先传 Trickle。consent 场景让 B 仅通过认证检查发现远端地址。 */
    if (consent) {
        char *line = strstr(caller.sdp, "a=candidate:");
        CHECK(line);
        *line = 'x';
    } else {
        CHECK(rtc_session_add_remote_candidate(b, "v0", 0, caller.candidate) == RTC_OK);
    }
    CHECK(rtc_session_set_remote_description(b, RTC_SDP_OFFER, caller.sdp) == RTC_OK);
    CHECK(rtc_session_create_answer(b) == RTC_OK && callee.sdp);
    if (config.security_mode == RTC_SECURITY_DTLS_SRTP) {
        char *bad = strdup(callee.sdp);
        CHECK(bad);
        char *pin = strstr(bad, "a=fingerprint:sha-256 ");
        CHECK(pin);
        pin[0] = 'x';
        CHECK(rtc_session_set_remote_description(a, RTC_SDP_ANSWER, bad) == RTC_ESECURITY);
        free(bad);
    }
    CHECK(rtc_session_set_remote_description(a, RTC_SDP_ANSWER, callee.sdp) == RTC_OK);
    CHECK(rtc_session_add_remote_candidate(a, "v0", 0, callee.candidate) == RTC_OK);
    for (int i = 0; i < 100; ++i) {
        if (caller.state == RTC_SESSION_CONNECTED && callee.state == RTC_SESSION_CONNECTED) break;
        CHECK(rtc_context_run_once(context, 50) >= 0);
    }
    CHECK(caller.state == RTC_SESSION_CONNECTED && callee.state == RTC_SESSION_CONNECTED);
    CHECK(rtc_session_set_remote_description(a, RTC_SDP_ANSWER, callee.sdp) == RTC_OK);
    CHECK(caller.state == RTC_SESSION_CONNECTED);
    CHECK(all.connected == 2 && all.debug > 0 && all.multiple_sessions);

    if (slow) {
        /* 停止驱动接收端，直到内核和库的 TCP 发送队列产生背压，再恢复读端。 */
        uint8_t video[12288];
        memset(video, 0x88, sizeof(video));
        video[0] = 0x65;
        rtc_encoded_frame_t frame = {.data = video, .size = sizeof(video), .timestamp_rate = 90000,
                                      .flags = RTC_FRAME_KEY};
        int rc = RTC_OK;
        for (unsigned i = 0; i < 2000 && rc == RTC_OK; ++i) {
            frame.timestamp += 3600;
            rc = rtc_source_push_frame(source, &frame);
        }
        CHECK(rc == RTC_EAGAIN && caller.state == RTC_SESSION_CONNECTED);
        for (unsigned i = 0; i < 5000 && rc == RTC_EAGAIN; ++i) {
            CHECK(rtc_context_run_once(context, 5) >= 0);
            frame.timestamp += 3600;
            rc = rtc_source_push_frame(source, &frame);
        }
        CHECK(rc == RTC_OK && caller.state == RTC_SESSION_CONNECTED);
    }

    if (consent) {
        uint8_t packet[640];
        CHECK(recv(silent, packet, sizeof(packet), MSG_DONTWAIT) > 0);
        close(silent);
        CHECK(a->ice_controlling != b->ice_controlling);
        CHECK(b->candidate_count > 0);
        uint64_t prior = a->consent_received_ms;
        a->consent_next_ms = 0;
        for (int i = 0; i < 30 && a->consent_received_ms == prior; ++i)
            CHECK(rtc_context_run_once(context, 50) >= 0);
        CHECK(a->consent_received_ms > prior);
        rtc_session_destroy(b);
        /* 不缩短生产超时，只把上次认证时间推进到接近过期。 */
        a->consent_received_ms = rtc_now_ms() - 30000;
        for (int i = 0; i < 30 && caller.state != RTC_SESSION_FAILED; ++i)
            CHECK(rtc_context_run_once(context, 50) >= 0);
        CHECK(caller.state == RTC_SESSION_FAILED && a->ice_fd == -1 && a->check_timer_fd == -1);
        rtc_context_destroy(context);
        free(caller.sdp);
        free(callee.sdp);
        return 0;
    }

    if (tcp) {
        rtc_session_destroy(b);
        for (int i = 0; i < 20 && caller.state != RTC_SESSION_FAILED; ++i)
            CHECK(rtc_context_run_once(context, 50) >= 0);
        CHECK(caller.state == RTC_SESSION_FAILED);
        rtc_context_destroy(context);
        free(caller.sdp);
        free(callee.sdp);
        return 0;
    }

    /* 替换日志接收器，用一个只接收、从不应答的本地端口验证退避和超时。 */
    unsigned previous = all.count;
    CHECK(rtc_context_set_log_callback(context, warnings.limit, on_log, &warnings) == RTC_OK);
    CHECK(rtc_context_set_log_callback(context, (rtc_log_level_t)99, NULL, NULL) == RTC_EINVAL);
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in addr = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    socklen_t size = sizeof(addr);
    CHECK(fd >= 0 && bind(fd, (struct sockaddr *)&addr, size) == 0);
    CHECK(getsockname(fd, (struct sockaddr *)&addr, &size) == 0);
    char candidate[100];
    snprintf(candidate, sizeof(candidate), "1 1 UDP 1 127.0.0.1 %u typ host", ntohs(addr.sin_port));
    /* Trickle 不能覆盖已提名的路径。开始新 ICE 代次后再测试无应答候选。 */
    CHECK(rtc_session_add_remote_candidate(a, "v0", 0, candidate) == RTC_OK);
    CHECK(caller.state == RTC_SESSION_CONNECTED);
    CHECK(rtc_session_restart_ice(a) == RTC_OK && rtc_session_create_offer(a) == RTC_OK);
    /* 只测试下方静默端点，临时略去 SDP 内嵌的真实对端候选。 */
    char *inline_candidate = strstr(callee.sdp, "a=candidate:");
    CHECK(inline_candidate);
    *inline_candidate = 'x';
    CHECK(rtc_session_set_remote_description(a, RTC_SDP_ANSWER, callee.sdp) == RTC_OK);
    CHECK(rtc_session_add_remote_candidate(a, "v0", 0, candidate) == RTC_OK);
    uint8_t original[640], retry[640], response[128];
    struct sockaddr_in sender;
    socklen_t sender_size = sizeof(sender);
    ssize_t bytes = recvfrom(fd, original, sizeof(original), MSG_DONTWAIT,
                             (struct sockaddr *)&sender, &sender_size);
    rtc_stun_message_t request;
    CHECK(bytes > 20 && rtc_stun_parse_message(original, (size_t)bytes, &request) == 0);
    CHECK(request.has_priority && request.role_attribute == RTC_STUN_CONTROLLING && !request.nominated);
    size_t length;
    CHECK(rtc_stun_build_binding_success(&request, (struct sockaddr *)&sender, sender_size,
                                         response, sizeof(response), &length) == 0);
    CHECK(rtc_stun_sign(response, sizeof(response), &length, "wrong-password") == 0);
    CHECK(sendto(fd, response, length, 0, (struct sockaddr *)&sender, sender_size) == (ssize_t)length);
    CHECK(rtc_context_run_once(context, 100) > 0 && caller.state == RTC_SESSION_CHECKING);
    for (int i = 0; i < 40 && caller.state != RTC_SESSION_FAILED; ++i)
        CHECK(rtc_context_run_once(context, 50) >= 0);
    rtc_session_stats_t stats;
    CHECK(rtc_session_get_stats(a, &stats) == RTC_OK && stats.retransmissions >= 1);
    CHECK(caller.state == RTC_SESSION_FAILED && warnings.warn && all.count == previous);
    CHECK(recv(fd, retry, sizeof(retry), MSG_DONTWAIT) == bytes);
    CHECK(!memcmp(original, retry, (size_t)bytes));
    close(fd);

    CHECK(rtc_context_set_log_callback(context, RTC_LOG_DEBUG, NULL, NULL) == RTC_OK);
    previous = warnings.count;
    CHECK(rtc_session_set_remote_description(a, RTC_SDP_ANSWER, "invalid") == RTC_EPROTO);
    CHECK(warnings.count == previous);
    rtc_context_destroy(context);
    free(caller.sdp);
    free(callee.sdp);
    puts("Host 往返、重传超时、日志分级/替换/注销验证通过");
    return 0;
}

int main(int argc, char **argv)
{
    if (argc != 4 || strcmp(argv[3], "repeat")) return run(argc, argv);
    DIR *dir = opendir("/proc/self/fd");
    CHECK(dir);
    size_t before = 0;
    while (readdir(dir)) ++before;
    for (int i = 0; i < 30; ++i) CHECK(!run(3, argv));
    rewinddir(dir);
    size_t after = 0;
    while (readdir(dir)) ++after;
    closedir(dir);
    CHECK(before == after);
    puts("30 轮 TCP/DTLS 建连与挂断，进程 fd 数一致");
    return 0;
}
