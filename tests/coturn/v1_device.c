#define _POSIX_C_SOURCE 200809L
#include "rtc/rtc.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define CHECK(x) do { if (!(x)) { fprintf(stderr, "line %d: %s\n", __LINE__, #x); return 1; } } while (0)

struct peer {
    rtc_session_state_t state;
    unsigned keyframes;
};

static void description(rtc_session_t *s, rtc_sdp_type_t type, const char *sdp, void *user)
{
    (void)s; (void)type; (void)user;
    printf("%sEND\n", sdp);
    fflush(stdout);
}

static void on_state(rtc_session_t *s, rtc_session_state_t state, void *user)
{
    (void)s;
    ((struct peer *)user)->state = state;
}

static void on_keyframe(rtc_track_t *track, void *user)
{
    ++((struct peer *)user)->keyframes;
    fprintf(stderr, "keyframe mid=%s\n", rtc_track_get_mid(track));
}

static void logger(const rtc_log_record_t *record, void *user)
{
    (void)user;
    if (record->level <= RTC_LOG_INFO || !strcmp(record->module, "rtcp"))
        fprintf(stderr, "%s %s\n", record->module, record->message);
}

static const uint8_t opus[] = {0xf8, 0xff, 0xfe}; /* Opus 20 ms 静音帧，交给独立解码器。 */
static uint8_t frames[2][65536];

static uint64_t now_ms(void)
{
    struct timespec now;
    clock_gettime(CLOCK_MONOTONIC, &now);
    return (uint64_t)now.tv_sec * 1000 + now.tv_nsec / 1000000;
}

int main(int argc, char **argv)
{
    CHECK(argc == 4 || argc == 5);
    int hevc = argc == 5 && !strcmp(argv[4], "hevc");
    int aac = argc == 5 && !strcmp(argv[4], "aac");
    unsigned selection = (unsigned)strtoul(argv[3], NULL, 10);
    size_t lengths[2];
    for (unsigned i = 0; i < 2; ++i) {
        FILE *file = fopen(argv[1+i], "rb");
        CHECK(file);
        lengths[i] = fread(frames[i], 1, sizeof(frames[i]), file);
        fclose(file);
        CHECK(lengths[i] > 0 && lengths[i] < sizeof(frames[i]));
    }
    struct peer peer = {0};
    rtc_context_t *ctx = rtc_context_create(NULL);
    CHECK(ctx);
    CHECK(!rtc_context_set_log_callback(ctx, RTC_LOG_DEBUG, logger, NULL));
    rtc_session_config_t config = {.role = RTC_ROLE_ANSWERER,
                                    .security_mode = RTC_SECURITY_DTLS_SRTP,
                                    .bundle = 1, .rtcp_mux = 1, .trickle_ice = 1};
    rtc_callbacks_t callbacks = {.on_local_description = description, .on_state_changed = on_state,
                                 .on_need_keyframe = on_keyframe, .user_data = &peer};
    rtc_session_t *session = rtc_session_create(ctx, &config, &callbacks);
    CHECK(session);
    char offer[16384] = "", line[1024];
    while (fgets(line, sizeof(line), stdin) && strcmp(line, "END\n")) {
        CHECK(strlen(offer) + strlen(line) < sizeof(offer));
        strcat(offer, line);
    }
    CHECK(!rtc_session_set_remote_description(session, RTC_SDP_OFFER, offer));
    rtc_source_t *sources[3] = {0};
    const char *ids[] = {"front", "rear", "mic"};
    const char *mids[] = {"1", "2", "0"};
    for (int i = 0; i < 3; ++i) {
        if (!(selection & (1u << i))) continue;
        rtc_source_config_t source = {.source_id = ids[i], .format = {
            .codec = i < 2 ? (hevc ? RTC_CODEC_H265 : RTC_CODEC_H264) :
                            (aac ? RTC_CODEC_AAC : RTC_CODEC_OPUS),
            .media_type = i < 2 ? RTC_MEDIA_VIDEO : RTC_MEDIA_AUDIO,
            .clock_rate = i < 2 ? 90000 : 48000, .channels = 2,
            .fmtp = aac && i == 2 ? "mode=AAC-hbr;config=1190;sizeLength=13;indexLength=3;indexDeltaLength=3" : NULL
        }};
        rtc_track_t *track;
        CHECK(!rtc_source_register(ctx, &source, &sources[i]));
        CHECK(!rtc_session_add_source_for_mid(session, sources[i], mids[i], &track));
        CHECK(!rtc_track_set_msid(track, "device-live", ids[i]));
    }
    CHECK(!rtc_session_create_answer(session));
    for (unsigned i = 0; i < 120 && peer.state != RTC_SESSION_CONNECTED && peer.state != RTC_SESSION_FAILED; ++i)
        CHECK(rtc_context_run_once(ctx, 50) >= 0);
    CHECK(peer.state == RTC_SESSION_CONNECTED);
    CHECK(peer.keyframes == (unsigned)(((selection & 1) != 0) + ((selection & 2) != 0)));
    uint64_t start = now_ms();
    for (unsigned n = 0; n < 120; ++n) {
        for (unsigned i = 0; i < 3; ++i) {
            if (!sources[i]) continue;
            if (i < 2 && n % 2) continue;
            rtc_encoded_frame_t frame = {
                .data = i < 2 ? frames[i] : (aac ? frames[0] : opus),
                .size = i < 2 ? lengths[i] : (aac ? lengths[0] : sizeof(opus)),
                .timestamp_rate = 1000, .timestamp = n * 20u, .flags = RTC_FRAME_KEY};
            CHECK(!rtc_source_push_frame(sources[i], &frame));
        }
        uint64_t deadline = start + (n + 1) * 20;
        for (uint64_t now = now_ms(); now < deadline; now = now_ms())
            CHECK(rtc_context_run_once(ctx, (int)(deadline - now)) >= 0);
    }
    rtc_context_destroy(ctx);
    return 0;
}
