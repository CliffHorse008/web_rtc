#include "rtc/rtc.h"
#include "stun/rtc_stun.h"

#include <arpa/inet.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define CHECK(x) do { if (!(x)) { fprintf(stderr, "line %d: %s\n", __LINE__, #x); exit(1); } } while (0)

struct capture {
    char candidate[256];
    unsigned count;
    unsigned host_port;
};

static void candidate(rtc_session_t *s, const char *mid, int index, const char *line, void *user)
{
    struct capture *capture = user;
    (void)s;
    CHECK(index == 0 && !strcmp(mid, "v0"));
    if (strstr(line, " typ host")) {
        CHECK(sscanf(line, "%*s 1 UDP %*u %*s %u", &capture->host_port) == 1);
    } else {
        CHECK(strstr(line, " typ srflx ") && strlen(line) < sizeof(capture->candidate));
        strcpy(capture->candidate, line);
        ++capture->count;
    }
}

static int listener(rtc_ice_server_t *server)
{
    struct sockaddr_in a = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    socklen_t len = sizeof(a);
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    CHECK(fd >= 0 && bind(fd, (struct sockaddr *)&a, len) == 0);
    CHECK(getsockname(fd, (struct sockaddr *)&a, &len) == 0);
    *server = (rtc_ice_server_t){.host = "127.0.0.1", .port = ntohs(a.sin_port)};
    return fd;
}

static rtc_stun_message_t request(int fd, struct sockaddr_in *device)
{
    uint8_t buf[64];
    socklen_t len = sizeof(*device);
    rtc_stun_message_t message;
    ssize_t n = recvfrom(fd, buf, sizeof(buf), MSG_DONTWAIT, (struct sockaddr *)device, &len);
    CHECK(n == RTC_STUN_HEADER_SIZE && !rtc_stun_parse_message(buf, (size_t)n, &message));
    CHECK(message.type == RTC_STUN_BINDING_REQUEST);
    return message;
}

static void reply(int fd, const struct sockaddr_in *device, const uint8_t *packet, size_t length)
{
    CHECK(sendto(fd, packet, length, 0, (const struct sockaddr *)device, sizeof(*device)) == (ssize_t)length);
}

int main(void)
{
    struct capture capture = {0};
    rtc_callbacks_t callbacks = {.on_local_candidate = candidate, .user_data = &capture};
    rtc_session_config_t cfg = {.role = RTC_ROLE_OFFERER, .trickle_ice = 1, .ice_timeout_ms = 5000};
    rtc_source_config_t camera = {.source_id = "cam", .format = {
        .media_type = RTC_MEDIA_VIDEO, .codec = RTC_CODEC_H264, .clock_rate = 90000}};
    rtc_source_t *source;
    rtc_track_t *track;
    rtc_ice_server_t servers[3];
    int first = listener(&servers[0]), second = listener(&servers[1]);
    servers[2] = servers[0];
    rtc_context_t *ctx = rtc_context_create(NULL);
    CHECK(ctx && !rtc_context_set_ice_servers(ctx, servers, 3, NULL, NULL));
    rtc_session_t *s = rtc_session_create(ctx, &cfg, &callbacks);
    CHECK(s && !rtc_source_register(ctx, &camera, &source));
    CHECK(!rtc_session_add_source(s, source, &track) && !rtc_session_create_offer(s));

    struct sockaddr_in device, other;
    rtc_stun_message_t a = request(first, &device), b = request(second, &other);
    CHECK(ntohs(device.sin_port) == capture.host_port && other.sin_port == device.sin_port);
    CHECK(memcmp(a.transaction_id, b.transaction_id, 12));
    uint8_t packet[128];
    CHECK(recv(first, packet, sizeof(packet), MSG_DONTWAIT) < 0);
    /* 更新配置不会改变在途事务。两个服务共享一个 ICE socket，分别重传。 */
    CHECK(!rtc_context_set_ice_servers(ctx, servers, 1, NULL, NULL));
    CHECK(rtc_context_run_once(ctx, 2000) > 0);
    rtc_stun_message_t retry = request(first, &other);
    CHECK(!memcmp(a.transaction_id, retry.transaction_id, 12));
    retry = request(second, &other);
    CHECK(!memcmp(b.transaction_id, retry.transaction_id, 12));

    struct sockaddr_in mapped = {.sin_family = AF_INET, .sin_port = htons(45000)};
    CHECK(inet_pton(AF_INET, "198.51.100.2", &mapped.sin_addr) == 1);
    size_t length;
    CHECK(!rtc_stun_build_binding_success(&a, (struct sockaddr *)&mapped, sizeof(mapped),
                                          packet, sizeof(packet), &length));
    reply(second, &device, packet, length); /* 正确 ID，错误来源。 */
    CHECK(rtc_context_run_once(ctx, 500) > 0 && !capture.count);
    packet[8] ^= 1;
    reply(first, &device, packet, length); /* 正确来源，错误 ID。 */
    CHECK(rtc_context_run_once(ctx, 500) > 0 && !capture.count);
    packet[8] ^= 1;
    size_t original = length;
    CHECK(!rtc_stun_sign(packet, sizeof(packet), &length, "test"));
    packet[length - 1] ^= 1;
    reply(first, &device, packet, length);
    CHECK(rtc_context_run_once(ctx, 500) > 0 && !capture.count);
    packet[length - 1] ^= 1;
    reply(first, &device, packet, length);
    CHECK(rtc_context_run_once(ctx, 500) > 0 && capture.count == 1);
    char expected[128];
    snprintf(expected, sizeof(expected), "198.51.100.2 45000 typ srflx raddr 127.0.0.1 rport %u",
             capture.host_port);
    CHECK(strstr(capture.candidate, expected));
    CHECK(!rtc_stun_build_binding_success(&b, (struct sockaddr *)&mapped, sizeof(mapped),
                                          packet, sizeof(packet), &length) && length == original);
    reply(second, &device, packet, length); /* 第二个服务返回相同映射，只公告一次。 */
    CHECK(rtc_context_run_once(ctx, 500) > 0 && capture.count == 1);

    CHECK(!rtc_session_restart_ice(s));
    rtc_stun_message_t fresh = request(first, &device);
    CHECK(memcmp(fresh.transaction_id, a.transaction_id, 12));
    reply(first, &device, packet, length); /* 将旧代次响应投给新 socket。 */
    CHECK(rtc_context_run_once(ctx, 500) > 0 && capture.count == 1);
    CHECK(!rtc_stun_build_binding_success(&fresh, (struct sockaddr *)&device, sizeof(device),
                                          packet, sizeof(packet), &length));
    reply(first, &device, packet, length); /* 未发生映射，保留 Host。 */
    CHECK(rtc_context_run_once(ctx, 500) > 0 && capture.count == 1);

    CHECK(!rtc_session_restart_ice(s));
    fresh = request(first, &device);
    CHECK(!rtc_stun_build_binding_success(&fresh, (struct sockaddr *)&mapped, sizeof(mapped),
                                          packet, sizeof(packet), &length));
    reply(first, &device, packet, length);
    rtc_session_destroy(s); /* 数据已入队，挂断后不再触发候选回调。 */
    CHECK(rtc_context_run_once(ctx, 0) == 0 && capture.count == 1);
    rtc_context_destroy(ctx);
    close(first);
    close(second);
    return 0;
}
