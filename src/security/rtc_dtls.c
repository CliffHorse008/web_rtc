#include "security/rtc_dtls.h"
#include "security/rtc_identity.h"
#include "security/rtc_srtp.h"
#include "ice/rtc_ice.h"

#include <errno.h>
#include <mbedtls/constant_time.h>
#include <mbedtls/platform_util.h>
#include <mbedtls/sha256.h>
#include <mbedtls/ssl.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/timerfd.h>
#include <unistd.h>

struct rtc_dtls {
    mbedtls_ssl_context ssl;
    mbedtls_ssl_config config;
    struct rtc_srtp_keys tx;
    struct rtc_srtp_rx rtcp_rx, rtp_rx;
    uint8_t material[60];
    int exported;
    int timer, ready;
    uint64_t deadline, intermediate, final;
    const uint8_t *input;
    size_t input_len;
};

static int send_record(void *user, const unsigned char *buf, size_t len)
{
    rtc_session_t *s = user;
    ssize_t n = rtc_ice_send(s, (const struct sockaddr_in *)&s->remote_address, buf, len, s->relay_check);
    if (n < 0 && (errno == EAGAIN || errno == EINTR)) return MBEDTLS_ERR_SSL_WANT_WRITE;
    return n == (ssize_t)len ? (int)n : MBEDTLS_ERR_SSL_INTERNAL_ERROR;
}

static int read_record(void *user, unsigned char *buf, size_t len)
{
    struct rtc_dtls *d = ((rtc_session_t *)user)->dtls;
    size_t n = d->input_len;
    if (!n) return MBEDTLS_ERR_SSL_WANT_READ;
    d->input_len = 0;
    if (n > len) return MBEDTLS_ERR_SSL_BUFFER_TOO_SMALL;
    memcpy(buf, d->input, n);
    return (int)n;
}

static void set_timer(void *user, uint32_t intermediate, uint32_t final)
{
    struct rtc_dtls *d = user;
    uint64_t now = rtc_now_ms();
    d->intermediate = now + intermediate;
    d->final = final ? now + final : 0;
}

static int get_timer(void *user)
{
    struct rtc_dtls *d = user;
    if (!d->final) return -1;
    uint64_t now = rtc_now_ms();
    if (now >= d->final) return 2;
    return now >= d->intermediate;
}

void rtc_dtls_close(rtc_session_t *s)
{
    struct rtc_dtls *d = s->dtls;
    if (!d) return;
    if (d->timer >= 0) close(d->timer);
    rtc_srtp_keys_free(&d->tx);
    rtc_srtp_keys_free(&d->rtcp_rx.keys);
    rtc_srtp_keys_free(&d->rtp_rx.keys);
    mbedtls_ssl_free(&d->ssl);
    mbedtls_ssl_config_free(&d->config);
    mbedtls_platform_zeroize(d, sizeof(*d));
    free(d);
    s->dtls = NULL;
}

static void fail(rtc_session_t *s, const char *reason, int rc)
{
    RTC_SESSION_LOG(s, RTC_LOG_ERROR, "dtls", "%s rc=%d", reason, rc);
    rtc_dtls_close(s);
    rtc_session_transition(s, RTC_SESSION_FAILED, reason);
}

/* RFC 5705/5764：握手派生时暂存 exporter 输出，双方 Finished 和指纹验证后才启用。 */
static void export_keys(void *user, mbedtls_ssl_key_export_type type, const unsigned char *secret,
                        size_t length, const unsigned char client[32], const unsigned char server[32],
                        mbedtls_tls_prf_types prf)
{
    struct rtc_dtls *d = user;
    uint8_t random[64];
    if (type != MBEDTLS_SSL_KEY_EXPORT_TLS12_MASTER_SECRET) return;
    memcpy(random, client, 32);
    memcpy(random + 32, server, 32);
    d->exported = !mbedtls_ssl_tls_prf(prf, secret, length, "EXTRACTOR-dtls_srtp", random,
                                       sizeof(random), d->material, sizeof(d->material));
}

static int activate_keys(rtc_session_t *s)
{
    struct rtc_dtls *d = s->dtls;
    const mbedtls_x509_crt *peer = mbedtls_ssl_get_peer_cert(&d->ssl);
    uint8_t digest[32];
    /* WebRTC 的信任锚来自信令中的指纹。握手必须证明持有匹配叶证书的私钥。 */
    if (!peer || mbedtls_sha256(peer->raw.p, peer->raw.len, digest, 0) ||
        mbedtls_ct_memcmp(digest, s->remote_fingerprint, sizeof(digest))) return RTC_ESECURITY;
    mbedtls_dtls_srtp_info info;
    mbedtls_ssl_get_dtls_srtp_negotiation_result(&d->ssl, &info);
    if (info.MBEDTLS_PRIVATE(chosen_dtls_srtp_profile) != MBEDTLS_TLS_SRTP_AES128_CM_HMAC_SHA1_80 ||
        info.MBEDTLS_PRIVATE(mki_len)) return RTC_EUNSUPPORTED;
    if (!d->exported) return RTC_ESECURITY;
    /* RFC 5764：client_key, server_key, client_salt, server_salt。 */
    int rc = rtc_srtp_tx_init(&d->tx, d->material + (s->dtls_client ? 0 : 16),
                             d->material + (s->dtls_client ? 32 : 46));
    if (!rc) rc = rtc_srtcp_rx_init(&d->rtcp_rx, d->material + (s->dtls_client ? 16 : 0),
                                    d->material + (s->dtls_client ? 46 : 32));
    if (!rc && s->callbacks.on_rtp_packet)
        rc = rtc_srtp_rx_init(&d->rtp_rx, d->material + (s->dtls_client ? 16 : 0),
                              d->material + (s->dtls_client ? 46 : 32));
    mbedtls_platform_zeroize(d->material, sizeof(d->material));
    for (rtc_track_t *track = s->tracks; track; track = track->next)
        track->srtp_index = track->rtp.sequence;
    return rc;
}

static void advance(rtc_session_t *s)
{
    struct rtc_dtls *d = s->dtls;
    uint64_t now = rtc_now_ms();
    if (now >= d->deadline) { fail(s, "DTLS 握手超时", RTC_ETIMEOUT); return; }
    int rc = mbedtls_ssl_handshake(&d->ssl);
    d->input = NULL;
    d->input_len = 0;
    if (rc == MBEDTLS_ERR_SSL_WANT_READ || rc == MBEDTLS_ERR_SSL_WANT_WRITE) {
        uint64_t when = d->deadline;
        if (d->final && d->final < when) when = d->final;
        if (rc == MBEDTLS_ERR_SSL_WANT_WRITE && now + 10 < when) when = now + 10;
        struct itimerspec t = {.it_value = {.tv_sec = when / 1000, .tv_nsec = when % 1000 * 1000000}};
        if (timerfd_settime(d->timer, TFD_TIMER_ABSTIME, &t, NULL)) fail(s, "DTLS 定时失败", errno);
        return;
    }
    if (rc) { fail(s, "DTLS 握手失败", rc); return; }
    rc = activate_keys(s);
    if (rc) { fail(s, "DTLS 指纹或 SRTP 密钥校验失败", rc); return; }
    close(d->timer);
    d->timer = -1;
    d->ready = 1;
    s->stats.dtls_connected_ms = rtc_now_ms();
    RTC_SESSION_LOG(s, RTC_LOG_INFO, "dtls", "证书指纹匹配，SRTP_AES128_CM_SHA1_80 已就绪");
    rtc_ice_media_ready(s);
}

void rtc_dtls_start(rtc_session_t *s)
{
    static const mbedtls_ssl_srtp_profile profiles[] = {MBEDTLS_TLS_SRTP_AES128_CM_HMAC_SHA1_80,
                                                       MBEDTLS_TLS_SRTP_UNSET};
    rtc_dtls_close(s);
    s->stats.dtls_connected_ms = 0;
    struct rtc_dtls *d = calloc(1, sizeof(*d));
    if (!d) { fail(s, "无法分配握手上下文", RTC_ENOMEM); return; }
    s->dtls = d;
    d->timer = timerfd_create(CLOCK_MONOTONIC, TFD_NONBLOCK | TFD_CLOEXEC);
    struct epoll_event event = {.events = EPOLLIN, .data.u64 = rtc_event_tag(s->id, RTC_EVENT_DTLS)};
    if (d->timer < 0 || epoll_ctl(s->context->epoll_fd, EPOLL_CTL_ADD, d->timer, &event)) {
        fail(s, "无法创建握手计时器", errno);
        return;
    }
    mbedtls_ssl_init(&d->ssl);
    mbedtls_ssl_config_init(&d->config);
    struct rtc_identity *id = s->context->identity;
    if (!id) { fail(s, "缺少本地 DTLS 身份", RTC_ESECURITY); return; }
    int rc = mbedtls_ssl_config_defaults(&d->config, s->dtls_client ? MBEDTLS_SSL_IS_CLIENT : MBEDTLS_SSL_IS_SERVER,
                                          MBEDTLS_SSL_TRANSPORT_DATAGRAM, MBEDTLS_SSL_PRESET_DEFAULT);
    if (!rc) rc = mbedtls_ssl_conf_own_cert(&d->config, &id->cert, &id->key);
    if (!rc) rc = mbedtls_ssl_conf_dtls_srtp_protection_profiles(&d->config, profiles);
    mbedtls_ssl_conf_rng(&d->config, rtc_crypto_random, NULL);
    /* 请求对端证书并在激活媒体前按 SDP 指纹认证，支持双方自签证书。 */
    mbedtls_ssl_conf_authmode(&d->config, MBEDTLS_SSL_VERIFY_OPTIONAL);
    mbedtls_ssl_conf_handshake_timeout(&d->config, 250, 2000);
    if (!rc) rc = mbedtls_ssl_setup(&d->ssl, &d->config);
    if (rc) { fail(s, "DTLS 配置失败", rc); return; }
    mbedtls_ssl_set_export_keys_cb(&d->ssl, export_keys, d);
    mbedtls_ssl_set_mtu(&d->ssl, 1200);
    mbedtls_ssl_set_bio(&d->ssl, s, send_record, read_record, NULL);
    mbedtls_ssl_set_timer_cb(&d->ssl, d, set_timer, get_timer);
    d->deadline = rtc_now_ms() + (s->config.dtls_timeout_ms ? s->config.dtls_timeout_ms : 10000);
    RTC_SESSION_LOG(s, RTC_LOG_DEBUG, "dtls", "开始 DTLS 1.2 role=%s", s->dtls_client ? "client" : "server");
    /* 经 epoll 启动首个 flight。状态回调可关闭会话并取消计时器。 */
    struct itimerspec start = {.it_value = {.tv_nsec = 1}};
    if (timerfd_settime(d->timer, 0, &start, NULL)) { fail(s, "启动 DTLS 定时失败", errno); return; }
    rtc_session_transition(s, RTC_SESSION_DTLS, "ICE 提名完成，开始握手");
}

void rtc_dtls_tick(rtc_session_t *s)
{
    uint64_t ticks;
    if (s->dtls && s->dtls->timer >= 0 &&
        read(s->dtls->timer, &ticks, sizeof(ticks)) == sizeof(ticks)) advance(s);
}

void rtc_dtls_receive(rtc_session_t *s, const struct sockaddr_in *peer, int relay, const uint8_t *data, size_t size)
{
    struct rtc_dtls *d = s->dtls;
    const struct sockaddr_in *expected = (const struct sockaddr_in *)&s->remote_address;
    if (!d || relay != s->relay_check || expected->sin_port != peer->sin_port ||
        expected->sin_addr.s_addr != peer->sin_addr.s_addr) return;
    d->input = data;
    d->input_len = size;
    if (!d->ready) { advance(s); return; }
    /* 允许 DTLS 栈回应末次 flight 重传或关闭通知。媒体始终走 SRTP。 */
    uint8_t discard[64];
    int rc = mbedtls_ssl_read(&d->ssl, discard, sizeof(discard));
    d->input = NULL;
    d->input_len = 0;
    if (rc == MBEDTLS_ERR_SSL_PEER_CLOSE_NOTIFY) fail(s, "对端关闭 DTLS", rc);
}

int rtc_dtls_protect(rtc_session_t *s, uint64_t index, uint8_t *packet, size_t len)
{
    if (!s->dtls || !s->dtls->ready) return RTC_ESTATE;
    return rtc_srtp_seal(&s->dtls->tx, index, packet, len) ? RTC_ESECURITY : RTC_OK;
}

int rtc_dtls_open_rtcp(rtc_session_t *s, uint8_t *packet, size_t *len)
{
    if (!s->dtls || !s->dtls->ready) return RTC_ESTATE;
    return rtc_srtcp_open(&s->dtls->rtcp_rx, packet, len) ? RTC_ESECURITY : RTC_OK;
}

int rtc_dtls_open_rtp(rtc_session_t *s, uint8_t *packet, size_t header, size_t *len)
{
    if (!s->dtls || !s->dtls->ready) return RTC_ESTATE;
    return rtc_srtp_open(&s->dtls->rtp_rx, packet, header, len) ? RTC_ESECURITY : RTC_OK;
}
