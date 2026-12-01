#include "security/rtc_media_keys.h"
#include "security/rtc_srtp.h"
#include "ice/rtc_ice.h"
#include <mbedtls/constant_time.h>
#include <mbedtls/platform_util.h>
#include <mbedtls/sha256.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

struct rtc_media_keys {
    struct rtc_srtp_keys rtp_tx, rtcp_tx;
    struct rtc_srtp_rx rtp_rx, rtcp_rx;
    uint64_t expiration;
    uint8_t tx_hash[32], rx_hash[32];
    int rx_rtp, rx_rtcp;
};

static uint64_t wall_ms(void)
{
    struct timespec now;
    if (clock_gettime(CLOCK_REALTIME, &now)) return 0;
    return (uint64_t)now.tv_sec * 1000 + now.tv_nsec / 1000000;
}

static void free_keys(struct rtc_media_keys *keys)
{
    if (!keys) return;
    rtc_srtp_keys_free(&keys->rtp_tx);
    rtc_srtp_keys_free(&keys->rtcp_tx);
    rtc_srtp_keys_free(&keys->rtp_rx.keys);
    rtc_srtp_keys_free(&keys->rtcp_rx.keys);
    mbedtls_platform_zeroize(keys, sizeof(*keys));
    free(keys);
}

void rtc_media_keys_close(rtc_session_t *s)
{
    free_keys(s->media_keys);
    s->media_keys = NULL;
}

int rtc_media_keys_ready(const rtc_session_t *s)
{
    return s->media_keys && (!s->media_keys->expiration || wall_ms() < s->media_keys->expiration);
}

static int hash_key(const rtc_srtp_master_t *master, uint8_t digest[32])
{
    uint8_t material[30];
    memcpy(material, master->key, 16);
    memcpy(material + 16, master->salt, 14);
    int rc = mbedtls_sha256(material, sizeof(material), digest, 0);
    mbedtls_platform_zeroize(material, sizeof(material));
    return rc;
}

int rtc_media_keys_install(rtc_session_t *s, const rtc_srtp_master_t *tx,
                           const rtc_srtp_master_t *rx, uint64_t expiration)
{
    struct rtc_media_keys *keys = calloc(1, sizeof(*keys));
    if (!keys) return RTC_ENOMEM;
    keys->expiration = expiration;
    keys->rx_rtp = rx && s->callbacks.on_rtp_packet;
    keys->rx_rtcp = rx != NULL;
    int rc = hash_key(tx, keys->tx_hash);
    if (!rc && rx) rc = hash_key(rx, keys->rx_hash);
    const struct rtc_media_keys *old = s->media_keys;
    if (!rc && rx && !mbedtls_ct_memcmp(keys->tx_hash, keys->rx_hash, 32)) rc = -1;
    if (!rc && old &&
        (!mbedtls_ct_memcmp(keys->tx_hash, old->tx_hash, 32) ||
         !mbedtls_ct_memcmp(keys->tx_hash, old->rx_hash, 32) ||
         (rx && (!mbedtls_ct_memcmp(keys->rx_hash, old->tx_hash, 32) ||
                 !mbedtls_ct_memcmp(keys->rx_hash, old->rx_hash, 32))))) rc = -1;
    if (!rc) rc = rtc_srtp_tx_init(&keys->rtp_tx, tx->key, tx->salt);
    if (!rc) rc = rtc_srtcp_tx_init(&keys->rtcp_tx, tx->key, tx->salt);
    if (!rc && keys->rx_rtp) rc = rtc_srtp_rx_init(&keys->rtp_rx, rx->key, rx->salt);
    if (!rc && keys->rx_rtcp) rc = rtc_srtcp_rx_init(&keys->rtcp_rx, rx->key, rx->salt);
    if (rc) { free_keys(keys); return RTC_ESECURITY; }
    rtc_media_keys_close(s);
    s->media_keys = keys;
    for (rtc_track_t *t = s->tracks; t; t = t->next) {
        t->srtp_index = t->rtp.sequence;
        t->rtcp_index = 1;
    }
    return RTC_OK;
}

int rtc_session_set_srtp_keys(rtc_session_t *s, rtc_srtp_profile_t profile,
                             const rtc_srtp_master_t *tx, const rtc_srtp_master_t *rx,
                             const rtc_srtp_key_info_t *info)
{
    if (!s || !tx || !info || !info->key_epoch) return RTC_EINVAL;
    if (profile != RTC_SRTP_AES128_CM_SHA1_80) return RTC_EUNSUPPORTED;
    if (s->config.security_mode != RTC_SECURITY_PRESHARED_SRTP || s->state == RTC_SESSION_CLOSED ||
        s->state == RTC_SESSION_FAILED || info->key_epoch <= s->key_epoch) return RTC_ESTATE;
    if (!rx && s->callbacks.on_rtp_packet) return RTC_EINVAL;
    uint64_t now = wall_ms();
    if (info->valid_until_ms && info->valid_until_ms <= now) return RTC_ETIMEOUT;
    if (info->valid_until_ms && info->valid_until_ms <= info->valid_from_ms) return RTC_EINVAL;
    if (info->valid_from_ms > now) return RTC_EAGAIN;
    int rc = rtc_media_keys_install(s, tx, rx, info->valid_until_ms);
    if (rc) return rc;
    s->key_epoch = info->key_epoch;
    RTC_SESSION_LOG(s, RTC_LOG_INFO, "srtp", "安装带外密钥 epoch=%u", s->key_epoch);
    if (s->pair_selected && s->state != RTC_SESSION_CONNECTED) rtc_ice_media_ready(s);
    return RTC_OK;
}

int rtc_media_protect_rtp(rtc_session_t *s, uint64_t index, uint8_t *packet, size_t len)
{
    if (!rtc_media_keys_ready(s)) return RTC_ESTATE;
    return rtc_srtp_seal(&s->media_keys->rtp_tx, index, packet, len) ? RTC_ESECURITY : RTC_OK;
}

int rtc_media_protect_rtcp(rtc_session_t *s, uint32_t index, uint8_t *packet, size_t len)
{
    if (!rtc_media_keys_ready(s)) return RTC_ESTATE;
    return rtc_srtcp_seal(&s->media_keys->rtcp_tx, index, packet, len) ? RTC_ESECURITY : RTC_OK;
}

int rtc_media_open_rtcp(rtc_session_t *s, uint8_t *packet, size_t *len)
{
    if (!rtc_media_keys_ready(s) || !s->media_keys->rx_rtcp) return RTC_ESTATE;
    return rtc_srtcp_open(&s->media_keys->rtcp_rx, packet, len) ? RTC_ESECURITY : RTC_OK;
}

int rtc_media_open_rtp(rtc_session_t *s, uint8_t *packet, size_t header, size_t *len)
{
    if (!rtc_media_keys_ready(s) || !s->media_keys->rx_rtp) return RTC_ESTATE;
    return rtc_srtp_open(&s->media_keys->rtp_rx, packet, header, len) ? RTC_ESECURITY : RTC_OK;
}
