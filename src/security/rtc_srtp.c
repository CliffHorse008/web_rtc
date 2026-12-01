#include "security/rtc_srtp.h"
#include <arpa/inet.h>
#include <mbedtls/platform_util.h>
#include <mbedtls/constant_time.h>
#include <string.h>

/* RFC 3711，kdr=0。不同标签独立派生包加密、认证、盐值。 */
static int derive(mbedtls_aes_context *aes, const uint8_t salt[14], uint8_t label, uint8_t *out, size_t len)
{
    uint8_t iv[16] = {0}, stream[16] = {0};
    size_t offset = 0;
    memcpy(iv, salt, 14);
    iv[7] ^= label;
    memset(out, 0, len);
    int rc = mbedtls_aes_crypt_ctr(aes, len, &offset, iv, stream, out, out);
    mbedtls_platform_zeroize(stream, sizeof(stream));
    return rc;
}

static int init_keys(struct rtc_srtp_keys *tx, const uint8_t master[16], const uint8_t salt[14], uint8_t label)
{
    uint8_t encryption[16], auth[20];
    mbedtls_aes_context kdf;
    mbedtls_aes_init(&kdf);
    mbedtls_aes_init(&tx->aes);
    mbedtls_md_init(&tx->mac);
    int rc = mbedtls_aes_setkey_enc(&kdf, master, 128);
    if (!rc) rc = derive(&kdf, salt, label, encryption, sizeof(encryption));
    if (!rc) rc = derive(&kdf, salt, label + 1, auth, sizeof(auth));
    if (!rc) rc = derive(&kdf, salt, label + 2, tx->salt, sizeof(tx->salt));
    if (!rc) rc = mbedtls_aes_setkey_enc(&tx->aes, encryption, 128);
    if (!rc) rc = mbedtls_md_setup(&tx->mac, mbedtls_md_info_from_type(MBEDTLS_MD_SHA1), 1);
    if (!rc) rc = mbedtls_md_hmac_starts(&tx->mac, auth, sizeof(auth));
    mbedtls_aes_free(&kdf);
    mbedtls_platform_zeroize(encryption, sizeof(encryption));
    mbedtls_platform_zeroize(auth, sizeof(auth));
    return rc;
}

int rtc_srtp_tx_init(struct rtc_srtp_keys *tx, const uint8_t master[16], const uint8_t salt[14])
{
    return init_keys(tx, master, salt, 0);
}

int rtc_srtcp_rx_init(struct rtc_srtp_rx *rx, const uint8_t master[16], const uint8_t salt[14])
{
    memset(rx->windows, 0, sizeof(rx->windows));
    return init_keys(&rx->keys, master, salt, 3);
}

int rtc_srtcp_tx_init(struct rtc_srtp_keys *tx, const uint8_t master[16], const uint8_t salt[14])
{
    return init_keys(tx, master, salt, 3);
}

int rtc_srtcp_seal(struct rtc_srtp_keys *tx, uint32_t index, uint8_t *packet, size_t length)
{
    if (length < 8 || index > 0x7fffffffu) return -1;
    uint8_t iv[16] = {0}, stream[16] = {0}, tag[20];
    size_t offset = 0;
    memcpy(iv, tx->salt, 14);
    for (unsigned i = 0; i < 4; ++i) {
        iv[4+i] ^= packet[4+i];
        iv[13-i] ^= (uint8_t)(index >> (8*i));
    }
    uint32_t wire_index = htonl(index | 0x80000000u);
    memcpy(packet + length, &wire_index, sizeof(wire_index));
    int rc = mbedtls_aes_crypt_ctr(&tx->aes, length - 8, &offset, iv, stream, packet + 8, packet + 8);
    mbedtls_platform_zeroize(stream, sizeof(stream));
    if (rc || mbedtls_md_hmac_reset(&tx->mac) ||
        mbedtls_md_hmac_update(&tx->mac, packet, length + 4) ||
        mbedtls_md_hmac_finish(&tx->mac, tag)) return -1;
    memcpy(packet + length + 4, tag, 10);
    return 0;
}

void rtc_srtp_keys_free(struct rtc_srtp_keys *tx)
{
    mbedtls_aes_free(&tx->aes);
    mbedtls_md_free(&tx->mac);
    mbedtls_platform_zeroize(tx, sizeof(*tx));
}

int rtc_srtp_seal(struct rtc_srtp_keys *tx, uint64_t index, uint8_t *packet, size_t len)
{
    if (len < 12 || packet[0] != 0x80 || index >> 48) return -1;
    uint8_t iv[16] = {0}, stream[16] = {0}, tag[20];
    size_t offset = 0;
    memcpy(iv, tx->salt, 14);
    for (unsigned i = 0; i < 4; ++i) iv[4+i] ^= packet[8+i];
    for (unsigned i = 0; i < 6; ++i) iv[13-i] ^= (uint8_t)(index >> (8*i));
    int rc = mbedtls_aes_crypt_ctr(&tx->aes, len - 12, &offset, iv, stream, packet + 12, packet + 12);
    uint32_t roc = htonl((uint32_t)(index >> 16));
    if (!rc) rc = mbedtls_md_hmac_reset(&tx->mac);
    if (!rc) rc = mbedtls_md_hmac_update(&tx->mac, packet, len);
    if (!rc) rc = mbedtls_md_hmac_update(&tx->mac, (const uint8_t *)&roc, sizeof(roc));
    if (!rc) rc = mbedtls_md_hmac_finish(&tx->mac, tag);
    if (!rc) memcpy(packet + len, tag, 10);
    mbedtls_platform_zeroize(stream, sizeof(stream));
    return rc;
}

int rtc_srtp_rx_init(struct rtc_srtp_rx *rx, const uint8_t master[16], const uint8_t salt[14])
{
    memset(rx->windows, 0, sizeof(rx->windows));
    return init_keys(&rx->keys, master, salt, 0);
}

static struct rtc_replay_window *window_for(struct rtc_srtp_rx *rx, uint32_t ssrc)
{
    for (size_t i = 0; i < sizeof(rx->windows)/sizeof(rx->windows[0]); ++i)
        if (!rx->windows[i].seen || rx->windows[i].ssrc == ssrc) return &rx->windows[i];
    return NULL;
}

/* 先计算新窗口，完成认证和解密后才提交。伪造的高序号不能挤掉合法包。 */
static uint64_t replay_mask(const struct rtc_replay_window *w, uint64_t index)
{
    if (!w->seen) return 1;
    if (index > w->highest) {
        uint64_t shift = index - w->highest;
        return shift < 64 ? (w->seen << shift) | 1 : 1;
    }
    uint64_t diff = w->highest - index;
    if (diff >= 64 || ((w->seen >> diff) & 1)) return 0;
    return w->seen | (UINT64_C(1) << diff);
}

static int decrypt(struct rtc_srtp_rx *rx, struct rtc_replay_window *w, uint64_t index,
                   const uint8_t *ssrc, uint8_t *payload, size_t len)
{
    uint64_t seen = replay_mask(w, index);
    if (!seen) return -1;
    uint8_t iv[16] = {0}, stream[16] = {0};
    size_t offset = 0;
    memcpy(iv, rx->keys.salt, 14);
    for (unsigned i = 0; i < 4; ++i) iv[4+i] ^= ssrc[i];
    for (unsigned i = 0; i < 6; ++i) iv[13-i] ^= (uint8_t)(index >> (8*i));
    int rc = mbedtls_aes_crypt_ctr(&rx->keys.aes, len, &offset, iv, stream, payload, payload);
    mbedtls_platform_zeroize(stream, sizeof(stream));
    if (rc) return -1;
    if (!w->seen || index > w->highest) w->highest = index;
    memcpy(&w->ssrc, ssrc, 4);
    w->seen = seen;
    return 0;
}

static int verify(struct rtc_srtp_keys *keys, const uint8_t *packet, size_t len, const uint32_t *roc)
{
    uint8_t tag[20];
    if (mbedtls_md_hmac_reset(&keys->mac) || mbedtls_md_hmac_update(&keys->mac, packet, len) ||
        (roc && mbedtls_md_hmac_update(&keys->mac, (const uint8_t *)roc, 4)) ||
        mbedtls_md_hmac_finish(&keys->mac, tag)) return -1;
    return mbedtls_ct_memcmp(tag, packet + len, 10);
}

int rtc_srtp_open(struct rtc_srtp_rx *rx, uint8_t *packet, size_t header, size_t *length)
{
    if (header < 12 || *length < 10 || header > *length - 10) return -1;
    uint32_t ssrc;
    memcpy(&ssrc, packet + 8, 4);
    struct rtc_replay_window *w = window_for(rx, ssrc);
    if (!w) return -1;
    /* RFC 3711 3.3.1：根据最近认证包估计 ROC，允许跨回绕的乱序包。 */
    uint32_t roc = (uint32_t)(w->highest >> 16);
    int last = (uint16_t)w->highest, seq = (packet[2] << 8) | packet[3];
    if (w->seen && seq - last > 32768) {
        if (!roc) return -1;
        --roc;
    } else if (w->seen && last - seq > 32768) {
        if (roc == UINT32_MAX) return -1;
        ++roc;
    }
    uint64_t index = ((uint64_t)roc << 16) | (uint16_t)seq;
    uint32_t net_roc = htonl(roc);
    size_t body = *length - 10;
    if (verify(&rx->keys, packet, body, &net_roc) ||
        decrypt(rx, w, index, packet + 8, packet + header, body - header)) return -1;
    *length = body;
    return 0;
}

int rtc_srtcp_open(struct rtc_srtp_rx *rx, uint8_t *packet, size_t *length)
{
    /* 8 字节明文头、31 位索引和 E 位、80 位 HMAC。WebRTC 要求加密。 */
    if (*length < 22 || (packet[0] >> 6) != 2) return -1;
    size_t body = *length - 14;
    uint32_t word, ssrc;
    memcpy(&word, packet + body, 4);
    word = ntohl(word);
    if (!(word & 0x80000000u)) return -1;
    uint32_t index = word & 0x7fffffffu;
    if (verify(&rx->keys, packet, body + 4, NULL)) return -1;
    memcpy(&ssrc, packet + 4, 4);
    struct rtc_replay_window *w = window_for(rx, ssrc);
    if (!w || decrypt(rx, w, index, packet + 4, packet + 8, body - 8)) return -1;
    *length = body;
    return 0;
}
