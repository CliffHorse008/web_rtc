#ifndef RTC_SRTP_H
#define RTC_SRTP_H
#include <mbedtls/aes.h>
#include <mbedtls/md.h>
#include <stdint.h>

struct rtc_srtp_keys {
    mbedtls_aes_context aes;
    mbedtls_md_context_t mac;
    uint8_t salt[14];
};
/* 按远端控制报文发送者 SSRC 独立防重放，每个 DTLS 密钥代次重新初始化。 */
struct rtc_replay_window {
    uint64_t seen, highest;
    uint32_t ssrc;
};
struct rtc_srtp_rx {
    struct rtc_srtp_keys keys;
    struct rtc_replay_window windows[32];
};
int rtc_srtp_rx_init(struct rtc_srtp_rx *rx, const uint8_t master[16], const uint8_t salt[14]);
int rtc_srtp_open(struct rtc_srtp_rx *rx, uint8_t *packet, size_t header, size_t *length);
int rtc_srtcp_rx_init(struct rtc_srtp_rx *rx, const uint8_t master[16], const uint8_t salt[14]);
int rtc_srtcp_open(struct rtc_srtp_rx *rx, uint8_t *packet, size_t *length);
int rtc_srtcp_tx_init(struct rtc_srtp_keys *tx, const uint8_t master[16], const uint8_t salt[14]);
/* 缓冲区末尾预留 14 字节，索引按发送者 SSRC 递增。 */
int rtc_srtcp_seal(struct rtc_srtp_keys *tx, uint32_t index, uint8_t *packet, size_t length);

int rtc_srtp_tx_init(struct rtc_srtp_keys *tx, const uint8_t master[16], const uint8_t salt[14]);
void rtc_srtp_keys_free(struct rtc_srtp_keys *tx);
/* 当前封包器固定输出 12 字节 RTP 头，末尾必须预留 10 字节认证标签。 */
int rtc_srtp_seal(struct rtc_srtp_keys *tx, uint64_t index, uint8_t *packet, size_t len);
#endif
