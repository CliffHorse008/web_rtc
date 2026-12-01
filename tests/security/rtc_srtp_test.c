#include "security/rtc_srtp.h"
#include <stdio.h>
#include <string.h>

/* 使用 RFC 3711 附录 B.3 的主密钥与盐。密文和标签由独立的 libsrtp2 生成。 */
int main(void)
{
    const uint8_t master[] = {0xe1,0xf9,0x7a,0x0d,0x3e,0x01,0x8b,0xe0,0xd6,0x4f,0xa3,0x2c,0x06,0xde,0x41,0x39};
    const uint8_t salt[] = {0x0e,0xc6,0x75,0xad,0x49,0x8a,0xfe,0xeb,0xb6,0x96,0x0b,0x3a,0xab,0xe6};
    const char *expected[] = {
        "dae8b0de83c8b04e96f24a2425bce81e35d5021e052c1ac5d3be",
        "f36e96fc87ac01758cea5f94ba171db863483f51175689ad62df",
        "24ecf92d9c97bf2ac679b796fdfd365a9a6c629dd16872c3c9a4"
    };
    struct rtc_srtp_keys tx;
    if (rtc_srtp_tx_init(&tx, master, salt)) return 1;
    struct rtc_srtp_rx rx;
    if (rtc_srtp_rx_init(&rx, master, salt)) return 1;
    uint8_t saved[3][38];
    int result = 0;
    for (unsigned i = 0; i < 3; ++i) {
        uint32_t index = 65534 + i;
        uint8_t packet[38] = {0x80,0x60,index >> 8,index,0xde,0xca,0xfb,0xad,0xca,0xfe,0xba,0xbe};
        memset(packet + 12, 0xab, 16);
        if (rtc_srtp_seal(&tx, index, packet, 28)) { result = 1; break; }
        memcpy(saved[i], packet, sizeof(packet));
        char hex[53];
        for (unsigned j = 0; j < 26; ++j) snprintf(hex + 2*j, 3, "%02x", packet[12+j]);
        if (strcmp(hex, expected[i])) { result = 1; break; }
    }
    /* 跨 ROC 乱序：先收 65534，再收 0，再收前一代的 65535，随后重放。 */
    const unsigned order[] = {0, 2, 1, 1};
    for (size_t i = 0; !result && i < 4; ++i) {
        uint8_t packet[38];
        size_t len = sizeof(packet);
        memcpy(packet, saved[order[i]], len);
        int rc = rtc_srtp_open(&rx, packet, 12, &len);
        if (i == 3) result = rc == 0;
        else {
            if (rc || len != 28) result = 1;
            for (unsigned j = 12; j < 28; ++j) if (packet[j] != 0xab) result = 1;
        }
    }
    rtc_srtp_keys_free(&rx.keys);
    rtc_srtp_keys_free(&tx);
    return result;
}
