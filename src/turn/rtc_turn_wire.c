#include "turn/rtc_turn_wire.h"
#include <arpa/inet.h>
#include <mbedtls/md5.h>
#include <string.h>

enum {
    LIFETIME = 0x000d, CHANNEL_NUMBER = 0x000c, XOR_PEER = 0x0012,
    REALM = 0x0014, NONCE = 0x0015, XOR_RELAYED = 0x0016, REQUESTED_TRANSPORT = 0x0019
};

static int append(uint8_t *packet, size_t cap, size_t *len, uint16_t type, const void *value, size_t size)
{
    size_t padded = (size + 3) & ~(size_t)3;
    if (*len > cap || cap - *len < 4 + padded) return -1;
    uint16_t header[] = {htons(type), htons((uint16_t)size)};
    uint8_t *attr = packet + *len;
    memcpy(attr, header, 4);
    memcpy(attr + 4, value, size);
    memset(attr + 4 + size, 0, padded - size);
    *len += 4 + padded;
    return 0;
}

int turn_make_key(struct turn_auth *auth, const char *password)
{
    /* RFC 8489 的传统派生形式为 MD5(username:realm:password)。 */
    mbedtls_md5_context md;
    mbedtls_md5_init(&md);
    int rc = mbedtls_md5_starts(&md);
    const char *parts[] = {auth->username, ":", auth->realm, ":", password};
    for (size_t i = 0; !rc && i < sizeof(parts) / sizeof(parts[0]); ++i)
        rc = mbedtls_md5_update(&md, (const uint8_t *)parts[i], strlen(parts[i]));
    if (!rc) rc = mbedtls_md5_finish(&md, auth->key);
    mbedtls_md5_free(&md);
    return rc;
}

int turn_build_request(uint8_t *packet, size_t capacity, size_t *length, unsigned method,
                       const struct turn_auth *auth, const struct sockaddr_in *peer,
                       uint16_t channel, uint32_t lifetime)
{
    uint8_t id[12];
    if (rtc_stun_generate_transaction_id(id) ||
        rtc_stun_build_binding_request(id, packet, capacity, length)) return -1;
    packet[1] = (uint8_t)method;
    if (method == TURN_CHANNEL_BIND) {
        uint16_t number[] = {htons(channel), 0};
        uint8_t address[8] = {0, 1};
        uint16_t port = peer->sin_port ^ htons(RTC_STUN_MAGIC_COOKIE >> 16);
        uint32_t ip = peer->sin_addr.s_addr ^ htonl(RTC_STUN_MAGIC_COOKIE);
        memcpy(address + 2, &port, 2);
        memcpy(address + 4, &ip, 4);
        if (append(packet, capacity, length, CHANNEL_NUMBER, number, 4) ||
            append(packet, capacity, length, XOR_PEER, address, 8)) return -1;
    } else {
        uint32_t value = method == TURN_ALLOCATE ? htonl(17u << 24) : htonl(lifetime);
        if (append(packet, capacity, length, method == TURN_ALLOCATE ? REQUESTED_TRANSPORT : LIFETIME,
                   &value, 4)) return -1;
    }
    if (auth->nonce[0]) {
        if (append(packet, capacity, length, RTC_STUN_USERNAME, auth->username, strlen(auth->username)) ||
            append(packet, capacity, length, REALM, auth->realm, strlen(auth->realm)) ||
            append(packet, capacity, length, NONCE, auth->nonce, strlen(auth->nonce))) return -1;
        return rtc_stun_sign_key(packet, capacity, length, auth->key, sizeof(auth->key));
    }
    uint16_t size = htons((uint16_t)(*length - RTC_STUN_HEADER_SIZE));
    memcpy(packet + 2, &size, 2);
    return 0;
}

/* 调用方已通过 STUN 通用解析器验证属性边界及完整性属性的位置。 */
int turn_read_result(const uint8_t *packet, size_t size, struct turn_result *result)
{
    if (!packet || !result || size < RTC_STUN_HEADER_SIZE) return -1;
    memset(result, 0, sizeof(*result));
    for (size_t off = RTC_STUN_HEADER_SIZE; off < size;) {
        if (size - off < 4) return -1;
        uint16_t fields[2];
        memcpy(fields, packet + off, sizeof(fields));
        unsigned type = ntohs(fields[0]);
        size_t len = ntohs(fields[1]);
        size_t padded = (len + 3) & ~(size_t)3;
        if (len > size - off - 4 || padded > size - off - 4) return -1;
        const uint8_t *value = packet + off + 4;
        if (type == REALM || type == NONCE) {
            char *dest = type == REALM ? result->realm : result->nonce;
            size_t cap = type == REALM ? sizeof(result->realm) : sizeof(result->nonce);
            if (!len || len >= cap || dest[0] || memchr(value, 0, len)) return -1;
            memcpy(dest, value, len);
        } else if (type == LIFETIME) {
            uint32_t life;
            if (len != 4) return -1;
            memcpy(&life, value, 4);
            result->lifetime = ntohl(life);
        } else if (type == XOR_RELAYED) {
            if (len != 8 || value[1] != 1 || result->relay.sin_family) return -1;
            result->relay.sin_family = AF_INET;
            memcpy(&result->relay.sin_port, value + 2, 2);
            memcpy(&result->relay.sin_addr.s_addr, value + 4, 4);
            result->relay.sin_port ^= htons(RTC_STUN_MAGIC_COOKIE >> 16);
            result->relay.sin_addr.s_addr ^= htonl(RTC_STUN_MAGIC_COOKIE);
        }
        off += 4 + padded;
    }
    return 0;
}
