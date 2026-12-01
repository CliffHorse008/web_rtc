#include "stun/rtc_stun.h"

#include <mbedtls/md.h>
#include <mbedtls/constant_time.h>
#include <string.h>

static void put16(uint8_t *p, size_t value)
{
    p[0] = (uint8_t)(value >> 8);
    p[1] = (uint8_t)value;
}

static uint32_t fingerprint(const uint8_t *packet, size_t length)
{
    uint32_t crc = UINT32_MAX;
    for (size_t i = 0; i < length; ++i) {
        crc ^= packet[i];
        for (int bit = 0; bit < 8; ++bit)
            crc = (crc >> 1) ^ ((0u - (crc & 1u)) & 0xedb88320u);
    }
    return ~crc ^ 0x5354554eu;
}

static void put32(uint8_t *p, uint32_t value)
{
    put16(p, value >> 16);
    put16(p + 2, value);
}

/* RFC 8489：计算 HMAC 时长度字段指向完整性属性末尾，输入止于该属性之前。 */
static int digest(uint8_t *packet, size_t offset, const uint8_t *key, size_t key_size, uint8_t mac[20])
{
    uint8_t saved[2];
    memcpy(saved, packet + 2, sizeof(saved));
    put16(packet + 2, offset + 24 - RTC_STUN_HEADER_SIZE);
    int rc = mbedtls_md_hmac(mbedtls_md_info_from_type(MBEDTLS_MD_SHA1),
                             key, key_size, packet, offset, mac);
    memcpy(packet + 2, saved, sizeof(saved));
    return rc;
}

int rtc_stun_sign_key(uint8_t *packet, size_t capacity, size_t *length, const uint8_t *key, size_t key_size)
{
    size_t end = *length;
    if (!key_size || end < RTC_STUN_HEADER_SIZE || end > capacity ||
        capacity - end < 32 || end > UINT16_MAX - 32) return -1;
    put16(packet + end, RTC_STUN_INTEGRITY);
    put16(packet + end + 2, 20);
    if (digest(packet, end, key, key_size, packet + end + 4) != 0) return -1;
    end += 24;
    put16(packet + 2, end + 8 - RTC_STUN_HEADER_SIZE);
    put16(packet + end, RTC_STUN_FINGERPRINT);
    put16(packet + end + 2, 4);
    put32(packet + end + 4, fingerprint(packet, end));
    *length = end + 8;
    return 0;
}

int rtc_stun_sign(uint8_t *packet, size_t capacity, size_t *length, const char *password)
{
    return rtc_stun_sign_key(packet, capacity, length, (const uint8_t *)password, strlen(password));
}

int rtc_stun_valid_fingerprint(const uint8_t *packet, const rtc_stun_message_t *msg)
{
    uint8_t crc[4];
    if (!msg->fingerprint_offset) return 0;
    put32(crc, fingerprint(packet, msg->fingerprint_offset));
    return memcmp(crc, packet + msg->fingerprint_offset + 4, sizeof(crc)) == 0;
}

int rtc_stun_verify_key(uint8_t *packet, const rtc_stun_message_t *msg, const uint8_t *key, size_t key_size)
{
    uint8_t mac[20];
    if (!key_size || !msg->integrity_offset ||
        (msg->fingerprint_offset && !rtc_stun_valid_fingerprint(packet, msg)) ||
        digest(packet, msg->integrity_offset, key, key_size, mac) != 0) return -1;
    return mbedtls_ct_memcmp(mac, packet + msg->integrity_offset + 4, sizeof(mac));
}

/* ICE 短期凭证响应必须同时携带完整性属性与指纹。 */
int rtc_stun_verify(uint8_t *packet, const rtc_stun_message_t *msg, const char *password)
{
    if (!msg->fingerprint_offset) return -1;
    return rtc_stun_verify_key(packet, msg, (const uint8_t *)password, strlen(password));
}

static int build_request(const uint8_t transaction[12], const char *destination,
                         const char *source, uint8_t *packet, size_t capacity, size_t *length)
{
    size_t name_length = strlen(destination) + 1 + strlen(source);
    size_t padded = (name_length + 3) & ~(size_t)3;
    if (name_length > 513 || capacity < 20 + 4 + padded + 8 + 12 + 4 + 32 ||
        rtc_stun_build_binding_request(transaction, packet, capacity, length)) return -1;
    size_t pos = *length;
    put16(packet + pos, RTC_STUN_USERNAME);
    put16(packet + pos + 2, name_length);
    memset(packet + pos + 4, 0, padded);
    memcpy(packet + pos + 4, destination, strlen(destination));
    packet[pos + 4 + strlen(destination)] = ':';
    memcpy(packet + pos + 5 + strlen(destination), source, strlen(source));
    *length = pos + 4 + padded;
    return 0;
}

int rtc_stun_build_consent(const uint8_t transaction[12], const char *destination,
                           const char *source, const char *password,
                           uint8_t *packet, size_t capacity, size_t *length)
{
    if (build_request(transaction, destination, source, packet, capacity, length)) return -1;
    return rtc_stun_sign(packet, capacity, length, password);
}

int rtc_stun_build_role_conflict(const rtc_stun_message_t *request, const char *password,
                                 uint8_t *packet, size_t capacity, size_t *length)
{
    if (capacity < 60 || rtc_stun_build_binding_request(request->transaction_id, packet, capacity, length))
        return -1;
    put16(packet, RTC_STUN_BINDING_ERROR_RESPONSE);
    put16(packet + 20, 0x0009);
    put16(packet + 22, 4);
    put32(packet + 24, 4u * 256 + 87);
    *length = 28;
    return rtc_stun_sign(packet, capacity, length, password);
}

int rtc_stun_build_check(const uint8_t transaction[12], const char *destination,
                         const char *source, const char *password, uint64_t tie_breaker,
                         int controlling, int nominate, uint8_t *packet, size_t capacity,
                         size_t *length)
{
    if (build_request(transaction, destination, source, packet, capacity, length)) return -1;
    size_t pos = *length;
    put16(packet + pos, RTC_STUN_PRIORITY);
    put16(packet + pos + 2, 4);
    put32(packet + pos + 4, 0x6effffff); /* peer-reflexive 优先级，组件 1。 */
    pos += 8;
    put16(packet + pos, controlling ? RTC_STUN_CONTROLLING : RTC_STUN_CONTROLLED);
    put16(packet + pos + 2, 8);
    put32(packet + pos + 4, (uint32_t)(tie_breaker >> 32));
    put32(packet + pos + 8, (uint32_t)tie_breaker);
    pos += 12;
    if (nominate) {
        put16(packet + pos, RTC_STUN_USE_CANDIDATE);
        put16(packet + pos + 2, 0);
        pos += 4;
    }
    *length = pos;
    return rtc_stun_sign(packet, capacity, length, password);
}
