#include "stun/rtc_stun.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <string.h>
#include <sys/random.h>
#include <time.h>
#include <unistd.h>

#define RTC_STUN_ATTR_ERROR_CODE 0x0009

static uint16_t read_u16(const uint8_t *data)
{
    return (uint16_t)(((uint16_t)data[0] << 8) | data[1]);
}

static uint32_t read_u32(const uint8_t *data)
{
    return ((uint32_t)data[0] << 24) | ((uint32_t)data[1] << 16) |
           ((uint32_t)data[2] << 8) | data[3];
}

static void write_u16(uint8_t *data, uint16_t value)
{
    data[0] = (uint8_t)(value >> 8);
    data[1] = (uint8_t)value;
}

static void write_u32(uint8_t *data, uint32_t value)
{
    data[0] = (uint8_t)(value >> 24);
    data[1] = (uint8_t)(value >> 16);
    data[2] = (uint8_t)(value >> 8);
    data[3] = (uint8_t)value;
}

int rtc_stun_generate_transaction_id(uint8_t transaction_id[RTC_STUN_TRANSACTION_ID_SIZE])
{
    if (!transaction_id) return -1;
    size_t offset = 0;
    while (offset < RTC_STUN_TRANSACTION_ID_SIZE) {
        ssize_t bytes = getrandom(transaction_id + offset, RTC_STUN_TRANSACTION_ID_SIZE - offset, 0);
        if (bytes < 0 && errno == EINTR) continue;
        if (bytes <= 0) return -1;
        offset += (size_t)bytes;
    }
    return 0;
}

int rtc_stun_build_binding_request(
    const uint8_t transaction_id[RTC_STUN_TRANSACTION_ID_SIZE],
    uint8_t *buffer,
    size_t capacity,
    size_t *length)
{
    if (!transaction_id || !buffer || !length || capacity < RTC_STUN_HEADER_SIZE) {
        return -1;
    }
    memset(buffer, 0, RTC_STUN_HEADER_SIZE);
    write_u16(buffer, RTC_STUN_BINDING_REQUEST);
    write_u16(buffer + 2, 0);
    write_u32(buffer + 4, RTC_STUN_MAGIC_COOKIE);
    memcpy(buffer + 8, transaction_id, RTC_STUN_TRANSACTION_ID_SIZE);
    *length = RTC_STUN_HEADER_SIZE;
    return 0;
}

static int parse_xor_mapped_address(const uint8_t *value, uint16_t length,
                                    const uint8_t transaction_id[12],
                                    rtc_stun_message_t *message)
{
    uint16_t port;
    uint32_t address;

    if (length < 4 || (value[1] != 0x01 && value[1] != 0x02)) {
        return -1;
    }
    message->mapped_address_family = value[1];
    port = (uint16_t)(read_u16(value + 2) ^ (RTC_STUN_MAGIC_COOKIE >> 16));
    message->mapped_port = port;
    if (value[1] == 0x01) {
        if (length < 8) return -1;
        address = read_u32(value + 4) ^ RTC_STUN_MAGIC_COOKIE;
        write_u32(message->mapped_address, address);
    } else {
        if (length < 20) return -1;
        for (size_t i = 0; i < 16; ++i) {
            uint8_t cookie_byte;
            if (i < 4) {
                cookie_byte = (uint8_t)(RTC_STUN_MAGIC_COOKIE >> (24 - i * 8));
            } else {
                cookie_byte = transaction_id[i - 4];
            }
            message->mapped_address[i] = value[4 + i] ^ cookie_byte;
        }
    }
    message->has_mapped_address = 1;
    return 0;
}

int rtc_stun_parse_message(
    const uint8_t *buffer,
    size_t length,
    rtc_stun_message_t *message)
{
    size_t offset;
    uint16_t message_length;
    uint16_t attribute_type;
    uint16_t attribute_length;
    size_t padded_length;

    if (!buffer || !message || length < RTC_STUN_HEADER_SIZE) {
        return -1;
    }
    if ((read_u16(buffer) & 0xC000u) != 0 ||
        read_u32(buffer + 4) != RTC_STUN_MAGIC_COOKIE) {
        return -1;
    }
    message_length = read_u16(buffer + 2);
    if ((size_t)message_length + RTC_STUN_HEADER_SIZE != length ||
        (message_length & 3u) != 0) {
        return -1;
    }
    memset(message, 0, sizeof(*message));
    message->type = read_u16(buffer);
    memcpy(message->transaction_id, buffer + 8, RTC_STUN_TRANSACTION_ID_SIZE);
    offset = RTC_STUN_HEADER_SIZE;
    while (offset < (size_t)RTC_STUN_HEADER_SIZE + message_length) {
        if (offset + 4 > length) return -1;
        attribute_type = read_u16(buffer + offset);
        attribute_length = read_u16(buffer + offset + 2);
        padded_length = ((size_t)attribute_length + 3u) & ~3u;
        if (offset + 4 + padded_length > (size_t)RTC_STUN_HEADER_SIZE + message_length) {
            return -1;
        }
        /* 明确拒绝未被 HMAC 覆盖的业务属性，以及重复或错位的认证属性。 */
        if (message->integrity_offset && attribute_type != RTC_STUN_FINGERPRINT) return -1;
        switch (attribute_type) {
        case RTC_STUN_USERNAME:
            if (message->username || !attribute_length) return -1;
            message->username = buffer + offset + 4;
            message->username_length = attribute_length;
            break;
        case RTC_STUN_PRIORITY:
            if (message->has_priority || attribute_length != 4) return -1;
            message->has_priority = 1;
            message->priority = read_u32(buffer + offset + 4);
            break;
        case RTC_STUN_USE_CANDIDATE:
            if (message->nominated || attribute_length) return -1;
            message->nominated = 1;
            break;
        case RTC_STUN_CONTROLLING:
        case RTC_STUN_CONTROLLED:
            if (message->role_attribute || attribute_length != 8) return -1;
            message->role_attribute = attribute_type;
            message->tie_breaker = ((uint64_t)read_u32(buffer + offset + 4) << 32) |
                                    read_u32(buffer + offset + 8);
            break;
        case RTC_STUN_INTEGRITY:
            if (attribute_length != 20) return -1;
            message->integrity_offset = offset;
            break;
        case RTC_STUN_FINGERPRINT:
            if (attribute_length != 4 || offset + 8 != length) return -1;
            message->fingerprint_offset = offset;
            break;
        }
        if (attribute_type == RTC_STUN_ATTR_XOR_MAPPED_ADDRESS) {
            if (parse_xor_mapped_address(buffer + offset + 4, attribute_length,
                                          message->transaction_id, message) != 0) {
                return -1;
            }
        } else if (attribute_type == RTC_STUN_ATTR_ERROR_CODE && attribute_length >= 4) {
            uint8_t class_code = buffer[offset + 6] & 0x07u;
            uint8_t number_code = buffer[offset + 7];
            message->error_code = (uint16_t)class_code * 100u + number_code;
        }
        offset += 4 + padded_length;
    }
    return 0;
}

int rtc_stun_build_binding_success(
    const rtc_stun_message_t *request,
    const struct sockaddr *peer_address,
    socklen_t peer_address_length,
    uint8_t *buffer,
    size_t capacity,
    size_t *length)
{
    const struct sockaddr_in *ipv4;
    uint16_t port;
    uint32_t address;

    if (!request || !peer_address || !buffer || !length ||
        peer_address->sa_family != AF_INET ||
        peer_address_length < (socklen_t)sizeof(struct sockaddr_in) ||
        capacity < RTC_STUN_HEADER_SIZE + 12) {
        return -1;
    }
    ipv4 = (const struct sockaddr_in *)peer_address;
    memset(buffer, 0, RTC_STUN_HEADER_SIZE + 12);
    write_u16(buffer, RTC_STUN_BINDING_SUCCESS_RESPONSE);
    write_u16(buffer + 2, 12);
    write_u32(buffer + 4, RTC_STUN_MAGIC_COOKIE);
    memcpy(buffer + 8, request->transaction_id, RTC_STUN_TRANSACTION_ID_SIZE);
    write_u16(buffer + 20, RTC_STUN_ATTR_XOR_MAPPED_ADDRESS);
    write_u16(buffer + 22, 8);
    buffer[24] = 0;
    buffer[25] = 1;
    port = ntohs(ipv4->sin_port) ^ (uint16_t)(RTC_STUN_MAGIC_COOKIE >> 16);
    write_u16(buffer + 26, port);
    address = ntohl(ipv4->sin_addr.s_addr) ^ RTC_STUN_MAGIC_COOKIE;
    write_u32(buffer + 28, address);
    *length = RTC_STUN_HEADER_SIZE + 12;
    return 0;
}
