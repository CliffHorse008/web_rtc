#include "stun/rtc_stun.h"
#include <stdio.h>
#include <string.h>

int main(void)
{
    uint8_t transaction_id[RTC_STUN_TRANSACTION_ID_SIZE];
    uint8_t request[RTC_STUN_HEADER_SIZE];
    size_t length = 0;
    rtc_stun_message_t message;

    if (rtc_stun_generate_transaction_id(transaction_id) != 0 ||
        rtc_stun_build_binding_request(transaction_id, request, sizeof(request), &length) != 0 ||
        length != RTC_STUN_HEADER_SIZE ||
        rtc_stun_parse_message(request, length, &message) != 0 ||
        message.type != RTC_STUN_BINDING_REQUEST ||
        memcmp(message.transaction_id, transaction_id, sizeof(transaction_id)) != 0) {
        return 1;
    }
    printf("stun codec ok\n");
    return 0;
}
