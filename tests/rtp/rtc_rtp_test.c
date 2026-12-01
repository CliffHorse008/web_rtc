#include "rtp/rtc_rtp.h"
#include <stdio.h>
#include <string.h>

struct output { int count; int saw_marker; };
static int on_packet(const uint8_t *packet, size_t size, void *user_data)
{
    struct output *output = user_data;
    if (size < 12) return -1;
    output->count++;
    output->saw_marker |= (packet[1] & 0x80) != 0;
    return 0;
}

int main(void)
{
    rtc_rtp_packetizer_config_t config = {96, 1, 1, 90000, 1200};
    uint8_t h264[2000];
    struct output output = {0};
    memset(h264, 0x55, sizeof(h264));
    h264[0] = 0x65;
    if (rtc_rtp_packetize_h264(&config, h264, sizeof(h264), on_packet, &output) != 0 ||
        output.count < 2 || !output.saw_marker) return 1;
    printf("rtp packetizer ok packets=%d\n", output.count);
    return 0;
}
