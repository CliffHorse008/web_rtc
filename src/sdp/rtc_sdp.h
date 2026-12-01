#ifndef RTC_SDP_H
#define RTC_SDP_H

#include "core/rtc_internal.h"

#define RTC_SDP_MAX_MEDIA 32
enum { RTC_SETUP_ACTPASS = 1, RTC_SETUP_ACTIVE, RTC_SETUP_PASSIVE };
typedef struct {
    int setup, has_pin;
    uint8_t pin[32];
} rtc_sdp_dtls_t;

typedef struct {
    rtc_media_type_t media_type;
    char mid[32], kind[16], profile[32], first_format[32];
    const char *attributes, *end;
    unsigned port;
    int rejected, bundled, bundle_only, rtcp_mux;
    int can_receive, can_send;
    int plaintext, secure, preshared;
    rtc_ice_credentials_t ice;
    rtc_sdp_dtls_t dtls;
    uint8_t payloads[128], pli[16], encoding[128]; /* encoding 使用 codec + 1，0 表示未识别。 */
} rtc_sdp_remote_media_t;

typedef struct {
    rtc_sdp_remote_media_t media[RTC_SDP_MAX_MEDIA];
    size_t media_count;
    int bundle_tag;
    int transport_index;
    int ice_lite;
    rtc_ice_credentials_t ice;
    rtc_sdp_dtls_t dtls;
} rtc_sdp_remote_t;

/* 根据当前 Session 的 Track 生成设备侧 SDP。返回值由调用方释放。 */
int rtc_sdp_build_offer(rtc_session_t *session, char **sdp_out);
/* 根据远端 Offer 和本地 Track 生成设备侧 Answer。 */
int rtc_sdp_build_answer(rtc_session_t *session,
                         rtc_sdp_remote_t *remote,
                         char **sdp_out);
/* 解析远端 SDP 中的媒体段和方向，供 Answer 协商使用。 */
int rtc_sdp_parse_remote(const char *sdp, rtc_sdp_remote_t *remote);

/* 在双方描述就绪时应用逐轨方向及 PLI 能力。 */
void rtc_sdp_apply_answer(rtc_session_t *session, const rtc_sdp_remote_t *remote);
void rtc_sdp_queue_candidates(rtc_session_t *session, const rtc_sdp_remote_t *remote);
int rtc_sdp_valid_mid(const char *mid);
int rtc_sdp_valid_msid(const char *id);

#endif
