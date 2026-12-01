#ifndef RTC_INTERNAL_H
#define RTC_INTERNAL_H

#include "rtc/rtc.h"
#include "rtp/rtc_rtp.h"
#include <stdint.h>
#include <sys/socket.h>
#include <netinet/in.h>

struct rtc_context;

typedef struct {
    char ufrag[257];
    char password[257];
} rtc_ice_credentials_t;

#define RTC_MAX_REMOTE_CANDIDATES 32
struct rtc_ice_candidate {
    struct sockaddr_in endpoint;
    uint32_t priority;
    int tried;
    char ufrag[257];
};

struct rtc_source {
    struct rtc_context *context;
    char *id;
    char *name;
    rtc_source_info_t info;
    uint8_t *codec_config;
    char *fmtp;
    struct {
        uint8_t *data;
        size_t size;
    } parameter_sets[3];
    struct rtc_source *next;
};

struct rtc_track {
    rtc_session_t *session;
    rtc_source_t *source;
    char *id;
    char mid[32], requested_mid[32];
    char msid_stream_id[65], msid_track_id[65];
    uint8_t preferred_pt;
    int ready, notify_ready, receive_rtp, receive_pli;
    rtc_rtp_packetizer_config_t rtp;
    uint32_t timestamp_offset;
    uint64_t srtp_index;
    uint32_t rtcp_index, sent_rtp_packets, sent_rtp_octets;
    int sent_rtp, waiting_keyframe;
    struct rtc_track *next;
};

struct rtc_session {
    struct rtc_context *context;
    rtc_session_config_t config;
    rtc_callbacks_t callbacks;
    rtc_session_state_t state;
    struct rtc_track *tracks;
    uint32_t next_track_index;
    rtc_session_stats_t stats;
    struct rtc_dtls *dtls;
    struct rtc_media_keys *media_keys;
    uint32_t key_epoch;
    int dtls_client;
    uint8_t remote_fingerprint[32];
    char *local_sdp;
    char *remote_sdp;
    uint32_t ice_generation;
    uint64_t id;
    int ice_fd;
    struct rtc_tcp *direct_tcp;
    int listen_fd;
    struct sockaddr_in tcp_peer;    /* TCP 传输连接对端，active 源端口由内核分配。 */
    struct sockaddr_in tcp_expected; /* 信令公布的候选。 */
    int check_timer_fd;
    int ice_controlling, remote_candidates_ended, pair_selected;
    uint64_t consent_received_ms, consent_next_ms;
    struct rtc_ice_candidate candidates[RTC_MAX_REMOTE_CANDIDATES];
    size_t candidate_count;
    struct rtc_turn *turn;
    int relay_check;          /* 当前被检查或已提名的本地路径。 */
    int need_relay;           /* 直连检查已触发中继回退。 */
    int gather_fd;
    struct rtc_binding_probe *probes;
    size_t probe_count;
    uint64_t gather_deadline_ms;
    unsigned gather_attempt;
    uint64_t check_deadline_ms;
    unsigned check_attempts;
    int ice_prepared;
    uint16_t ice_port;
    char ice_ufrag[25];
    char ice_pwd[49];
    char host_candidate[256];
    char candidate_mid[32];
    int candidate_mline;
    char rtcp_cname[29];
    uint64_t rtcp_next_ms, media_capture_us, media_monotonic_us, media_ntp;
    struct sockaddr_storage remote_address;
    socklen_t remote_address_length;
    int has_remote_candidate;
    rtc_ice_credentials_t remote_ice;
    uint64_t ice_tie_breaker;
    int nominating;
    int check_succeeded;
    int nominated_relay;
    struct sockaddr_in nominated_peer;
    uint8_t last_stun_transaction[12];
    struct rtc_session *next;
};

struct rtc_context {
    int epoll_fd;
    int wake_fd;
    struct rtc_identity *identity;
    rtc_context_config_t config;
    uint64_t last_session_id;
    rtc_log_level_t log_level;
    rtc_log_cb log_callback;
    void *log_user_data;
    rtc_ice_server_t *ice_servers;
    size_t ice_server_count;
    struct sockaddr_in *stun_endpoints;
    size_t stun_endpoint_count;
    struct sockaddr_in turn_server;
    size_t turn_server_index;
    rtc_turn_credential_cb credential_cb;
    void *credential_user_data;
    struct rtc_source *sources;
    struct rtc_session *sessions;
};

/* 低三位区分会话 socket 和各类定时器，标签 0 留给 Context。 */
enum { RTC_EVENT_UDP, RTC_EVENT_TIMER, RTC_EVENT_GATHER, RTC_EVENT_TURN, RTC_EVENT_TURN_TCP, RTC_EVENT_ICE_TCP,
       RTC_EVENT_ACCEPT, RTC_EVENT_DTLS, RTC_EVENT_BITS = 3 };
static inline uint64_t rtc_event_tag(uint64_t id, unsigned kind)
{
    return (id << RTC_EVENT_BITS) | kind;
}

int rtc_track_init_sender(rtc_track_t *track);
unsigned rtc_track_clock_rate(const rtc_track_t *track);
void rtc_source_free_parameter_sets(rtc_source_t *source);
uint64_t rtc_now_ms(void);
void rtc_session_transition(rtc_session_t *session, rtc_session_state_t next,
                            const char *reason);
void rtc_log_write(rtc_context_t *context, uint64_t session_id, rtc_log_level_t level,
                   const char *module, const char *format, ...)
    __attribute__((format(printf, 5, 6)));

#define RTC_SESSION_LOG(s, level, module, ...) \
    rtc_log_write((s)->context, (s)->id, level, module, __VA_ARGS__)

#endif
