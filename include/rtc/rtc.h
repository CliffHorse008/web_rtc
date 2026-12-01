#ifndef RTC_RTC_H
#define RTC_RTC_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* 不透明对象。调用方只能通过本文件声明的函数访问对象。 */
typedef struct rtc_context rtc_context_t;
typedef struct rtc_session rtc_session_t;
typedef struct rtc_source rtc_source_t;
typedef struct rtc_track rtc_track_t;

/* 所有公共函数统一返回值。RTC_OK 表示成功，负数表示失败。 */
typedef enum {
    RTC_OK = 0,
    RTC_EINVAL = -1,
    RTC_ENOMEM = -2,
    RTC_ESTATE = -3,
    RTC_EBUSY = -4,
    RTC_EAGAIN = -5,
    RTC_ENOTFOUND = -6,
    RTC_ETIMEOUT = -7,
    RTC_EPROTO = -8,
    RTC_ESECURITY = -9,
    RTC_EUNSUPPORTED = -10,
    RTC_EIO = -11
} rtc_status_t;

/* SDP 协商角色。发送端可以主动发 Offer，也可以接收 Offer 后返回 Answer。 */
typedef enum {
    RTC_ROLE_OFFERER = 0,
    RTC_ROLE_ANSWERER = 1
} rtc_role_t;

/* 媒体安全模式。明文和预置密钥仅用于自研对端或内部联调。 */
typedef enum {
    RTC_SECURITY_PLAINTEXT = 0,
    RTC_SECURITY_PRESHARED_SRTP = 1,
    RTC_SECURITY_DTLS_SRTP = 2
} rtc_security_mode_t;

typedef enum {
    RTC_MEDIA_VIDEO = 0,
    RTC_MEDIA_AUDIO = 1
} rtc_media_type_t;

typedef enum {
    RTC_CODEC_H264 = 0,
    RTC_CODEC_H265 = 1,
    RTC_CODEC_AAC = 2,
    RTC_CODEC_OPUS = 3
} rtc_codec_t;

typedef enum {
    RTC_SDP_OFFER = 0,
    RTC_SDP_ANSWER = 1
} rtc_sdp_type_t;

/* Session 生命周期状态。状态变化通过 rtc_callbacks_t 回调通知。 */
typedef enum {
    RTC_SESSION_NEW = 0,
    RTC_SESSION_WAITING_REMOTE_DESCRIPTION,
    RTC_SESSION_GATHERING,
    RTC_SESSION_CHECKING,
    RTC_SESSION_DTLS,
    RTC_SESSION_CONNECTED,
    RTC_SESSION_DISCONNECTED,
    RTC_SESSION_FAILED,
    RTC_SESSION_CLOSED
} rtc_session_state_t;

typedef enum {
    RTC_ICE_SERVER_STUN = 0,
    RTC_ICE_SERVER_TURN = 1
} rtc_ice_server_type_t;

typedef enum {
    RTC_ICE_TRANSPORT_UDP = 0,
    RTC_ICE_TRANSPORT_TCP = 1,
    RTC_ICE_TRANSPORT_TLS = 2
} rtc_ice_transport_t;

/* 候选路径策略。ALL 先尝试 Host，失败后自动申请 TURN/UDP。 */
typedef enum {
    RTC_ICE_POLICY_ALL = 0,
    RTC_ICE_POLICY_RELAY = 1
} rtc_ice_policy_t;

typedef enum {
    RTC_SRTP_AES128_CM_SHA1_80 = 0,
    RTC_SRTP_AES128_GCM_SHA256_80 = 1
} rtc_srtp_profile_t;

/* 编码帧标志。关键帧必须设置 RTC_FRAME_KEY，参数集变化时设置 RTC_FRAME_CONFIG。 */
typedef enum {
    RTC_FRAME_KEY = 1u << 0,
    RTC_FRAME_CONFIG = 1u << 1,
    RTC_FRAME_DISCONTINUITY = 1u << 2
} rtc_frame_flags_t;

/* STUN/TURN 服务地址。host 字符串由调用方持有，配置调用返回后库会复制。 */
typedef struct {
    rtc_ice_server_type_t type;
    rtc_ice_transport_t transport;
    const char *host;
    uint16_t port;
    uint32_t priority;
} rtc_ice_server_t;

/* TURN 短期凭证回调。返回 0 表示成功，凭证有效期使用毫秒时间戳。 */
typedef int (*rtc_turn_credential_cb)(
    const char *server_host,
    uint16_t server_port,
    char *username,
    size_t username_size,
    char *password,
    size_t password_size,
    uint64_t *expire_at_ms,
    void *user_data
);

/* 媒体源编码格式和 RTP 必需参数。codec_config 内容由具体编码格式决定。 */
typedef struct {
    rtc_media_type_t media_type;
    rtc_codec_t codec;
    uint32_t clock_rate;
    uint16_t channels;
    uint32_t width;
    uint32_t height;
    uint32_t fps;
    uint32_t bitrate;
    uint8_t payload_type;
    const uint8_t *codec_config;
    size_t codec_config_size;
    const char *fmtp;
} rtc_media_format_t;

/* 设备上的一个稳定媒体源，例如前摄、后摄或麦克风。 */
typedef struct {
    const char *source_id;
    const char *source_name;
    rtc_media_format_t format;
} rtc_source_config_t;

/* 已编码媒体帧。调用返回后 data 可以立即复用，库会复制所需数据。 */
typedef struct {
    const uint8_t *data;
    size_t size;
    uint64_t timestamp;
    uint32_t timestamp_rate;
    uint32_t flags;
} rtc_encoded_frame_t;

/* Session 创建参数。bundle 和 rtcp_mux 建议保持为 1。 */
typedef struct {
    rtc_role_t role;
    rtc_security_mode_t security_mode;
    int trickle_ice;
    int rtcp_mux;
    int bundle;
    rtc_ice_policy_t ice_policy; /* RELAY 仅使用设备主动申请到的 TURN relay。 */
    uint32_t ice_timeout_ms; /* STUN 地址收集与对端检查各自的超时，0 表示 5000 ms。 */
    uint32_t dtls_timeout_ms;
} rtc_session_config_t;

typedef struct {
    uint32_t key_epoch;
    uint64_t valid_from_ms;
    uint64_t valid_until_ms;
} rtc_srtp_key_info_t;

/* Session 异步回调。回调在 Context 事件线程中执行，不应长时间阻塞。 */
typedef struct {
    /* 本地 Offer 或 Answer 已生成，sdp 仅在回调期间有效。 */
    void (*on_local_description)(
        rtc_session_t *session, rtc_sdp_type_t type,
        const char *sdp, void *user_data);
    /* Host 在创建本地描述时上报。srflx 在 epoll 驱动收到 STUN 映射后上报，
     * 宿主应通过 Trickle 信令转发给对端。candidate 仅在回调期间有效。 */
    void (*on_local_candidate)(
        rtc_session_t *session, const char *mid, int mline_index,
        const char *candidate, void *user_data);
    /* Session 状态发生变化。 */
    void (*on_state_changed)(
        rtc_session_t *session, rtc_session_state_t state, void *user_data);
    /* Track 已经可以发送或暂时不可发送。 */
    void (*on_track_state_changed)(
        rtc_track_t *track, int ready, void *user_data);
    /* 对端发送 PLI 或首帧需要关键帧时触发。 */
    void (*on_need_keyframe)(rtc_track_t *track, void *user_data);
    /* 发生不可恢复错误。message 仅在回调期间有效。 */
    void (*on_error)(
        rtc_session_t *session, int error_code,
        const char *message, void *user_data);
    void *user_data;
} rtc_callbacks_t;

/* 会话统计。字符串字段由库填充，调用方无需释放。 */
typedef struct {
    uint64_t session_create_ms;
    uint64_t local_description_ms;
    uint64_t first_candidate_ms;
    uint64_t ice_connected_ms;
    uint64_t dtls_connected_ms;
    uint64_t first_rtp_ms;
    uint64_t bytes_sent;
    uint64_t packets_sent;
    uint64_t packets_lost;
    uint64_t retransmissions;
    char selected_local_candidate[128];
    char selected_remote_candidate[128];
} rtc_session_stats_t;

typedef struct {
    rtc_media_type_t media_type;
    rtc_codec_t codec;
    uint32_t clock_rate;
    uint16_t channels;
    uint32_t width;
    uint32_t height;
    uint32_t fps;
    uint32_t bitrate;
    uint8_t payload_type;
    const uint8_t *codec_config;
    size_t codec_config_size;
    const char *fmtp;
} rtc_source_info_t;

/* 级别按详细程度递增，INFO 同时包含 WARN 和 ERROR。 */
typedef enum {
    RTC_LOG_ERROR = 0,
    RTC_LOG_WARN,
    RTC_LOG_INFO,
    RTC_LOG_DEBUG
} rtc_log_level_t;

typedef struct {
    uint64_t monotonic_ms;  /* CLOCK_MONOTONIC 毫秒，用于计算阶段耗时。 */
    uint64_t session_id;    /* 在本 Context 内唯一，0 表示 Context 自身。 */
    rtc_log_level_t level;
    const char *module;     /* 例如 session、sdp、ice、stun。 */
    const char *message;
} rtc_log_record_t;

/* 在触发事件的 API 或 epoll 驱动线程同步调用；需要异步保存时请复制内容。 */
typedef void (*rtc_log_cb)(const rtc_log_record_t *record, void *user_data);

/* Context 配置。库内部使用 Linux epoll，不使用 poll。 */
typedef struct {
    size_t max_sessions;
    size_t max_sources;
    size_t max_tracks_per_session;
    void *user_data;
} rtc_context_config_t;

/* 创建和销毁全局 Context。销毁前必须关闭其下所有 Session 和 Source。 */
rtc_context_t *rtc_context_create(const rtc_context_config_t *config);
void rtc_context_destroy(rtc_context_t *context);

/* 在 Context 所在线程注册或替换日志接收器，callback 为 NULL 时注销。
 * 默认关闭。user_data 由宿主持有至注销。回调应尽快返回，避免重入库。
 * 传入无效级别返回 RTC_EINVAL，保留原配置。 */
int rtc_context_set_log_callback(rtc_context_t *context, rtc_log_level_t level,
                                 rtc_log_cb callback, void *user_data);

/* 驱动一次 epoll 事件循环，timeout_ms 为 epoll_wait 超时时间。 */
int rtc_context_run_once(rtc_context_t *context, int timeout_ms);
/* 唤醒正在等待 epoll 事件的线程。 */
void rtc_context_wakeup(rtc_context_t *context);
/* 获取内部 epoll fd，供宿主统一管理事件循环。调用方不得关闭该 fd。 */
int rtc_context_get_epoll_fd(rtc_context_t *context);

/* 配置服务器并复制 host，传入 NULL 和数量 0 可清空。配置时同步解析
 * STUN/UDP 的 IPv4 地址（端口 0 取 3478），解析失败写日志并跳过。
 * TURN/UDP 在会话创建时按 priority 选择，并通过 credential_cb 获取长期凭证。
 * 新配置在下次启动候选收集时生效，进行中的探测使用原地址。 */
int rtc_context_set_ice_servers(
    rtc_context_t *context,
    const rtc_ice_server_t *servers,
    size_t server_count,
    rtc_turn_credential_cb credential_cb,
    void *user_data);

/* 注册、注销和查询设备媒体源。 */
int rtc_source_register(
    rtc_context_t *context,
    const rtc_source_config_t *config,
    rtc_source_t **source);
int rtc_source_unregister(rtc_source_t *source);
int rtc_source_get_info(rtc_source_t *source, rtc_source_info_t *info);

/* 在 Context 驱动线程同步投递一个编码帧，timestamp_rate 必须大于零。
 * 返回后可复用 data。暂无可发送轨道时返回 RTC_EAGAIN。多会话中某一路失败时，
 * 其余会话可能已收到该帧，宿主应继续投递下一帧。 */
int rtc_source_push_frame(
    rtc_source_t *source, const rtc_encoded_frame_t *frame);

/* 创建、关闭和销毁一次媒体会话。 */
rtc_session_t *rtc_session_create(
    rtc_context_t *context,
    const rtc_session_config_t *config,
    const rtc_callbacks_t *callbacks);
void rtc_session_close(rtc_session_t *session);
void rtc_session_destroy(rtc_session_t *session);

/* 为 Session 选择一路或多路媒体源。建立连接后增删源需要重新协商。 */
int rtc_session_add_source(
    rtc_session_t *session, rtc_source_t *source, rtc_track_t **track);
int rtc_session_remove_track(rtc_session_t *session, rtc_track_t *track);
const char *rtc_track_get_id(rtc_track_t *track);
const char *rtc_track_get_mid(rtc_track_t *track);
rtc_media_type_t rtc_track_get_media_type(rtc_track_t *track);
int rtc_track_request_keyframe(rtc_track_t *track);

/* Offer/Answer 和 Trickle ICE 信令接口。 */
int rtc_session_create_offer(rtc_session_t *session);
int rtc_session_set_remote_description(
    rtc_session_t *session, rtc_sdp_type_t type, const char *sdp);
int rtc_session_create_answer(rtc_session_t *session);
/* 传入远端 IPv4 UDP 候选。SDP 未就绪时暂存最近一路候选，
 * 双方描述就绪后异步执行认证检查，结果通过状态回调通知。 */
int rtc_session_add_remote_candidate(
    rtc_session_t *session, const char *mid, int mline_index,
    const char *candidate);
int rtc_session_end_remote_candidates(rtc_session_t *session);
int rtc_session_restart_ice(rtc_session_t *session);

/* 为自研对端注入预共享 SRTP 密钥。标准 WebRTC 应使用 RTC_SECURITY_DTLS_SRTP。 */
int rtc_session_set_srtp_key(
    rtc_session_t *session, rtc_srtp_profile_t profile,
    const uint8_t *master_key, size_t master_key_size,
    const uint8_t *master_salt, size_t master_salt_size,
    const rtc_srtp_key_info_t *key_info);

/* 读取当前 Session 的统计信息。 */
int rtc_session_get_stats(
    rtc_session_t *session, rtc_session_stats_t *stats);

#ifdef __cplusplus
}
#endif

#endif /* RTC_RTC_H */
