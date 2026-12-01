#ifndef RTC_RTC_H
#define RTC_RTC_H

#include <stddef.h>
#include <stdint.h>

/* 头文件对应的库版本，格式为主版本.次版本.修订版本。 */
#define RTC_VERSION "0.1.0"

#ifdef __cplusplus
extern "C" {
#endif

/* 查询实际链接的库版本。返回的字符串具有静态生命周期，由库持有。 */
const char *rtc_get_version(void);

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

/* 明文用于内部联调。标准拉流使用 DTLS-SRTP，通过宿主可信信令校验 SHA-256
 * 指纹，握手成功后才发送加密 RTP。预共享模式用于自研对端的带外密钥交换。 */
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
    RTC_ICE_TRANSPORT_TCP = 1, /* 设备至 TURN 服务的控制报文和媒体均走 TCP。 */
    RTC_ICE_TRANSPORT_TLS = 2
} rtc_ice_transport_t;

/* 候选路径策略。默认直连路径优先，配置中继后可回退至 TURN。 */
typedef enum {
    RTC_ICE_POLICY_ALL = 0,
    RTC_ICE_POLICY_RELAY = 1
} rtc_ice_policy_t;

/* 直连媒体的 ICE-TCP 角色与 SDP Offer/Answer 角色独立。两端分别使用 active 和 passive。 */
typedef enum {
    RTC_ICE_TCP_DISABLED = 0, /* 默认使用 UDP 候选，可按服务器配置走 TURN/TCP。 */
    RTC_ICE_TCP_ACTIVE,       /* 主动连接对端公布的 passive TCP 端口。 */
    RTC_ICE_TCP_PASSIVE       /* 监听本地 TCP 端口，接受对端 active 连接。 */
} rtc_ice_tcp_mode_t;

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

/* STUN/TURN 服务地址。host 可填 IPv4 地址或具有 IPv4 记录的域名，配置时复制。 */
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
    uint32_t dtls_timeout_ms; /* ICE 提名后的 DTLS 握手总时限，0 表示 10000 ms。 */
    rtc_ice_tcp_mode_t direct_tcp; /* 直连 TCP 专用模式，配合 RTC_ICE_POLICY_ALL。 */
} rtc_session_config_t;

typedef struct {
    uint32_t key_epoch;       /* 同 Session 单调递增，每一代使用独立新密钥。 */
    uint64_t valid_from_ms;   /* UNIX 毫秒，0 表示立即生效。未到时间返回 RTC_EAGAIN。 */
    uint64_t valid_until_ms;  /* UNIX 毫秒，0 表示由宿主负责轮换。 */
} rtc_srtp_key_info_t;

typedef struct {
    uint8_t key[16];
    uint8_t salt[14];
} rtc_srtp_master_t;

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
    /* 视频轨首次可发、对端发送 PLI 或宿主显式请求时触发。
     * 宿主应通知该轨对应的编码器尽快输出关键帧。 */
    void (*on_need_keyframe)(rtc_track_t *track, void *user_data);
    /* 发生不可恢复错误。message 仅在回调期间有效。 */
    void (*on_error)(
        rtc_session_t *session, int error_code,
        const char *message, void *user_data);
    void *user_data;
    /* 注册后为所选音视频格式协商接收能力。逐包上报完整明文 RTP（含包头、
     * 扩展和填充），ssrc 区分远端流。data 仅在回调期间有效，异步使用请复制。 */
    void (*on_rtp_packet)(rtc_session_t *session, rtc_media_type_t media, rtc_codec_t codec,
                          uint32_t ssrc, const uint8_t *data, size_t size, void *user_data);
    /* 已通过传输校验的完整 RTCP 数据报，可包含多个子包。上层可读取 RR、NACK 等。
     * data 仅在回调期间有效。PLI 另通过 on_need_keyframe 通知对应视频轨。 */
    void (*on_rtcp_packet)(rtc_session_t *session, const uint8_t *data, size_t size, void *user_data);
} rtc_callbacks_t;

/* 会话统计。字符串字段由库填充，调用方无需释放。 */
typedef struct {
    uint64_t session_create_ms;
    uint64_t local_description_ms;
    uint64_t first_candidate_ms;
    uint64_t ice_connected_ms;
    uint64_t dtls_connected_ms; /* 指纹校验并启用 SRTP 的单调毫秒时间。 */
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
 * 注册 INFO 或 DEBUG 回调时同步输出一条库版本日志。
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
 * TURN 支持 UDP 和 TCP，优先选择 priority 较大的服务。开始收集时通过
 * credential_cb 获取凭证。TURN/TCP 向对端公告 UDP relay 候选。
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
 * 同步的音视频源使用同一采集时间原点，各轨以自己的 timestamp_rate 表示时间。
 * 加密视频从关键帧起播。H.264 需提供 SPS/PPS，H.265 需提供 VPS/SPS/PPS。
 * 可将 Annex-B 参数集放在 codec_config、单独配置帧或关键帧中，库会缓存补齐。
 * 返回后可复用 data。暂无可发送轨道或 TCP 发送队列已满时返回 RTC_EAGAIN。
 * TCP 队列以 RTP 包为单位，帧的部分分片可能已经投递。多会话中某一路失败时，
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

/* 为 Session 选择一路或多路媒体源。可在首轮协商前添加，或在 Answerer
 * 收到首个 Offer 后添加。已连接会话可通过重新建连更新媒体源选择。 */
int rtc_session_add_source(
    rtc_session_t *session, rtc_source_t *source, rtc_track_t **track);
/* Answerer 将媒体源绑定到远端 Offer 的指定 MID。可在收到 Offer 后选择。
 * 用 rtc_session_add_source() 时，库按媒体格式匹配可用的媒体段。 */
int rtc_session_add_source_for_mid(
    rtc_session_t *session, rtc_source_t *source, const char *mid, rtc_track_t **track);
int rtc_session_remove_track(rtc_session_t *session, rtc_track_t *track);
/* 生成本地 Offer 或 Answer 前设置该轨的 SDP MSID，库复制两个字符串。
 * 每个 ID 为 1 至 64 个 SDP token 字符。多轨可共用 stream_id，
 * track_id 在同一会话内唯一。stream_id 为 "-" 表示不归属媒体流。
 * 两个参数均为 NULL 时恢复默认 ID。已生成本地 SDP 时返回 RTC_ESTATE。 */
int rtc_track_set_msid(rtc_track_t *track, const char *stream_id, const char *track_id);

/* 返回库内部轨道 ID，供宿主管理 Track。 */
const char *rtc_track_get_id(rtc_track_t *track);
/* Answerer 生成 Answer 后可读取实际协商的远端 MID。返回值归 Track 所有。 */
const char *rtc_track_get_mid(rtc_track_t *track);
rtc_media_type_t rtc_track_get_media_type(rtc_track_t *track);
int rtc_track_request_keyframe(rtc_track_t *track);

/* Offer/Answer 和 Trickle ICE 信令接口。 */
int rtc_session_create_offer(rtc_session_t *session);
int rtc_session_set_remote_description(
    rtc_session_t *session, rtc_sdp_type_t type, const char *sdp);
int rtc_session_create_answer(rtc_session_t *session);
/* 传入远端 IPv4 候选。直连 TCP 模式要求 TCP 候选携带互补的 tcptype，
 * 其他模式接收 UDP 候选。SDP 未就绪时按当前代次缓存候选，
 * 双方描述就绪后异步执行认证检查，结果通过状态回调通知。 */
int rtc_session_add_remote_candidate(
    rtc_session_t *session, const char *mid, int mline_index,
    const char *candidate);
int rtc_session_end_remote_candidates(rtc_session_t *session);
int rtc_session_restart_ice(rtc_session_t *session);

/* 自研对端用可信信令带外交换密钥。在 Context 线程调用。
 * 支持 RTC_SRTP_AES128_CM_SHA1_80。单密钥接口只启用发送方向。
 * RTC_ENABLE_DTLS 裁掉后返回 RTC_EUNSUPPORTED。 */
int rtc_session_set_srtp_key(
    rtc_session_t *session, rtc_srtp_profile_t profile,
    const uint8_t *master_key, size_t master_key_size,
    const uint8_t *master_salt, size_t master_salt_size,
    const rtc_srtp_key_info_t *key_info);
/* 安装独立发送和接收密钥。tx 是设备发送方向，rx 是设备接收方向。
 * 换钥在调用成功时生效，双方由宿主协调切换。可以令 rx 为 NULL，只启用发送。 */
int rtc_session_set_srtp_keys(rtc_session_t *session, rtc_srtp_profile_t profile,
                             const rtc_srtp_master_t *tx, const rtc_srtp_master_t *rx,
                             const rtc_srtp_key_info_t *key_info);

/* 读取当前 Session 的统计信息。 */
int rtc_session_get_stats(
    rtc_session_t *session, rtc_session_stats_t *stats);

#ifdef __cplusplus
}
#endif

#endif /* RTC_RTC_H */
