#include "core/rtc_internal.h"

#include <errno.h>
#include <stdarg.h>
#include <stdio.h>
#include <time.h>

uint64_t rtc_now_ms(void)
{
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0;
    }
    return (uint64_t)ts.tv_sec * 1000u + (uint64_t)ts.tv_nsec / 1000000u;
}

int rtc_context_set_log_callback(rtc_context_t *context, rtc_log_level_t level,
                                 rtc_log_cb callback, void *user_data)
{
    if (!context || level < RTC_LOG_ERROR || level > RTC_LOG_DEBUG) return RTC_EINVAL;
    context->log_level = level;
    context->log_callback = callback;
    context->log_user_data = callback ? user_data : NULL;
    if (callback) rtc_log_write(context, 0, RTC_LOG_INFO, "context", "库版本 version=%s", rtc_get_version());
    return RTC_OK;
}

void rtc_log_write(rtc_context_t *context, uint64_t session_id, rtc_log_level_t level,
                   const char *module, const char *format, ...)
{
    char message[384];
    va_list args;
    if (!context->log_callback || level > context->log_level) return;

    /* 回调可写文件或调用系统 API，保护业务路径原有的 errno。 */
    int saved_errno = errno;
    va_start(args, format);
    vsnprintf(message, sizeof(message), format, args);
    va_end(args);
    rtc_log_record_t record = {rtc_now_ms(), session_id, level, module, message};
    context->log_callback(&record, context->log_user_data);
    errno = saved_errno;
}

void rtc_session_transition(rtc_session_t *session, rtc_session_state_t next,
                            const char *reason)
{
    static const char *const names[] = {
        "NEW", "WAITING_REMOTE_DESCRIPTION", "GATHERING", "CHECKING", "DTLS",
        "CONNECTED", "DISCONNECTED", "FAILED", "CLOSED"
    };
    if ((unsigned)next >= sizeof(names) / sizeof(names[0]) ||
        (unsigned)session->state >= sizeof(names) / sizeof(names[0])) {
        RTC_SESSION_LOG(session, RTC_LOG_ERROR, "session", "无效状态 current=%d next=%d",
                        session->state, next);
        return;
    }
    if (next == session->state) return;
    RTC_SESSION_LOG(session, RTC_LOG_INFO, "session", "%s -> %s (%s)",
                    names[session->state], names[next], reason);
    session->state = next;
    if (session->callbacks.on_state_changed) {
        session->callbacks.on_state_changed(session, next, session->callbacks.user_data);
    }
}
