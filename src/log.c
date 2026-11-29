#include "log.h"

#include <pthread.h>
#include <stdio.h>
#include <time.h>

static ss_log_level_t g_log_level = SS_LOG_INFO;
static pthread_mutex_t g_log_mu = PTHREAD_MUTEX_INITIALIZER;

[[nodiscard]] static const char *level_str(ss_log_level_t level) {
    switch (level) {
    case SS_LOG_DEBUG: return "DEBUG";
    case SS_LOG_INFO:  return "INFO ";
    case SS_LOG_WARN:  return "WARN ";
    case SS_LOG_ERROR: return "ERROR";
    default:           return "?????";
    }
}

void ss_log_set_level(ss_log_level_t level) {
    pthread_mutex_lock(&g_log_mu);
    g_log_level = level;
    pthread_mutex_unlock(&g_log_mu);
}

ss_log_level_t ss_log_get_level(void) {
    pthread_mutex_lock(&g_log_mu);
    ss_log_level_t lvl = g_log_level;
    pthread_mutex_unlock(&g_log_mu);
    return lvl;
}

void ss_log_msg(ss_log_level_t level, const char *fmt, ...) {
    pthread_mutex_lock(&g_log_mu);
    if (level < g_log_level) {
        pthread_mutex_unlock(&g_log_mu);
        return;
    }

    time_t now = time(nullptr);
    struct tm tm_now = {};
    localtime_r(&now, &tm_now);

    char ts[32] = {};
    strftime(ts, sizeof(ts), "%Y-%m-%d %H:%M:%S", &tm_now);

    fprintf(stderr, "%s [%s] ", ts, level_str(level));

    va_list ap;
    va_start(ap, fmt);
    vfprintf(stderr, fmt, ap);
    va_end(ap);

    fputc('\n', stderr);
    fflush(stderr);
    pthread_mutex_unlock(&g_log_mu);
}
