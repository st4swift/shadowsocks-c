#ifndef SS_LOG_H
#define SS_LOG_H

#include <stdarg.h>
#include <stdint.h>

typedef enum : uint8_t {
    SS_LOG_DEBUG = 0,
    SS_LOG_INFO  = 1,
    SS_LOG_WARN  = 2,
    SS_LOG_ERROR = 3,
} ss_log_level_t;

void ss_log_set_level(ss_log_level_t level);
[[nodiscard]] ss_log_level_t ss_log_get_level(void);
void ss_log_msg(ss_log_level_t level, const char *fmt, ...)
    __attribute__((format(printf, 2, 3)));

#define LOG_D(...) ss_log_msg(SS_LOG_DEBUG, __VA_ARGS__)
#define LOG_I(...) ss_log_msg(SS_LOG_INFO,  __VA_ARGS__)
#define LOG_W(...) ss_log_msg(SS_LOG_WARN,  __VA_ARGS__)
#define LOG_E(...) ss_log_msg(SS_LOG_ERROR, __VA_ARGS__)

#endif /* SS_LOG_H */
