#ifndef SS_BASE64_H
#define SS_BASE64_H

#include <stddef.h>
#include <stdint.h>

[[nodiscard]] bool ss_base64_decode(const char *in, size_t in_len,
                                    uint8_t *out, size_t out_cap, size_t *out_len);

[[nodiscard]] bool ss_base64_encode(const uint8_t *in, size_t in_len,
                                    char *out, size_t out_cap, size_t *out_len);

#endif /* SS_BASE64_H */
