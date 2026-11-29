#include "base64.h"

[[nodiscard]] static int b64_val(unsigned char c) {
    if (c >= 'A' && c <= 'Z') return (int)(c - 'A');
    if (c >= 'a' && c <= 'z') return (int)(c - 'a' + 26);
    if (c >= '0' && c <= '9') return (int)(c - '0' + 52);
    if (c == '+') return 62;
    if (c == '/') return 63;
    return -1;
}

bool ss_base64_decode(const char *in, size_t in_len,
                      uint8_t *out, size_t out_cap, size_t *out_len) {
    if (in == nullptr || out == nullptr || out_len == nullptr ||
        in_len == 0 || (in_len % 4) != 0) {
        return false;
    }

    size_t pad = 0;
    if (in[in_len - 1] == '=') pad++;
    if (in[in_len - 2] == '=') pad++;

    size_t expected = (in_len / 4) * 3 - pad;
    if (expected > out_cap) {
        return false;
    }

    size_t j = 0;
    for (size_t i = 0; i < in_len; i += 4) {
        int a = b64_val((unsigned char)in[i]);
        int b = b64_val((unsigned char)in[i + 1]);
        if (a < 0 || b < 0) {
            return false;
        }

        bool is_last = (i + 4 == in_len);
        if (is_last && pad == 2) {
            if (in[i + 2] != '=' || in[i + 3] != '=' || (b & 0x0F) != 0) {
                return false;
            }
            out[j++] = (uint8_t)((a << 2) | (b >> 4));
        } else if (is_last && pad == 1) {
            int c = b64_val((unsigned char)in[i + 2]);
            if (c < 0 || in[i + 3] != '=' || (c & 0x03) != 0) {
                return false;
            }
            out[j++] = (uint8_t)((a << 2) | (b >> 4));
            out[j++] = (uint8_t)(((b & 0x0F) << 4) | (c >> 2));
        } else {
            int c = b64_val((unsigned char)in[i + 2]);
            int d = b64_val((unsigned char)in[i + 3]);
            if (c < 0 || d < 0) {
                return false;
            }
            out[j++] = (uint8_t)((a << 2) | (b >> 4));
            out[j++] = (uint8_t)(((b & 0x0F) << 4) | (c >> 2));
            out[j++] = (uint8_t)(((c & 0x03) << 6) | d);
        }
    }

    *out_len = j;
    return true;
}

bool ss_base64_encode(const uint8_t *in, size_t in_len,
                      char *out, size_t out_cap, size_t *out_len) {
    static constexpr char tbl[65] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

    if (in == nullptr || out == nullptr) {
        return false;
    }
    size_t needed = ((in_len + 2) / 3) * 4;
    if (out_cap < needed + 1) {
        return false;
    }

    size_t j = 0;
    for (size_t i = 0; i < in_len; i += 3) {
        uint32_t v = ((uint32_t)in[i]) << 16;
        if (i + 1 < in_len) v |= ((uint32_t)in[i + 1]) << 8;
        if (i + 2 < in_len) v |= (uint32_t)in[i + 2];

        out[j++] = tbl[(v >> 18) & 0x3FU];
        out[j++] = tbl[(v >> 12) & 0x3FU];
        out[j++] = (i + 1 < in_len) ? tbl[(v >> 6) & 0x3FU] : '=';
        out[j++] = (i + 2 < in_len) ? tbl[v & 0x3FU] : '=';
    }
    out[j] = '\0';
    if (out_len != nullptr) {
        *out_len = j;
    }
    return true;
}
