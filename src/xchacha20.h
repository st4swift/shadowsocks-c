#ifndef SS_XCHACHA20_H
#define SS_XCHACHA20_H

#include <stddef.h>
#include <stdint.h>

static constexpr size_t SS_XCHACHA20_KEY_LEN   = 32;
static constexpr size_t SS_XCHACHA20_NONCE_LEN = 24;
static constexpr size_t SS_XCHACHA20_TAG_LEN   = 16;

void ss_hchacha20(const uint8_t key[static 32],
                  const uint8_t nonce16[static 16],
                  uint8_t out_subkey[static 32]);

[[nodiscard]] bool ss_xchacha20_poly1305_seal(const uint8_t key[static 32],
                                              const uint8_t nonce24[static 24],
                                              const uint8_t *aad, size_t aad_len,
                                              const uint8_t *plain, size_t plain_len,
                                              uint8_t *cipher_out,
                                              uint8_t tag_out[static 16]);

[[nodiscard]] bool ss_xchacha20_poly1305_open(const uint8_t key[static 32],
                                              const uint8_t nonce24[static 24],
                                              const uint8_t *aad, size_t aad_len,
                                              const uint8_t *cipher, size_t cipher_len,
                                              const uint8_t tag[static 16],
                                              uint8_t *plain_out);

#endif /* SS_XCHACHA20_H */
