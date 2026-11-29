#ifndef SS_ADDR_H
#define SS_ADDR_H

#include <netinet/in.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/socket.h>

typedef enum : uint8_t {
    SS_ATYP_IPV4   = 0x01,
    SS_ATYP_DOMAIN = 0x03,
    SS_ATYP_IPV6   = 0x04,
} ss_atyp_t;

static_assert(sizeof(ss_atyp_t) == 1);
static constexpr size_t SS_ADDR_MAX_HEADER_LEN = 1 + 1 + 255 + 2;

typedef enum : int8_t {
    SS_ADDR_INVALID    = -1,
    SS_ADDR_INCOMPLETE =  0,
    SS_ADDR_OK         =  1,
} ss_addr_status_t;

typedef struct {
    ss_atyp_t atyp;
    union {
        struct in_addr ipv4;
        struct in6_addr ipv6;
        char domain[256];
    } host;
    uint8_t domain_len;
    uint16_t port; /* host byte order */
} ss_addr_t;

[[nodiscard]] ss_addr_status_t ss_addr_parse(const uint8_t *buf, size_t len,
                                             ss_addr_t *out, size_t *consumed);

[[nodiscard]] bool ss_addr_serialize(const ss_addr_t *addr,
                                     uint8_t *out, size_t out_cap, size_t *written);

[[nodiscard]] bool ss_addr_from_sockaddr(const struct sockaddr *sa, ss_addr_t *out);

[[nodiscard]] bool ss_addr_to_sockaddr(const ss_addr_t *addr,
                                       struct sockaddr_storage *ss, socklen_t *ss_len);

void ss_addr_format(const ss_addr_t *addr, char *buf, size_t buf_len);
void ss_sockaddr_format(const struct sockaddr *sa, char *buf, size_t buf_len);

#endif /* SS_ADDR_H */
