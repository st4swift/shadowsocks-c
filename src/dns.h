#ifndef SS_DNS_H
#define SS_DNS_H

#include "evloop.h"

#include <stddef.h>
#include <stdint.h>
#include <sys/socket.h>

static constexpr size_t SS_DNS_MAX_ADDRS = 8;

typedef struct ss_dns ss_dns_t;
typedef struct ss_dns_req ss_dns_req_t;

typedef void (*ss_dns_cb_t)(int status,
                            const struct sockaddr_storage *addrs,
                            const socklen_t *addr_lens,
                            size_t naddrs,
                            void *udata);

[[nodiscard]] ss_dns_t *ss_dns_create(ss_evloop_t *loop, int num_workers, bool ipv6_first);
void ss_dns_destroy(ss_dns_t *dns);

[[nodiscard]] ss_dns_req_t *ss_dns_resolve(ss_dns_t *dns,
                                           const char *host,
                                           uint16_t port,
                                           int socktype,
                                           ss_dns_cb_t cb,
                                           void *udata);

void ss_dns_cancel(ss_dns_req_t *req);

#endif /* SS_DNS_H */
