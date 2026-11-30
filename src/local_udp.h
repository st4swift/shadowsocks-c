#ifndef SS_LOCAL_UDP_H
#define SS_LOCAL_UDP_H

#include "crypto.h"
#include "dns.h"
#include "evloop.h"
#include "replay.h"

#include <stddef.h>
#include <stdint.h>
#include <sys/socket.h>

typedef struct ss_local_udp ss_local_udp_t;

[[nodiscard]] ss_local_udp_t *ss_local_udp_create(ss_evloop_t *loop,
                                                  ss_dns_t *dns,
                                                  const ss_crypto_t *crypto,
                                                  ss_replay_filter_t *replay,
                                                  const char *local_addr,
                                                  uint16_t local_port,
                                                  const char *remote_host,
                                                  uint16_t remote_port,
                                                  int timeout_sec,
                                                  size_t max_sessions);

void ss_local_udp_destroy(ss_local_udp_t *udp);
void ss_local_udp_tick(ss_local_udp_t *udp, uint64_t now_ms);

[[nodiscard]] uint16_t ss_local_udp_port(const ss_local_udp_t *udp);
[[nodiscard]] bool ss_local_udp_bound_addr(const ss_local_udp_t *udp,
                                           struct sockaddr_storage *out_sa,
                                           socklen_t *out_len);

#endif /* SS_LOCAL_UDP_H */
