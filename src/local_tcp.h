#ifndef SS_LOCAL_TCP_H
#define SS_LOCAL_TCP_H

#include "crypto.h"
#include "dns.h"
#include "evloop.h"
#include "local_udp.h"
#include "replay.h"

#include <stddef.h>
#include <stdint.h>

typedef struct ss_local_tcp ss_local_tcp_t;

[[nodiscard]] ss_local_tcp_t *ss_local_tcp_create(ss_evloop_t *loop,
                                                  ss_dns_t *dns,
                                                  const ss_crypto_t *crypto,
                                                  ss_replay_filter_t *replay,
                                                  ss_local_udp_t *local_udp,
                                                  const char *local_addr,
                                                  uint16_t local_port,
                                                  uint16_t http_port,
                                                  const char *remote_host,
                                                  uint16_t remote_port,
                                                  int timeout_sec,
                                                  size_t max_conns);

void ss_local_tcp_destroy(ss_local_tcp_t *srv);
void ss_local_tcp_tick(ss_local_tcp_t *srv, uint64_t now_ms);

[[nodiscard]] uint16_t ss_local_tcp_port(const ss_local_tcp_t *srv);
[[nodiscard]] uint16_t ss_local_tcp_http_port(const ss_local_tcp_t *srv);

#endif /* SS_LOCAL_TCP_H */
