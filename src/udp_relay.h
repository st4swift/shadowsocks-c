#ifndef SS_UDP_RELAY_H
#define SS_UDP_RELAY_H

#include "crypto.h"
#include "dns.h"
#include "evloop.h"
#include "replay.h"

#include <stddef.h>
#include <stdint.h>

typedef struct ss_udp_server ss_udp_server_t;

[[nodiscard]] ss_udp_server_t *ss_udp_server_create(ss_evloop_t *loop,
                                                    ss_dns_t *dns,
                                                    const ss_crypto_t *crypto,
                                                    ss_replay_filter_t *replay,
                                                    const char *bind_addr,
                                                    uint16_t bind_port,
                                                    int timeout_sec,
                                                    size_t max_sessions);

void ss_udp_server_destroy(ss_udp_server_t *srv);
void ss_udp_server_tick(ss_udp_server_t *srv, uint64_t now_ms);
[[nodiscard]] uint16_t ss_udp_server_port(const ss_udp_server_t *srv);
[[nodiscard]] size_t ss_udp_server_active_sessions(const ss_udp_server_t *srv);

#endif /* SS_UDP_RELAY_H */
