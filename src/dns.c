#include "dns.h"
#include "log.h"

#include <netdb.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

struct ss_dns_req {
    char host[256];
    uint16_t port;
    int socktype;

    ss_dns_cb_t cb;
    void *udata;
    bool cancelled;

    int status;
    struct sockaddr_storage addrs[SS_DNS_MAX_ADDRS];
    socklen_t addr_lens[SS_DNS_MAX_ADDRS];
    size_t naddrs;

    struct ss_dns_req *next;
};

struct ss_dns {
    ss_evloop_t *loop;
    int notify_pipe[2];
    bool ipv6_first;

    pthread_mutex_t mu;
    pthread_cond_t cv;
    bool shutdown;

    ss_dns_req_t *pending_head;
    ss_dns_req_t *pending_tail;

    ss_dns_req_t *done_head;
    ss_dns_req_t *done_tail;

    pthread_t *workers;
    int num_workers;
};

static void *dns_worker_main(void *arg) {
    ss_dns_t *dns = arg;

    for (;;) {
        pthread_mutex_lock(&dns->mu);
        while (dns->pending_head == nullptr && !dns->shutdown) {
            pthread_cond_wait(&dns->cv, &dns->mu);
        }
        if (dns->shutdown) {
            pthread_mutex_unlock(&dns->mu);
            break;
        }
        ss_dns_req_t *req = dns->pending_head;
        dns->pending_head = req->next;
        if (dns->pending_head == nullptr) {
            dns->pending_tail = nullptr;
        }
        req->next = nullptr;
        pthread_mutex_unlock(&dns->mu);

        struct addrinfo hints = {
            .ai_family = AF_UNSPEC,
            .ai_socktype = req->socktype,
        };
        char port_str[16] = {};
        snprintf(port_str, sizeof(port_str), "%u", (unsigned)req->port);

        struct addrinfo *res = nullptr;
        int rc = getaddrinfo(req->host, port_str, &hints, &res);
        req->status = rc;
        req->naddrs = 0;

        if (rc == 0 && res != nullptr) {
            int family_order[2] = {
                dns->ipv6_first ? AF_INET6 : AF_INET,
                dns->ipv6_first ? AF_INET  : AF_INET6,
            };
            for (int pass = 0; pass < 2; pass++) {
                for (struct addrinfo *ai = res;
                     ai != nullptr && req->naddrs < SS_DNS_MAX_ADDRS;
                     ai = ai->ai_next) {
                    if (ai->ai_family == family_order[pass] &&
                        ai->ai_addrlen <= sizeof(req->addrs[0])) {
                        memcpy(&req->addrs[req->naddrs], ai->ai_addr, ai->ai_addrlen);
                        req->addr_lens[req->naddrs] = (socklen_t)ai->ai_addrlen;
                        req->naddrs++;
                    }
                }
            }
            freeaddrinfo(res);
            if (req->naddrs == 0) {
                req->status = EAI_NONAME;
            }
        }

        pthread_mutex_lock(&dns->mu);
        if (dns->done_tail != nullptr) {
            dns->done_tail->next = req;
        } else {
            dns->done_head = req;
        }
        dns->done_tail = req;
        pthread_mutex_unlock(&dns->mu);

        uint8_t byte = 1;
        [[maybe_unused]] ssize_t wr = write(dns->notify_pipe[1], &byte, 1);
    }

    return nullptr;
}

static void dns_on_notify([[maybe_unused]] ss_evloop_t *loop,
                          int fd,
                          [[maybe_unused]] uint32_t events,
                          void *udata) {
    ss_dns_t *dns = udata;

    uint8_t tmp[64];
    while (read(fd, tmp, sizeof(tmp)) > 0) {
    }

    pthread_mutex_lock(&dns->mu);
    ss_dns_req_t *list = dns->done_head;
    dns->done_head = nullptr;
    dns->done_tail = nullptr;
    pthread_mutex_unlock(&dns->mu);

    while (list != nullptr) {
        ss_dns_req_t *req = list;
        list = req->next;
        if (!req->cancelled && req->cb != nullptr) {
            req->cb(req->status, req->addrs, req->addr_lens, req->naddrs, req->udata);
        }
        free(req);
    }
}

ss_dns_t *ss_dns_create(ss_evloop_t *loop, int num_workers, bool ipv6_first) {
    if (loop == nullptr) {
        return nullptr;
    }
    if (num_workers <= 0) {
        num_workers = 4;
    }

    ss_dns_t *dns = calloc(1, sizeof(*dns));
    if (dns == nullptr) {
        return nullptr;
    }
    dns->loop = loop;
    dns->ipv6_first = ipv6_first;
    dns->notify_pipe[0] = -1;
    dns->notify_pipe[1] = -1;

    if (pipe(dns->notify_pipe) < 0 ||
        !ss_set_nonblock_cloexec(dns->notify_pipe[0]) ||
        !ss_set_nonblock_cloexec(dns->notify_pipe[1])) {
        if (dns->notify_pipe[0] >= 0) close(dns->notify_pipe[0]);
        if (dns->notify_pipe[1] >= 0) close(dns->notify_pipe[1]);
        free(dns);
        return nullptr;
    }

    pthread_mutex_init(&dns->mu, nullptr);
    pthread_cond_init(&dns->cv, nullptr);

    if (!ss_evloop_add(loop, dns->notify_pipe[0], SS_EV_READ, dns_on_notify, dns)) {
        pthread_cond_destroy(&dns->cv);
        pthread_mutex_destroy(&dns->mu);
        close(dns->notify_pipe[0]);
        close(dns->notify_pipe[1]);
        free(dns);
        return nullptr;
    }

    dns->workers = calloc((size_t)num_workers, sizeof(pthread_t));
    if (dns->workers == nullptr) {
        ss_evloop_del(loop, dns->notify_pipe[0]);
        pthread_cond_destroy(&dns->cv);
        pthread_mutex_destroy(&dns->mu);
        close(dns->notify_pipe[0]);
        close(dns->notify_pipe[1]);
        free(dns);
        return nullptr;
    }

    for (int i = 0; i < num_workers; i++) {
        if (pthread_create(&dns->workers[i], nullptr, dns_worker_main, dns) != 0) {
            break;
        }
        dns->num_workers++;
    }

    if (dns->num_workers == 0) {
        ss_dns_destroy(dns);
        return nullptr;
    }
    return dns;
}

void ss_dns_destroy(ss_dns_t *dns) {
    if (dns == nullptr) {
        return;
    }

    pthread_mutex_lock(&dns->mu);
    dns->shutdown = true;
    pthread_cond_broadcast(&dns->cv);
    pthread_mutex_unlock(&dns->mu);

    for (int i = 0; i < dns->num_workers; i++) {
        pthread_join(dns->workers[i], nullptr);
    }
    free(dns->workers);

    if (dns->notify_pipe[0] >= 0) {
        ss_evloop_del(dns->loop, dns->notify_pipe[0]);
        close(dns->notify_pipe[0]);
    }
    if (dns->notify_pipe[1] >= 0) {
        close(dns->notify_pipe[1]);
    }

    for (ss_dns_req_t *cur = dns->pending_head; cur != nullptr;) {
        ss_dns_req_t *next = cur->next;
        free(cur);
        cur = next;
    }
    for (ss_dns_req_t *cur = dns->done_head; cur != nullptr;) {
        ss_dns_req_t *next = cur->next;
        free(cur);
        cur = next;
    }

    pthread_cond_destroy(&dns->cv);
    pthread_mutex_destroy(&dns->mu);
    free(dns);
}

ss_dns_req_t *ss_dns_resolve(ss_dns_t *dns,
                             const char *host,
                             uint16_t port,
                             int socktype,
                             ss_dns_cb_t cb,
                             void *udata) {
    if (dns == nullptr || host == nullptr || cb == nullptr) {
        return nullptr;
    }

    ss_dns_req_t *req = calloc(1, sizeof(*req));
    if (req == nullptr) {
        return nullptr;
    }
    snprintf(req->host, sizeof(req->host), "%s", host);
    req->port = port;
    req->socktype = socktype;
    req->cb = cb;
    req->udata = udata;

    pthread_mutex_lock(&dns->mu);
    if (dns->shutdown) {
        pthread_mutex_unlock(&dns->mu);
        free(req);
        return nullptr;
    }
    if (dns->pending_tail != nullptr) {
        dns->pending_tail->next = req;
    } else {
        dns->pending_head = req;
    }
    dns->pending_tail = req;
    pthread_cond_signal(&dns->cv);
    pthread_mutex_unlock(&dns->mu);

    return req;
}

void ss_dns_cancel(ss_dns_req_t *req) {
    if (req != nullptr) {
        req->cancelled = true;
        req->cb = nullptr;
        req->udata = nullptr;
    }
}
