#include "addr.h"

#include <arpa/inet.h>
#include <stdio.h>
#include <string.h>

ss_addr_status_t ss_addr_parse(const uint8_t *buf, size_t len,
                               ss_addr_t *out, size_t *consumed) {
    if (buf == nullptr || out == nullptr || consumed == nullptr) {
        return SS_ADDR_INVALID;
    }
    if (len < 1) {
        return SS_ADDR_INCOMPLETE;
    }

    *out = (ss_addr_t){};
    uint8_t atyp = buf[0];
    size_t total = 0;
    uint16_t port = 0;

    switch (atyp) {
    case SS_ATYP_IPV4:
        total = 1 + 4 + 2;
        if (len < total) {
            return SS_ADDR_INCOMPLETE;
        }
        out->atyp = SS_ATYP_IPV4;
        memcpy(&out->host.ipv4, buf + 1, 4);
        port = (uint16_t)(((uint16_t)buf[5] << 8) | buf[6]);
        break;

    case SS_ATYP_DOMAIN: {
        if (len < 2) {
            return SS_ADDR_INCOMPLETE;
        }
        uint8_t dlen = buf[1];
        if (dlen == 0) {
            return SS_ADDR_INVALID;
        }
        total = 1 + 1 + (size_t)dlen + 2;
        if (len < total) {
            return SS_ADDR_INCOMPLETE;
        }
        if (memchr(buf + 2, '\0', dlen) != nullptr) {
            return SS_ADDR_INVALID;
        }
        out->atyp = SS_ATYP_DOMAIN;
        out->domain_len = dlen;
        memcpy(out->host.domain, buf + 2, dlen);
        out->host.domain[dlen] = '\0';
        port = (uint16_t)(((uint16_t)buf[2 + dlen] << 8) | buf[3 + dlen]);
        break;
    }

    case SS_ATYP_IPV6:
        total = 1 + 16 + 2;
        if (len < total) {
            return SS_ADDR_INCOMPLETE;
        }
        out->atyp = SS_ATYP_IPV6;
        memcpy(&out->host.ipv6, buf + 1, 16);
        port = (uint16_t)(((uint16_t)buf[17] << 8) | buf[18]);
        break;

    default:
        return SS_ADDR_INVALID;
    }

    if (port == 0) {
        return SS_ADDR_INVALID;
    }

    out->port = port;
    *consumed = total;
    return SS_ADDR_OK;
}

bool ss_addr_serialize(const ss_addr_t *addr, uint8_t *out, size_t out_cap, size_t *written) {
    if (addr == nullptr || out == nullptr || written == nullptr) {
        return false;
    }

    size_t pos = 0;
    switch (addr->atyp) {
    case SS_ATYP_IPV4:
        if (out_cap < 1 + 4 + 2) {
            return false;
        }
        out[pos++] = SS_ATYP_IPV4;
        memcpy(out + pos, &addr->host.ipv4, 4);
        pos += 4;
        break;

    case SS_ATYP_DOMAIN:
        if (addr->domain_len == 0 || out_cap < 1 + 1 + (size_t)addr->domain_len + 2) {
            return false;
        }
        out[pos++] = SS_ATYP_DOMAIN;
        out[pos++] = addr->domain_len;
        memcpy(out + pos, addr->host.domain, addr->domain_len);
        pos += addr->domain_len;
        break;

    case SS_ATYP_IPV6:
        if (out_cap < 1 + 16 + 2) {
            return false;
        }
        out[pos++] = SS_ATYP_IPV6;
        memcpy(out + pos, &addr->host.ipv6, 16);
        pos += 16;
        break;

    default:
        return false;
    }

    out[pos++] = (uint8_t)((addr->port >> 8) & 0xFFU);
    out[pos++] = (uint8_t)(addr->port & 0xFFU);
    *written = pos;
    return true;
}

bool ss_addr_from_sockaddr(const struct sockaddr *sa, ss_addr_t *out) {
    if (sa == nullptr || out == nullptr) {
        return false;
    }
    *out = (ss_addr_t){};

    if (sa->sa_family == AF_INET) {
        const struct sockaddr_in *sin = (const struct sockaddr_in *)sa;
        out->atyp = SS_ATYP_IPV4;
        out->host.ipv4 = sin->sin_addr;
        out->port = ntohs(sin->sin_port);
        return true;
    }
    if (sa->sa_family == AF_INET6) {
        const struct sockaddr_in6 *sin6 = (const struct sockaddr_in6 *)sa;
        if (IN6_IS_ADDR_V4MAPPED(&sin6->sin6_addr)) {
            out->atyp = SS_ATYP_IPV4;
            memcpy(&out->host.ipv4, &sin6->sin6_addr.s6_addr[12], 4);
            out->port = ntohs(sin6->sin6_port);
            return true;
        }
        out->atyp = SS_ATYP_IPV6;
        out->host.ipv6 = sin6->sin6_addr;
        out->port = ntohs(sin6->sin6_port);
        return true;
    }
    return false;
}

bool ss_addr_to_sockaddr(const ss_addr_t *addr, struct sockaddr_storage *ss, socklen_t *ss_len) {
    if (addr == nullptr || ss == nullptr || ss_len == nullptr) {
        return false;
    }
    *ss = (struct sockaddr_storage){};

    if (addr->atyp == SS_ATYP_IPV4) {
        struct sockaddr_in *sin = (struct sockaddr_in *)ss;
        sin->sin_family = AF_INET;
        sin->sin_addr = addr->host.ipv4;
        sin->sin_port = htons(addr->port);
        *ss_len = sizeof(*sin);
        return true;
    }
    if (addr->atyp == SS_ATYP_IPV6) {
        struct sockaddr_in6 *sin6 = (struct sockaddr_in6 *)ss;
        sin6->sin6_family = AF_INET6;
        sin6->sin6_addr = addr->host.ipv6;
        sin6->sin6_port = htons(addr->port);
        *ss_len = sizeof(*sin6);
        return true;
    }
    return false;
}

void ss_addr_format(const ss_addr_t *addr, char *buf, size_t buf_len) {
    if (addr == nullptr || buf == nullptr || buf_len == 0) {
        return;
    }
    char ip[INET6_ADDRSTRLEN] = {};
    switch (addr->atyp) {
    case SS_ATYP_IPV4:
        if (inet_ntop(AF_INET, &addr->host.ipv4, ip, sizeof(ip)) != nullptr) {
            snprintf(buf, buf_len, "%s:%u", ip, (unsigned)addr->port);
        } else {
            snprintf(buf, buf_len, "<invalid-ipv4>:%u", (unsigned)addr->port);
        }
        break;
    case SS_ATYP_IPV6:
        if (inet_ntop(AF_INET6, &addr->host.ipv6, ip, sizeof(ip)) != nullptr) {
            snprintf(buf, buf_len, "[%s]:%u", ip, (unsigned)addr->port);
        } else {
            snprintf(buf, buf_len, "[<invalid-ipv6>]:%u", (unsigned)addr->port);
        }
        break;
    case SS_ATYP_DOMAIN:
        snprintf(buf, buf_len, "%.*s:%u", (int)addr->domain_len, addr->host.domain, (unsigned)addr->port);
        break;
    default:
        snprintf(buf, buf_len, "<unknown>");
        break;
    }
}

void ss_sockaddr_format(const struct sockaddr *sa, char *buf, size_t buf_len) {
    ss_addr_t addr = {};
    if (ss_addr_from_sockaddr(sa, &addr)) {
        ss_addr_format(&addr, buf, buf_len);
    } else if (buf != nullptr && buf_len > 0) {
        snprintf(buf, buf_len, "<unknown-sa>");
    }
}
