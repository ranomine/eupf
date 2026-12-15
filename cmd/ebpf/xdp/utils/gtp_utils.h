// SPDX-License-Identifier: Apache-2.0
// Copyright 2023-2026 Edgecom LLC
#pragma once

#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/in.h>
#include <linux/ip.h>
#include <linux/types.h>
#include <linux/udp.h>
#include <linux/icmp.h>

#include "xdp/utils/gtpu.h"
#include "xdp/utils/packet_context.h"
#include "xdp/utils/trace.h"

static __always_inline __u32 parse_gtp(struct packet_context *ctx) {
    struct gtpuhdr *gtp = (struct gtpuhdr *)ctx->data;
    if ((const char *)(gtp + 1) > ctx->data_end)
        return -1;

    ctx->data += sizeof(*gtp);
    if (gtp->e || gtp->s || gtp->pn) {
        ctx->data += sizeof(struct gtp_hdr_ext);
        if(gtp->e)
            ctx->data += 4; // FIXME: add extention headers parsing
    }
    
    ctx->gtp = gtp;
    return gtp->message_type;
}

/* Offset of the GTP-U header in an Echo Request: Ethernet + IPv4 without options + UDP. */
#define GTPU_ECHO_GTP_OFF (sizeof(struct ethhdr) + sizeof(struct iphdr) + sizeof(struct udphdr))

/*
 * Answer a GTP-U Echo Request (TS 29.281 7.2.1) in place with an Echo Response
 * (7.2.2): header with the S flag and the request's sequence number, then the
 * mandatory Recovery IE (restart counter 0). The frame is resized to exactly
 * that length: anything else the request carried (Ethernet padding, a Private
 * Extension IE) is not echoed.
 */
static __always_inline __u32 handle_echo_request(struct packet_context *ctx) {
    struct xdp_md *xdp = ctx->xdp_ctx;
    const char *data = (const char *)(long)xdp->data;
    const char *data_end = (const char *)(long)xdp->data_end;
    __u16 sqn = 0;

    if (ctx->ip4->ihl != 5) {
        upf_printk("upf: gtp echo request with IPv4 options, dropped");
        return XDP_DROP;
    }

    /* Without IPv4 options (and VLAN tags, which aren't supported) the GTP-U header is at a fixed offset. */
    const struct gtpuhdr *req = (const struct gtpuhdr *)(data + GTPU_ECHO_GTP_OFF);
    const struct gtp_hdr_ext *req_ext = (const struct gtp_hdr_ext *)(req + 1);
    if ((const char *)(req + 1) > data_end)
        return XDP_DROP;
    if (req->s) {
        if ((const char *)(req_ext + 1) > data_end)
            return XDP_DROP;
        sqn = req_ext->sqn;
    }

    const __u32 resp_len = GTPU_ECHO_GTP_OFF + sizeof(struct gtpuhdr) + sizeof(struct gtp_hdr_ext) +
                           sizeof(struct gtp_u_recovery);
    const int delta = (int)resp_len - (int)(data_end - data);
    if (delta != 0 && bpf_xdp_adjust_tail(xdp, delta) != 0) {
        upf_printk("upf: gtp echo request: can't resize the frame by %d, dropped", delta);
        return XDP_DROP;
    }

    /* bpf_xdp_adjust_tail invalidates every packet pointer: take them again. */
    data = (const char *)(long)xdp->data;
    data_end = (const char *)(long)xdp->data_end;
    if (data + resp_len > data_end)
        return XDP_DROP;

    struct ethhdr *eth = (struct ethhdr *)data;
    struct iphdr *iph = (struct iphdr *)(eth + 1);
    struct udphdr *udp = (struct udphdr *)(iph + 1);
    struct gtpuhdr *gtp = (struct gtpuhdr *)(udp + 1);
    struct gtp_hdr_ext *ext = (struct gtp_hdr_ext *)(gtp + 1);
    struct gtp_u_recovery *recovery = (struct gtp_u_recovery *)(ext + 1);

    /* TODO: add support GTP over IPv6 */
    swap_ip(iph);
    swap_port(udp);
    swap_mac(eth);

    gtp->version = 1;
    gtp->pt = 1;
    gtp->spare = 0;
    gtp->e = 0;
    gtp->s = 1;
    gtp->pn = 0;
    gtp->message_type = GTPU_ECHO_RESPONSE;
    gtp->message_length = bpf_htons(sizeof(*ext) + sizeof(*recovery));
    gtp->teid = 0;
    ext->sqn = sqn;
    ext->npdu = 0;
    ext->next_ext = 0;
    recovery->type = 14;
    recovery->value = 0;

    udp->len = bpf_htons(resp_len - sizeof(*eth) - sizeof(*iph));
    udp->check = 0; /* optional over IPv4 */
    iph->tot_len = bpf_htons(resp_len - sizeof(*eth));
    iph->check = 0;
    iph->check = ipv4_csum(iph, sizeof(*iph));

    upf_printk("upf: send gtp echo response [ %pI4 -> %pI4 ]", &iph->saddr, &iph->daddr);
    return XDP_TX;
}

static __always_inline int guess_eth_protocol(const char *data) {
    const __u8 ip_version = (*(const __u8 *)data) >> 4;
    switch (ip_version) {
        case 6: {
            return ETH_P_IPV6_BE;
        }
        case 4: {
            return ETH_P_IP_BE;
        }
        default:
            /* do nothing with non-ip packets */
            upf_printk("upf: can't process non-IP packet: %d", ip_version);
            return -1;
    }
}

static __always_inline long remove_gtp_header(struct packet_context *ctx) {
    if (!ctx->gtp) {
        upf_printk("upf: remove_gtp_header: not a gtp packet");
        return -1;
    }

    size_t ext_gtp_header_size = 0;
    struct gtpuhdr *gtp = ctx->gtp;
    if (gtp->e || gtp->s || gtp->pn) {
        ext_gtp_header_size += sizeof(struct gtp_hdr_ext);
        if(gtp->e)
            ext_gtp_header_size += 4; // FIXME: add extention headers parsing
    }

    const size_t gtp_encap_size = sizeof(struct iphdr) + sizeof(struct udphdr) + sizeof(struct gtpuhdr) + ext_gtp_header_size;

    char *data = (char *)(long)ctx->xdp_ctx->data;
    const char *data_end = (const char *)(long)ctx->xdp_ctx->data_end;
    struct ethhdr *eth = (struct ethhdr *)data;
    if ((const char *)(eth + 1) > data_end) {
        upf_printk("upf: remove_gtp_header: can't parse eth");
        return -1;
    }

    data += gtp_encap_size;
    struct ethhdr *new_eth = (struct ethhdr *)data;
    if ((const char *)(new_eth + 1) > data_end) {
        upf_printk("upf: remove_gtp_header: can't set new eth");
        return -1;
    }

    data += sizeof(*new_eth);
    if (data + 1 > data_end)
        return -1;

    const int eth_proto = guess_eth_protocol(data);

    if (eth_proto == -1)
        return -1;

    __builtin_memcpy(new_eth, eth, sizeof(*new_eth));

    new_eth->h_proto = eth_proto;

    long result = bpf_xdp_adjust_head(ctx->xdp_ctx, gtp_encap_size);
    if (result)
        return result;

    /* Update packet pointers */
    data = (char *)(long)ctx->xdp_ctx->data;
    data_end = (const char *)(long)ctx->xdp_ctx->data_end;
    return context_reinit(ctx, data, data_end);
}

static __always_inline void fill_ip_header(struct iphdr *ip, int saddr, int daddr, __u8 tos, int tot_len) {
    ip->version = 4;
    ip->ihl = 5; /* No options */
    ip->tos = tos;
    ip->tot_len = bpf_htons(tot_len);
    ip->id = 0;            /* No fragmentation */
    ip->frag_off = 0x0040; /* Don't fragment; Fragment offset = 0 */
    ip->ttl = 64;
    ip->protocol = IPPROTO_UDP;
    ip->check = 0;
    ip->saddr = saddr;
    ip->daddr = daddr;
}

static __always_inline void fill_udp_header(struct udphdr *udp, int port, int len) {
    udp->source = bpf_htons(port);
    udp->dest = udp->source;
    udp->len = bpf_htons(len);
    udp->check = 0;
}

static __always_inline void fill_gtp_header(struct gtpuhdr *gtp, int extention, int teid, int len) {
    *(__u8 *)gtp = GTP_FLAGS;
    gtp->e = extention;
    gtp->message_type = GTPU_G_PDU;
    gtp->message_length = bpf_htons(len);
    gtp->teid = bpf_htonl(teid);
}

static __always_inline void fill_gtp_ext_header(struct gtp_hdr_ext *gtp_ext) {
    gtp_ext->sqn = 0;
    gtp_ext->npdu = 0;
    gtp_ext->next_ext = GTPU_EXT_TYPE_PDU_SESSION_CONTAINER;
}

static __always_inline void fill_gtp_ext_header_psc(struct gtp_hdr_ext_pdu_session_container *gtp_ext, int qfi, int pdu_type) {
    gtp_ext->length = 1;
    gtp_ext->pdu_type = pdu_type;
    gtp_ext->spare1 = 0;
    gtp_ext->spare2 = 0;
    gtp_ext->rqi = 0;
    gtp_ext->qfi = qfi;
    gtp_ext->next_ext = 0;
}

static __always_inline __u32 add_gtp_over_ip4_headers(struct packet_context *ctx, int saddr, int daddr, __u8 tos, __u8 qfi, int teid, __u8 use_gtp_ext) {

    static const size_t gtp_full_hdr_base_size = sizeof(struct gtpuhdr);
    static const size_t gtp_encap_base_size = sizeof(struct iphdr) + sizeof(struct udphdr) + gtp_full_hdr_base_size;

    static const size_t gtp_ext_hdr_size = sizeof(struct gtp_hdr_ext) + sizeof(struct gtp_hdr_ext_pdu_session_container);
    static const size_t gtp_full_hdr_ext_size = sizeof(struct gtpuhdr) + gtp_ext_hdr_size;
    static const size_t gtp_encap_ext_size = sizeof(struct iphdr) + sizeof(struct udphdr) + gtp_full_hdr_ext_size;

    size_t gtp_encap_size = gtp_encap_base_size;
    size_t gtp_full_hdr_size = gtp_full_hdr_base_size;

    if(use_gtp_ext) {
        gtp_encap_size = gtp_encap_ext_size;
        gtp_full_hdr_size = gtp_full_hdr_ext_size;
    }

// #ifdef NO_GTP_EXTENTION 
//     static const size_t gtp_full_hdr_size = sizeof(struct gtpuhdr);
//     static const size_t gtp_encap_size = sizeof(struct iphdr) + sizeof(struct udphdr) + gtp_full_hdr_size;
// #else
    
//     static const size_t gtp_full_hdr_size = sizeof(struct gtpuhdr) + gtp_ext_hdr_size;
//     static const size_t gtp_encap_size = sizeof(struct iphdr) + sizeof(struct udphdr) + gtp_full_hdr_size;
// #endif

    // int ip_packet_len = (ctx->xdp_ctx->data_end - ctx->xdp_ctx->data) - sizeof(*eth);
    int ip_packet_len = 0;
    if (ctx->ip4)
        ip_packet_len = bpf_ntohs(ctx->ip4->tot_len);
    else if (ctx->ip6)
        ip_packet_len = bpf_ntohs(ctx->ip6->payload_len) + sizeof(struct ipv6hdr);
    else
        return -1;

    int result = bpf_xdp_adjust_head(ctx->xdp_ctx, (__s32)-gtp_encap_size);
    if (result)
        return -1;

    char *data = (char *)(long)ctx->xdp_ctx->data;
    const char *data_end = (const char *)(long)ctx->xdp_ctx->data_end;

    struct ethhdr *orig_eth = (struct ethhdr *)(data + gtp_encap_size);
    if ((const char *)(orig_eth + 1) > data_end)
        return -1;

    struct ethhdr *eth = (struct ethhdr *)data;
    __builtin_memcpy(eth, orig_eth, sizeof(*eth));
    eth->h_proto = bpf_htons(ETH_P_IP);

    struct iphdr *ip = (struct iphdr *)(eth + 1);
    if ((const char *)(ip + 1) > data_end)
        return -1;

    /* Add the outer IP header */
    fill_ip_header(ip, saddr, daddr, tos, ip_packet_len + gtp_encap_size);

    /* Add the UDP header */
    struct udphdr *udp = (struct udphdr *)(ip + 1);
    if ((const char *)(udp + 1) > data_end)
        return -1;

    fill_udp_header(udp, GTP_UDP_PORT, ip_packet_len + sizeof(*udp) + gtp_full_hdr_size);

    /* Add the GTP header */
    struct gtpuhdr *gtp = (struct gtpuhdr *)(udp + 1);
    if ((const char *)(gtp + 1) > data_end)
        return -1;

    if(use_gtp_ext)
    {
        fill_gtp_header(gtp, 1, teid, gtp_ext_hdr_size + ip_packet_len);

        /* Add the GTP ext header */
        struct gtp_hdr_ext *gtp_ext = (struct gtp_hdr_ext *)(gtp + 1);
        if ((const char *)(gtp_ext + 1) > data_end)
            return -1;

        fill_gtp_ext_header(gtp_ext);

        /* Add the GTP PDU session container header */
        struct gtp_hdr_ext_pdu_session_container *gtp_psc = (struct gtp_hdr_ext_pdu_session_container *)(gtp_ext + 1);
        if ((const char *)(gtp_psc + 1) > data_end)
            return -1;

        fill_gtp_ext_header_psc(gtp_psc, qfi, PDU_SESSION_CONTAINER_PDU_TYPE_DL_PSU);
    } else {
        fill_gtp_header(gtp, 0, teid, ip_packet_len);
    }

    ip->check = ipv4_csum(ip, sizeof(*ip));

    /* TODO: implement UDP csum which pass ebpf verifier checks successfully */
    // cs = 0;
    // const void* udp_start = (void*)udp;
    // const __u16 udp_len = bpf_htons(udp->len);
    // ipv4_l4_csum(udp, udp_len, &cs, ip);
    // udp->check = cs;

    /* Update packet pointers */
    context_set_ip4(ctx, (char *)(long)ctx->xdp_ctx->data, (const char *)(long)ctx->xdp_ctx->data_end, eth, ip, udp, gtp);
    return 0;
}

static __always_inline void update_gtp_tunnel(struct packet_context *ctx, int srcip, int dstip, __u8 tos, int teid) {

    ctx->gtp->teid = bpf_htonl(teid);
    ctx->ip4->saddr = srcip;
    ctx->ip4->daddr = dstip;
    ctx->ip4->check = 0;
    ctx->ip4->check = ipv4_csum(ctx->ip4, sizeof(*ctx->ip4));
    ctx->udp->check = 0;
    /* TODO: Implement UDP csum:
     * cs = 0;
     * ipv4_l4_csum(udp, sizeof(*udp), &cs, iph);
     * udp->check = cs;
     */
}
