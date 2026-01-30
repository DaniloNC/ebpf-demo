#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/pkt_cls.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

struct cidr_key {
    __u32 prefixlen; /* in bits */
    __u32 ip;        /* network byte order */
};

struct {
    __uint(type, BPF_MAP_TYPE_LPM_TRIE);
    __uint(max_entries, 1024);
    __uint(map_flags, BPF_F_NO_PREALLOC);
    __type(key, struct cidr_key);
    __type(value, __u8);
} allowed_cidrs SEC(".maps");

static __always_inline int is_allowed(__u32 ip)
{
    struct cidr_key key = {
        .prefixlen = 32,
        .ip = ip,
    };

    return bpf_map_lookup_elem(&allowed_cidrs, &key) != NULL;
}

static __always_inline int parse_ipv4(struct __sk_buff *skb, __u32 *src, __u32 *dst)
{
    void *data = (void *)(long)skb->data;
    void *data_end = (void *)(long)skb->data_end;
    struct ethhdr *eth = data;
    struct iphdr *iph;

    if ((void *)(eth + 1) > data_end)
        return -1;

    if (bpf_ntohs(eth->h_proto) == ETH_P_ARP)
        return 1; /* allow ARP */

    if (bpf_ntohs(eth->h_proto) != ETH_P_IP)
        return -1;

    iph = (void *)(eth + 1);
    if ((void *)(iph + 1) > data_end)
        return -1;

    *src = iph->saddr;
    *dst = iph->daddr;
    return 0;
}

SEC("tc/ingress")
int ingress_filter(struct __sk_buff *skb)
{
    __u32 src = 0, dst = 0;
    int rc = parse_ipv4(skb, &src, &dst);

    if (rc == 1)
        return TC_ACT_OK;
    if (rc < 0)
        return TC_ACT_SHOT;

    return is_allowed(src) ? TC_ACT_OK : TC_ACT_SHOT;
}

SEC("tc/egress")
int egress_filter(struct __sk_buff *skb)
{
    __u32 src = 0, dst = 0;
    int rc = parse_ipv4(skb, &src, &dst);

    if (rc == 1)
        return TC_ACT_OK;
    if (rc < 0)
        return TC_ACT_SHOT;

    return is_allowed(dst) ? TC_ACT_OK : TC_ACT_SHOT;
}

char _license[] SEC("license") = "GPL";
