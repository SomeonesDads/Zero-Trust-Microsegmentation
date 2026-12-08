/* SPDX-License-Identifier: GPL-2.0
 * Scoped IPv4/TCP quarantine. Constants are supplied by the Python backend.
 * Unrelated packets continue through any remaining tc filters.
 */
#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/tcp.h>
#include <linux/pkt_cls.h>

#define SEC(name) __attribute__((section(name), used))
#define READ16(p) (((unsigned int)(p)[0] << 8) | (p)[1])
#define READ32(p) (((unsigned int)(p)[0] << 24) | ((unsigned int)(p)[1] << 16) | \
                   ((unsigned int)(p)[2] << 8) | (p)[3])

/* Also compiled natively in tests to exercise the very same packet matcher. */
static __attribute__((always_inline)) inline int verdict(unsigned char *data, unsigned char *end)
{
    if (data + ETH_HLEN + 20 > end || READ16(data + 12) != ETH_P_IP)
        return TC_ACT_UNSPEC;
    unsigned char *ip = data + ETH_HLEN;
    unsigned int ihl = (ip[0] & 15) * 4;
    if ((ip[0] >> 4) != 4 || ihl < 20 || ip[9] != 6 || ip + ihl + 4 > end)
        return TC_ACT_UNSPEC;
    /* Non-initial fragments have no ports. Dropping the initial fragment
     * prevents reassembly of the blocked flow without blocking other ports. */
    if (READ16(ip + 6) & 0x1fff)
        return TC_ACT_UNSPEC;
    unsigned int source = READ32(ip + 12), destination = READ32(ip + 16);
    unsigned char *ports = ip + ihl;
    if ((source == SOURCE_IP && destination == DESTINATION_IP && READ16(ports + 2) == DESTINATION_PORT) ||
        (source == DESTINATION_IP && destination == SOURCE_IP && READ16(ports) == DESTINATION_PORT))
        return TC_ACT_SHOT;
    return TC_ACT_UNSPEC;
}

#ifdef NATIVE_TEST
int test_packet(unsigned char *data, unsigned int size) { return verdict(data, data + size); }
#else
SEC("classifier")
int quarantine(struct __sk_buff *skb)
{
    return verdict((unsigned char *)(long)skb->data, (unsigned char *)(long)skb->data_end);
}
char _license[] SEC("license") = "GPL";
#endif
