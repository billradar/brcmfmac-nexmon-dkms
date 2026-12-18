#!/usr/bin/env python3
"""Host-only focused test of patched RX reorder helpers; not a kernel test."""
import argparse
import os
from pathlib import Path
import subprocess
import tempfile

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("source", type=Path, help="driver directory after applying v3d")
parser.add_argument("--cc", default=os.environ.get("CC", "cc"))
parser.add_argument("--sanitize", action="store_true", help="enable host ASan and UBSan")
args = parser.parse_args()

header = (args.source / "core.h").read_text()
source = (args.source / "fwsignal.c").read_text()
begin = header.index("struct brcmf_ampdu_rx_reorder {")
struct = header[begin:header.index("};", begin) + 2]
helpers = source[source.index("static void brcmf_rxreorder_get_skb_list("):
                 source.index("static bool brcmf_rxreorder_indices_valid(")
                 if "static bool brcmf_rxreorder_indices_valid(" in source
                 else source.index("void brcmf_fws_rxreorder(")]
PREAMBLE = r"""
#include <stdint.h>
#include <assert.h>
#include <stdio.h>
#include <stddef.h>
typedef uint8_t u8;
typedef uint16_t u16;
struct sk_buff { unsigned freed; };
struct sk_buff_head { unsigned len; struct sk_buff *items[256]; };
#define brcmf_dbg(...) ((void)0)
static void brcmu_pkt_buf_free_skb(struct sk_buff *skb) { assert(!skb->freed); skb->freed++; }
static void __skb_queue_head_init(struct sk_buff_head *h) { h->len = 0; }
static void __skb_queue_tail(struct sk_buff_head *h, struct sk_buff *skb) { assert(h->len < 256); h->items[h->len++]=skb; }
static unsigned skb_queue_len(struct sk_buff_head *h) { return h->len; }
"""
MAIN = r"""int main(void) {
 struct sk_buff *slots[256]={0};
 struct sk_buff packets[256]={0}, replacement={0}, second={0};
 struct brcmf_ampdu_rx_reorder r={.pktslots=slots,.max_idx=255};
 struct sk_buff_head list;
 for(unsigned i=0;i<256;i++) brcmf_rxreorder_store(&r,(u8)i,&packets[i]);
 assert(r.pend_pkts==256);
 puts("PASS: all 256 slots accounted for");
 brcmf_rxreorder_store(&r,127,&replacement);
 assert(r.pend_pkts==256 && packets[127].freed==1 && slots[127]==&replacement);
 brcmf_rxreorder_store(&r,127,&second);
 assert(r.pend_pkts==256 && replacement.freed==1 && slots[127]==&second);
 puts("PASS: duplicate slot replacement frees old skb without double count");
 brcmf_rxreorder_get_skb_list(&r,128,128,&list);
 assert(r.pend_pkts==0 && list.len==256);
 for(unsigned i=0;i<256;i++) assert(!slots[i]);
 puts("PASS: full wraparound drain clears all slots and count");
 brcmf_rxreorder_get_skb_list(&r,0,0,&list);
 assert(r.pend_pkts==0 && !list.len);
 puts("PASS: empty drain");
 return 0;
}
"""

with tempfile.TemporaryDirectory(prefix="brcmf-reorder-test-") as tmp:
    cfile = Path(tmp) / "test.c"
    binary = Path(tmp) / "test"
    cfile.write_text(PREAMBLE + struct + "\n" + helpers + MAIN)
    cmd = [args.cc, "-std=c11", "-Wall", "-Wextra", "-Werror"]
    if args.sanitize:
        cmd += ["-fsanitize=address,undefined", "-g"]
    subprocess.run(cmd + [str(cfile), "-o", str(binary)], check=True)
    subprocess.run([str(binary)], check=True)
