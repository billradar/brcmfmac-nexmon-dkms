#!/usr/bin/env python3
"""Verify shared ADD ownership for AP/STA and P2P connection creation (host only)."""
import argparse
from pathlib import Path
import runpy
import shutil
import subprocess
import tempfile

ROOT=Path(__file__).resolve().parent.parent
prior=runpy.run_path(str(ROOT/"scripts/verify-stock-fweh-p2pdev-special-storage.py"))
require,section,ordered,apply_checked=(prior[k] for k in ("require","section","ordered","apply_checked"))
PATCH="stock-netdev-create-owned-rollback.patch"
SHA="0c03826e66df1b27f02d8577fd5e4623e72c338fde9120cb001e5c9d942ead0a"
STUB=r"""
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <errno.h>
#include <string.h>
typedef uint8_t u8;
typedef uint32_t u32;
typedef int s32;
#define ETH_ALEN 6
#define BRCMF_E_IF_ADD 1
#define BRCMF_E_IF_DEL 2
#define BRCMF_E_IF_CHANGE 3
#define BRCMF_FWEH_IF_ADD_UNCLAIMED 18
#define BRCMF_FWEH_IF_DEL_HANDOFF 17
#define BRCMF_VIF_EVENT_TIMEOUT 100
#define BRCMF_C_SET_SCB_TIMEOUT 1
#define BRCMF_SCB_TIMEOUT_VALUE 20
#define P2PAPI_BSSCFG_CONNECTION 1
#define P2PAPI_BSSCFG_CONNECTION2 2
#define brcmf_dbg(...) ((void)0)
#define brcmf_err(...) ((void)0)
#define bphy_err(...) ((void)drvr)
#define ERR_PTR(e) ((void *)(intptr_t)(e))
#define IS_ERR(p) ((uintptr_t)(p)>=(uintptr_t)-4095)
#define SET_NETDEV_DEV(n,d) ((void)(n))
#define netdev_priv(n) (&primary)
#define cfg_to_ndev(c) (&nd)
#define wiphy_to_cfg(w) host_cfg()
#define strscpy(d,s,n) strncpy(d,s,n)
enum nl80211_iftype { NL80211_IFTYPE_STATION,NL80211_IFTYPE_AP,NL80211_IFTYPE_P2P_CLIENT,NL80211_IFTYPE_P2P_GO,NL80211_IFTYPE_P2P_DEVICE };
enum brcmf_fil_p2p_if_types {BRCMF_FIL_P2P_IF_CLIENT,BRCMF_FIL_P2P_IF_GO};
struct wiphy {int x;};
struct vif_params {u8 *macaddr;};
struct net_device {char name[16];int name_assign_type;void *ieee80211_ptr;};
struct wireless_dev {struct net_device *netdev;enum nl80211_iftype iftype;};
struct brcmf_cfg80211_vif {struct brcmf_if *ifp;struct wireless_dev wdev;};
struct brcmf_cfg80211_vif_event {int vif_event_lock,vif_wq;u8 action,expected_action;struct brcmf_cfg80211_vif *vif;};
struct brcmf_p2p_info {struct {struct brcmf_cfg80211_vif *vif;} bss_idx[3];u8 conn_int_addr[6],conn2_int_addr[6];};
struct brcmf_pub {struct brcmf_cfg80211_info *config;};
struct brcmf_cfg80211_info {struct brcmf_pub *pub;struct brcmf_cfg80211_vif_event vif_event;struct brcmf_p2p_info p2p;struct wiphy *wiphy;};
struct brcmf_if {struct brcmf_pub *drvr;struct brcmf_cfg80211_vif *vif;struct net_device *ndev;};
struct brcmf_if_event {u8 action,flags,ifidx,bsscfgidx;};
struct brcmf_event_msg {int dummy;};
static struct brcmf_cfg80211_info cfg;
static struct brcmf_cfg80211_info *host_cfg(void){return &cfg;}
static struct brcmf_pub pub;
static struct brcmf_if primary,iface;
static struct net_device nd;
static struct brcmf_cfg80211_vif v,foreign;
static struct wiphy phy;
static int reqerr,waitok,attacherr,connidx,removes,frees,requests,attaches,wakes;
static bool bind_on_request,bind_on_wait,del_on_attach,foreign_slot,nonnetdev;
static void spin_lock(int *l){assert(!*l);*l=1;}
static void spin_unlock(int *l){assert(*l);*l=0;}
static void wake_up(int *w){(void)w;assert(!cfg.vif_event.vif_event_lock);wakes++;}
static s32 brcmf_notify_vif_event(struct brcmf_if*,const struct brcmf_event_msg*,void*);
static void notify(u8 action){
    struct brcmf_if_event e={.action=action};struct brcmf_event_msg m={};
    int ret=brcmf_notify_vif_event(&iface,&m,&e);
    if(action==BRCMF_E_IF_ADD)assert(ret==(nonnetdev?BRCMF_FWEH_IF_ADD_UNCLAIMED:0));
    else assert(ret==BRCMF_FWEH_IF_DEL_HANDOFF);
}
static bool brcmf_cfg80211_vif_event_armed(struct brcmf_cfg80211_info *c){return c->vif_event.vif!=NULL;}
static struct brcmf_cfg80211_vif *brcmf_alloc_vif(struct brcmf_cfg80211_info *c,enum nl80211_iftype t){assert(c==&cfg);v.wdev.iftype=t;return &v;}
static void brcmf_free_vif(struct brcmf_cfg80211_vif *p){assert(p==&v&&!p->ifp&&!cfg.vif_event.vif);frees++;}
static void brcmf_remove_interface(struct brcmf_if *p,bool locked){
    assert(locked&&p==&iface&&p->vif==&v&&cfg.vif_event.vif==&v);
    removes++;notify(BRCMF_E_IF_DEL);
}
static int request(void){requests++;if(bind_on_request)notify(BRCMF_E_IF_ADD);return reqerr;}
static int brcmf_cfg80211_request_sta_if(struct brcmf_if *p,u8 *mac){(void)p;(void)mac;return request();}
static int brcmf_cfg80211_request_ap_if(struct brcmf_if *p){(void)p;return request();}
static int brcmf_p2p_request_p2p_if(struct brcmf_p2p_info *p,struct brcmf_if *i,u8 *a,enum brcmf_fil_p2p_if_types t){(void)p;(void)i;(void)a;(void)t;return request();}
static int brcmf_cfg80211_wait_vif_event(struct brcmf_cfg80211_info *c,u8 action,unsigned long t){
    (void)t;assert(c==&cfg&&action==BRCMF_E_IF_ADD);if(bind_on_wait)notify(action);return waitok;
}
static int brcmf_net_attach(struct brcmf_if *p,bool locked){assert(p==&iface&&locked&&cfg.vif_event.vif==&v);
    attaches++;if(del_on_attach)notify(BRCMF_E_IF_DEL);if(foreign_slot)cfg.p2p.bss_idx[connidx].vif=&foreign;return attacherr;}
static int brcmf_p2p_get_conn_idx(struct brcmf_cfg80211_info *c){assert(c==&cfg);return connidx;}
static struct wireless_dev *brcmf_p2p_create_p2pdev(struct brcmf_p2p_info *p,struct wiphy *w,u8 *a){(void)p;(void)w;(void)a;return ERR_PTR(-ENOTSUP);}
static int brcmf_fil_iovar_int_set(struct brcmf_if *p,const char *n,int val){(void)p;(void)n;(void)val;return 0;}
static int brcmf_fil_cmd_int_set(struct brcmf_if *p,int n,int val){(void)p;(void)n;(void)val;return 0;}
"""
TEST=r"""
static void reset(void){
    memset(&cfg,0,sizeof(cfg));memset(&v,0,sizeof(v));memset(&iface,0,sizeof(iface));memset(&nd,0,sizeof(nd));
    cfg.pub=&pub;cfg.wiphy=&phy;pub.config=&cfg;iface.drvr=&pub;iface.ndev=&nd;
    reqerr=attacherr=removes=frees=requests=attaches=wakes=0;waitok=1;connidx=1;
    bind_on_request=bind_on_wait=del_on_attach=foreign_slot=nonnetdev=false;
}
static struct wireless_dev *create(bool p){
    struct vif_params params={0};
    return p?brcmf_p2p_add_vif(&phy,"p2p0",1,NL80211_IFTYPE_P2P_GO,&params):
        brcmf_apsta_add_vif(&phy,"ap0",&params,NL80211_IFTYPE_AP);
}
static void expect(bool p,int err,int r,int f,int a){
    assert(create(p)==ERR_PTR(err));assert(removes==r&&frees==f&&attaches==a&&!cfg.vif_event.vif);
    assert(!cfg.p2p.bss_idx[1].vif||cfg.p2p.bss_idx[1].vif==&foreign);
}
int main(void){
    for(int p=0;p<2;p++){
        reset();reqerr=-EIO;expect(p,-EIO,0,1,0);
        reset();reqerr=-EAGAIN;bind_on_request=true;expect(p,-EAGAIN,1,0,0);
        reset();waitok=0;expect(p,-EIO,0,1,0);
        reset();waitok=0;bind_on_wait=true;expect(p,-EIO,1,0,0);
        reset();bind_on_wait=true;attacherr=-ENOMEM;expect(p,-ENOMEM,1,0,1);
        reset();bind_on_wait=true;del_on_attach=true;expect(p,-EIO,1,0,1);
        reset();nonnetdev=true;iface.ndev=NULL;bind_on_request=true;waitok=0;expect(p,-EIO,0,1,0);
        reset();bind_on_wait=true;assert(create(p)==&v.wdev&&!cfg.vif_event.vif&&!removes&&!frees&&attaches==1);
        assert(cfg.p2p.bss_idx[1].vif==(p?&v:NULL));
    }
    reset();connidx=-1;expect(true,-EINVAL,0,1,0);assert(!requests);
    reset();bind_on_wait=true;foreign_slot=true;expect(true,-EIO,1,0,1);assert(cfg.p2p.bss_idx[1].vif==&foreign);
    return 0;
}
"""

def verify_tree(tree):
    root=tree/"brcmfmac"
    cfg,p2p=( (root/f).read_text() for f in ("cfg80211.c","p2p.c") )
    ap=section(cfg,"struct wireless_dev *brcmf_apsta_add_vif(","static bool brcmf_is_apmode(")
    conn=section(p2p,"struct wireless_dev *brcmf_p2p_add_vif(","/**\n * brcmf_p2p_del_vif()")
    callback=section(cfg,"static s32 brcmf_notify_vif_event(","static void brcmf_init_conf(")
    helpers=section(cfg,"void brcmf_cfg80211_arm_vif_event(","bool brcmf_cfg80211_vif_event_armed(")
    device=section(p2p,"static struct wireless_dev *brcmf_p2p_create_p2pdev(","static int brcmf_p2p_get_conn_idx(")
    for path in (ap,conn):
        ordered(path,"brcmf_cfg80211_arm_vif_event(cfg, vif, BRCMF_E_IF_ADD)","brcmf_cfg80211_wait_vif_event",
                "brcmf_cfg80211_finish_create","if (!ifp)","goto fail","goto rollback","brcmf_net_attach",
                "brcmf_cfg80211_commit_create","return &vif->wdev","rollback:","brcmf_remove_interface(ifp, true)",
                "brcmf_cfg80211_arm_vif_event(cfg, NULL, 0)","fail:","brcmf_free_vif(vif)")
    ordered(conn,"brcmf_p2p_get_conn_idx","if (err)","goto fail","brcmf_cfg80211_arm_vif_event")
    ordered(helpers,"ifp = vif->ifp","*added =","if (!ifp)","event->vif = NULL","spin_unlock",
            "brcmf_cfg80211_commit_create","spin_lock","event->vif == vif","event->expected_action == BRCMF_E_IF_ADD",
            "event->action == BRCMF_E_IF_ADD","(!slot || !*slot)","*slot = vif","event->vif = NULL","spin_unlock")
    require("brcmf_cfg80211_finish_create(p2p->cfg, p2p_vif, &added)" in device,"P2P_DEVICE capture no longer shared")
    with tempfile.TemporaryDirectory(prefix="netdev-create-host-") as tmp:
        cfile,binary=Path(tmp)/"test.c",Path(tmp)/"test"
        cfile.write_text(STUB+callback+helpers+ap+conn+TEST)
        subprocess.run(["cc","-std=gnu11","-Wall","-Wextra","-Werror","-Wno-unused-parameter",str(cfile),"-o",str(binary)],check=True)
        subprocess.run([str(binary)],check=True)
    print("NETDEV_CREATE_OWNED_ROLLBACK_SOURCE_HOST=PASS (AP/STA and P2P connection bound/unbound failures, errno, registration, DEL before commit, slot conflict and non-netdev rejection)")
    print("OPEN=FWEH_INTERFACE_LEASE (local rollback only; special netdev storage, wire-late events, firmware rollback and real lock/resource concurrency unresolved)")
    print("FORTY_EIGHT_PATCH_SOURCE=PASS (pinned reconstruction and host/text checks only)")

def verify(source,verified_tree=None):
    with tempfile.TemporaryDirectory(prefix="netdev-create-") as tmp:
        tree=Path(tmp)/"tree"
        prior["verify"](source,verified_tree=tree)
        apply_checked(tree,PATCH,SHA,["brcmfmac/cfg80211.c","brcmfmac/cfg80211.h","brcmfmac/p2p.c"])
        verify_tree(tree)
        if verified_tree is not None:
            shutil.copytree(tree,verified_tree)

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("source",type=Path)
    try:
        verify(p.parse_args().source.resolve())
    finally:
        print("TARGET_COMPILE=NOT_RUN")
        for gate in ("RUNTIME_PREPARATION","ASYNC_TEARDOWN","RUNTIME_TRIAL","INSTALL_GATE"):
            print(gate+"=BLOCKED")
