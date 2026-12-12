/* Test-only local C daemon. Device callbacks are in-memory simulations and
 * perform no network I/O. Never linked into a production binary or
 * installed by install-prod.
 *
 * OWNER POLICY IS MANDATORY HERE, as it is in production (review finding
 * 2: this fixture used to run with none, so the port workflow "passed"
 * against a daemon that would have refused most of it). The policy is
 * attached through virp_policy_parse(), the embedder entry point, because
 * virp_policy_load() requires root custody of the policy and journal that
 * an unprivileged test cannot provide. Substituted here, and only these:
 *   - filesystem custody of policy/journal (not exercised);
 *   - the device transport (in-memory switch port);
 *   - the agent principal is the daemon's own uid (production forbids
 *     that; one unprivileged user cannot be two uids).
 * Everything else — catalog classification, exact device/endpoint/
 * resource grants, approval requirement, protected resources, durable
 * reservation before dispatch, journal-bound restoration, mandatory
 * evidence, signed v3 observations and receipts — is the production code.
 *
 * The device is presented as vendor cisco_ios because the owner-policy
 * port vocabulary is defined for Cisco only; the driver registered for
 * that vendor is the simulation below, not the real Cisco SSH driver. */
#define _DEFAULT_SOURCE
#define _POSIX_C_SOURCE 200809L
#include "virp.h"
#include "virp_onode.h"
#include "virp_driver.h"
#include "virp_chain.h"
#include "virp_crypto.h"
#include "virp_session.h"
#include "virp_policy.h"
#include <sqlite3.h>
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <arpa/inet.h>
#include <pthread.h>
#include <openssl/sha.h>
#include <unistd.h>
#include "cJSON.h"

struct virp_conn { bool connected; };
static onode_state_t node;
static bool access_mode;
static unsigned writes;
static char state_path[256],drop_path[256];
static virp_conn_t *fixture_connect(const virp_device_t *device)
{
    (void)device;
    virp_conn_t *c=calloc(1,sizeof(*c));
    if(c)c->connected=true;
    return c;
}
static void fixture_disconnect(virp_conn_t *c){free(c);}
static virp_error_t fixture_health(virp_conn_t *c){return c&&c->connected?VIRP_OK:VIRP_ERR_SESSION_INVALID;}
static void save_state(void)
{
    FILE *f=fopen(state_path,"w");assert(f);
    fprintf(f,"{\"access\":%s,\"writes\":%u}\n",access_mode?"true":"false",writes);
    assert(fflush(f)==0);assert(fsync(fileno(f))==0);assert(fclose(f)==0);
}
static virp_error_t fixture_execute(virp_conn_t *c,const char *cmd,virp_exec_result_t *r)
{
    assert(c&&c->connected);memset(r,0,sizeof(*r));
    char body[4096];body[0]='\0';
    if(!strcmp(cmd,"show running-config interface Ethernet0/1"))
        snprintf(body,sizeof(body),"interface Ethernet0/1\n%sshutdown\nend",access_mode?" switchport mode access\n ":" ");
    else if(!strcmp(cmd,"show interfaces Ethernet0/1 switchport"))
        snprintf(body,sizeof(body),"Name: Et0/1\nSwitchport: Enabled\nAdministrative Mode: %s\nOperational Mode: down\nAccess Mode VLAN: 1 (default)",access_mode?"static access":"dynamic auto");
    else if(!strcmp(cmd,"show mac address-table interface Ethernet0/1"))
        snprintf(body,sizeof(body),"Mac Address Table\n-------------------------------------------\nVlan Mac Address Type Ports\n---- ----------- -------- -----");
    else if(!strcmp(cmd,"show cdp neighbors Ethernet0/1 detail"))
        snprintf(body,sizeof(body),"Total cdp entries displayed : 0");
    else if(!strcmp(cmd,"show lldp neighbors Ethernet0/1 detail"))
        snprintf(body,sizeof(body),"Total entries displayed: 0");
    else if(!strcmp(cmd,"show etherchannel summary"))
        snprintf(body,sizeof(body),"Number of channel-groups in use: 0\nNumber of aggregators: 0");
    else if(!strcmp(cmd,"show vlan brief"))
        snprintf(body,sizeof(body),"VLAN Name Status Ports\n---- ---------------- -------- --------\n1 default active Et0/1\n10 lab active\n1002 fddi-default act/unsup");
    else if(!strcmp(cmd,"interface Ethernet0/1 switchport mode access")){
        access_mode=true;writes++;save_state();snprintf(body,sizeof(body),"configuration accepted");
    }else if(!strcmp(cmd,"interface Ethernet0/1 no switchport mode")){
        access_mode=false;writes++;save_state();snprintf(body,sizeof(body),"configuration accepted");
    }else{
        r->no_dispatch=true;r->disposition=VIRP_DISPOSITION_NOT_SENT;
        snprintf(r->error_msg,sizeof(r->error_msg),"unsupported local fixture command");return VIRP_OK;
    }
    if(!strncmp(cmd,"interface ",10)&&access(drop_path,F_OK)==0){
        assert(unlink(drop_path)==0);
        r->disposition=VIRP_DISPOSITION_EXECUTED_UNKNOWN;
        snprintf(r->error_msg,sizeof(r->error_msg),"simulated response loss after dispatch");
        return VIRP_OK;
    }
    int n=snprintf(r->output,sizeof(r->output),"canary#%s\n%s",cmd,body);
    assert(n>0&&(size_t)n<sizeof(r->output));r->output_len=(size_t)n;
    r->success=true;r->disposition=VIRP_DISPOSITION_EXECUTED_CONFIRMED;return VIRP_OK;
}
/* =========================================================================
 * SIMULATED TRUSTED-COLLECTOR IDENTITY (test fixture only).
 *
 * The port workflow keeps a transaction-event ledger: evidence_item
 * records appended by a TRUSTED helper, never by the agent. Under an owner
 * policy that helper is a `trusted_appenders` identity, which may not
 * overlap an execution principal, and the daemon tells identities apart
 * by SO_PEERCRED uid. An unprivileged test has one uid, and this host has
 * no way to obtain a second without root (no newuidmap; unprivileged
 * user namespaces are restricted), so the collector cannot connect to the
 * real socket as itself.
 *
 * This thread stands in for exactly that one step. It listens on
 * collector.sock and treats whatever connects as the collector uid
 * declared in the fixture's policy. What it still does for real:
 *   - asks the PRODUCTION policy whether that uid may append that type
 *     (virp_policy_can_append) — so an observation, or any type other
 *     than evidence_item, is refused here exactly as it would be;
 *   - refuses every action other than chain_append;
 *   - recomputes the body hash and refuses a mismatch;
 *   - appends through the production chain writer, which signs it.
 * What it does NOT exercise: peer authentication of the collector, and
 * the production handler's own chain_append gates on this path (those are
 * covered, without an owner policy, by tests/test_onode.c and
 * tests/test_chain_append_policy.py). The AGENT's requests in this
 * fixture go through the real socket and the real handler, where the
 * owner policy refuses its chain_append outright.
 * ========================================================================= */
static uid_t collector_uid;
static char collector_path[160];

static int read_exact(int fd,void *buf,size_t n)
{
    size_t got=0;
    while(got<n){ssize_t r=recv(fd,(char *)buf+got,n-got,0);if(r<=0)return -1;got+=(size_t)r;}
    return 0;
}
static void reply(int fd,const char *json)
{
    uint32_t n=htonl((uint32_t)strlen(json));
    (void)!send(fd,&n,4,MSG_NOSIGNAL);(void)!send(fd,json,strlen(json),MSG_NOSIGNAL);
}
static void reply_error(int fd,int32_t code)
{
    uint32_t n=htonl(4),c=htonl((uint32_t)code);
    (void)!send(fd,&n,4,MSG_NOSIGNAL);(void)!send(fd,&c,4,MSG_NOSIGNAL);
}
static void collector_serve(int fd)
{
    uint32_t net;static char buf[70000];
    if(read_exact(fd,&net,4))return;
    uint32_t len=ntohl(net);
    if(len<2||len>=sizeof(buf)||read_exact(fd,buf,len)||buf[0]!=0x02){reply_error(fd,VIRP_ERR_INVALID_LENGTH);return;}
    buf[len]=0;
    cJSON *q=cJSON_Parse(buf+1);
    const cJSON *act=q?cJSON_GetObjectItemCaseSensitive(q,"action"):NULL;
    const cJSON *sid=q?cJSON_GetObjectItemCaseSensitive(q,"session_id"):NULL;
    const cJSON *typ=q?cJSON_GetObjectItemCaseSensitive(q,"artifact_type"):NULL;
    const cJSON *aid=q?cJSON_GetObjectItemCaseSensitive(q,"artifact_id"):NULL;
    const cJSON *ah=q?cJSON_GetObjectItemCaseSensitive(q,"artifact_hash"):NULL;
    const cJSON *body=q?cJSON_GetObjectItemCaseSensitive(q,"artifact_content"):NULL;
    if(!cJSON_IsString(act)||strcmp(act->valuestring,"chain_append")||!cJSON_IsString(sid)||
       !cJSON_IsString(typ)||!cJSON_IsString(aid)||!cJSON_IsString(ah)||!cJSON_IsString(body)||
       !body->valuestring[0]) {
        reply_error(fd,VIRP_ERR_ACTION_FORBIDDEN);cJSON_Delete(q);return;
    }
    /* The production policy decides whether this role may append this type. */
    if(!virp_policy_can_append(node.policy,collector_uid,typ->valuestring)||
       virp_chain_type_is_daemon_reserved(typ->valuestring)) {
        fprintf(stderr,"[collector-sim] POLICY REFUSAL: type '%s'\n",typ->valuestring);
        reply_error(fd,VIRP_ERR_ACTION_FORBIDDEN);cJSON_Delete(q);return;
    }
    unsigned char d[SHA256_DIGEST_LENGTH];char hex[65];
    SHA256((const unsigned char *)body->valuestring,strlen(body->valuestring),d);
    for(int i=0;i<SHA256_DIGEST_LENGTH;i++)snprintf(hex+2*i,3,"%02x",d[i]);
    if(strcmp(hex,ah->valuestring)){reply_error(fd,VIRP_ERR_INVALID_LENGTH);cJSON_Delete(q);return;}
    virp_chain_entry_t e;
    virp_error_t err=virp_chain_append_with_artifact(&node.chain,sid->valuestring,typ->valuestring,
                        aid->valuestring,ah->valuestring,body->valuestring,&e);
    if(err!=VIRP_OK)reply_error(fd,err);
    else {
        char out[512];
        snprintf(out,sizeof(out),"{\"session_id\":\"%s\",\"sequence\":%lld,\"chain_entry_hash\":\"%s\"}",
                 e.session_id,(long long)e.sequence,e.chain_entry_hash);
        reply(fd,out);
    }
    cJSON_Delete(q);
}
static void *collector_thread(void *arg)
{
    (void)arg;
    int ls=socket(AF_UNIX,SOCK_STREAM,0);assert(ls>=0);
    struct sockaddr_un a;memset(&a,0,sizeof(a));a.sun_family=AF_UNIX;
    assert(strlen(collector_path)<sizeof(a.sun_path));
    memcpy(a.sun_path,collector_path,strlen(collector_path)+1);
    unlink(collector_path);
    assert(bind(ls,(struct sockaddr *)&a,sizeof(a))==0);assert(listen(ls,8)==0);
    for(;;){int fd=accept(ls,NULL,NULL);if(fd<0)continue;collector_serve(fd);close(fd);}
    return NULL;
}

/* Unused under an owner policy (the catalog supplies the tier), but a
 * driver must have a classifier. Fail-closed default. */
static virp_trust_tier_t fixture_route(const char *cmd)
{
    /* The same tiers the REAL Cisco driver gives these commands
     * (cisco_gate_tier; pinned by tests/test_onode_review.c). Under owner
     * policy the gate takes the stricter of policy and driver (H4), and a
     * driver that leaves a command UNCLASSIFIED fails it closed — which
     * is what this fixture used to do to every `interface ...` line. */
    if (!cmd) return VIRP_TIER_UNCLASSIFIED;
    if (!strncmp(cmd,"show running-config",19)) return VIRP_TIER_YELLOW;
    if (!strncmp(cmd,"show ",5)) return VIRP_TIER_GREEN;
    if (!strcmp(cmd,"interface Ethernet0/1 switchport mode access") ||
        !strcmp(cmd,"interface Ethernet0/1 no switchport mode")) return VIRP_TIER_YELLOW;
    return VIRP_TIER_UNCLASSIFIED;
}
static char *read_all(const char *path)
{
    FILE *f=fopen(path,"r");if(!f)return NULL;
    assert(!fseek(f,0,SEEK_END));long n=ftell(f);rewind(f);assert(n>0&&n<1024*1024);
    char *s=calloc(1,(size_t)n+1);assert(s);assert(fread(s,1,(size_t)n,f)==(size_t)n);fclose(f);return s;
}
int main(int argc,char **argv)
{
    if(argc!=3||strlen(argv[1])>128)return 2;
    if(getuid()==0)return 2; /* unprivileged fixture only */
    struct stat st;
    if(lstat(argv[1],&st)||!S_ISDIR(st.st_mode)||st.st_uid!=geteuid()||(st.st_mode&077))return 2;
    umask(077);
    char sock[160],db[160],chain_key[160],sign_key[160],pub[160],registry[160],approvals[160];
#define PATH(dst,name) assert(snprintf(dst,sizeof(dst),"%s/" name,argv[1])<(int)sizeof(dst))
    PATH(sock,"onode.sock");PATH(db,"chain.db");PATH(chain_key,"chain.key");
    PATH(sign_key,"sign.key");PATH(pub,"sign.pub");PATH(registry,"approvers.json");
    PATH(approvals,"approvals");PATH(state_path,"device-state.json");PATH(drop_path,"drop-next-response");
#undef PATH
    virp_driver_t fixture={.name="local-port-fixture",.vendor=VIRP_VENDOR_CISCO_IOS,
        .connect=fixture_connect,.execute=fixture_execute,.disconnect=fixture_disconnect,
        .health_check=fixture_health,.route_command=fixture_route};
    assert(virp_driver_register(&fixture)==VIRP_OK);
    assert(onode_init(&node,260,NULL,sock)==VIRP_OK);
    node.gate_max_tier=VIRP_TIER_GREEN;node.execute_v3=true;
    node.ctx=virp_context_new();assert(node.ctx);
    virp_device_t dev;memset(&dev,0,sizeof(dev));
    snprintf(dev.hostname,sizeof(dev.hostname),"kestrel-ios");
    snprintf(dev.host,sizeof(dev.host),"192.168.255.10");
    dev.node_id=260;dev.port=22;dev.vendor=VIRP_VENDOR_CISCO_IOS;dev.enabled=true;
    dev.device_id=virp_device_id_from_hostname(dev.hostname);
    assert(onode_add_device(&node,&dev)==VIRP_OK);
    virp_signing_key_t key;assert(virp_key_generate(&key,VIRP_KEY_TYPE_CHAIN)==VIRP_OK);
    assert(virp_key_save_file(&key,chain_key)==VIRP_OK);virp_key_destroy(&key);
    assert(virp_chain_init(&node.chain,db,chain_key,node.node_id,"local-test")==VIRP_OK);
    node.chain_enabled=true;
    assert(virp_obskey_generate(&node.obskey)==VIRP_OK);
    assert(virp_obskey_save(&node.obskey,sign_key,pub)==VIRP_OK);
    assert(virp_chain_enable_signing(&node.chain,sign_key)==VIRP_OK);
    assert(virp_chain_set_native_epoch(&node.chain,"port-test")==VIRP_OK);
    node.obskey_loaded=true;
    assert(onode_set_approvers(&node,approvals,registry)==VIRP_OK);
    /* MANDATORY OWNER POLICY. One principal (this uid), supervised:
     *   - the port's reads, the switch-wide reads;
     *   - the configuration read and the access-mode change, each only
     *     with independent approval;
     *   - restoration of that change, derived from its grant, usable for
     *     a bounded window after the grant itself expires;
     *   - Ethernet0/2 protected: no grant can mutate it.
     * Nothing else is expressible. */
    char journal[160],policy_path[160];
    assert(snprintf(journal,sizeof(journal),"%s/policy.db",argv[1])<(int)sizeof(journal));
    assert(snprintf(policy_path,sizeof(policy_path),"%s/owner-policy.json",argv[1])<(int)sizeof(policy_path));
    char text[4096];
#define RULE(op,res,extra) "{\"device_id\":\"%016llx\",\"host\":\"192.168.255.10\",\"port\":22,\"vendor\":%d,\"operation\":\"" op "\",\"resource\":\"" res "\"" extra "}"
    unsigned long long did=(unsigned long long)dev.device_id;int ven=(int)VIRP_VENDOR_CISCO_IOS;
    int tn=snprintf(text,sizeof(text),
        "{\"version\":1,\"max_calls\":100000,\"max_disruptive\":0,\"max_inflight\":1,"
        "\"protected\":[{\"device_id\":\"%016llx\",\"resource\":\"port:Ethernet0/2\",\"reason\":\"BLACK-04\"}],"
        "\"principals\":[{\"uid\":%u,\"profile\":\"supervised\",\"expires\":4102444700,\"restore_expires\":4102444800,\"rules\":["
        RULE("port.read","port:Ethernet0/1","") ","
        RULE("port.config.read","port:Ethernet0/1",",\"require_approval\":true") ","
        RULE("switch.read","host","") ","
        RULE("port.access","port:Ethernet0/1",",\"require_approval\":true") ","
        RULE("port.read","port:Ethernet0/2","") ","
        RULE("port.config.read","port:Ethernet0/2","") ","
        RULE("port.access","port:Ethernet0/2","")
        "]}],"
        "\"trusted_appenders\":[{\"uid\":%u,\"types\":[\"evidence_item\"]}]}",
        did,(unsigned)getuid(),did,ven,did,ven,did,ven,did,ven,did,ven,did,ven,did,ven,
        (unsigned)getuid()+1u);
    collector_uid=getuid()+1u; /* a synthetic identity: never this process's */
#undef RULE
    assert(tn>0&&(size_t)tn<sizeof(text));
    FILE *pf=fopen(policy_path,"w");assert(pf);assert(fputs(text,pf)>=0);assert(fclose(pf)==0);
    char *schema=read_all(argv[2]);assert(schema);
    sqlite3 *jdb=NULL;
    assert(sqlite3_open(journal,&jdb)==SQLITE_OK);
    assert(sqlite3_exec(jdb,schema,NULL,NULL,NULL)==SQLITE_OK);free(schema);
    node.policy=virp_policy_parse(text,jdb);assert(node.policy);
    fprintf(stderr,"port fixture: owner policy attached (uid %u)\n",(unsigned)getuid());
    assert(snprintf(collector_path,sizeof(collector_path),"%s/collector.sock",argv[1])<(int)sizeof(collector_path));
    pthread_t ct;assert(pthread_create(&ct,NULL,collector_thread,NULL)==0);pthread_detach(ct);
    save_state();virp_error_t result=onode_start(&node);onode_destroy(&node);
    sqlite3_close(jdb);
    return result==VIRP_OK?0:1;
}
