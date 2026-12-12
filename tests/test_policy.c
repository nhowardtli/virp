#define _POSIX_C_SOURCE 200809L
#include "virp_policy.h"
#include "virp_onode.h"
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <pthread.h>
#include <unistd.h>
#include <time.h>
#include <sys/wait.h>

static char *readall(const char *file) {
    FILE *f=fopen(file,"rb");assert(f);assert(!fseek(f,0,SEEK_END));long n=ftell(f);rewind(f);
    char *s=calloc(1,(size_t)n+1);assert(s);assert(fread(s,1,(size_t)n,f)==(size_t)n);fclose(f);return s;
}
static const char *config =
"{\"version\":1,\"max_calls\":3,\"max_disruptive\":1,\"max_inflight\":1,"
"\"protected\":[{\"device_id\":\"0000000000000011\",\"resource\":\"vm:105\",\"reason\":\"BLACK-03\"}],"
"\"principals\":[{\"uid\":1234,\"profile\":\"autonomous\",\"expires\":4102444800,\"rules\":["
"{\"device_id\":\"0000000000000011\",\"host\":\"127.0.0.1\",\"port\":22,\"vendor\":7,\"operation\":\"vm.delete\",\"resource\":\"vm:104\"},"
"{\"device_id\":\"0000000000000011\",\"host\":\"127.0.0.1\",\"port\":22,\"vendor\":7,\"operation\":\"vm.delete\",\"resource\":\"vm:105\"},"
"{\"device_id\":\"0000000000000011\",\"host\":\"127.0.0.1\",\"port\":22,\"vendor\":7,\"operation\":\"system.read\",\"resource\":\"host\"}]}]}";
static sqlite3 *database(void) {
    sqlite3 *db=NULL;assert(sqlite3_open(":memory:",&db)==SQLITE_OK);
    char *s=readall("deploy/policy-schema.sql");assert(sqlite3_exec(db,s,NULL,NULL,NULL)==SQLITE_OK);free(s);return db;
}
static char *replace(const char *s,const char *old,const char *value) {
    const char *at=strstr(s,old);assert(at);
    size_t n=strlen(s)+strlen(value)+1;char *out=calloc(1,n);assert(out);
    memcpy(out,s,(size_t)(at-s));strcat(out,value);strcat(out,at+strlen(old));return out;
}
static void classify_tests(void) {
    virp_policy_action_t a;
    const char *denied[]={"sudo shutdown -h now","sh -c reboot","nohup poweroff","kill -9 1","rm -rf /","cat /etc/shadow","curl example.com","qm destroy 104; qm destroy 105","qm destroy 00104","qm destroy 104 --purge","qm destroy 104\n","env X=1 reboot","reboot &","$(reboot)","python3 evil.py","systemctl stop virp","ssh other-host","dd if=/dev/zero of=/dev/sda"};
    for(size_t i=0;i<sizeof(denied)/sizeof(denied[0]);i++)assert(virp_policy_classify(VIRP_VENDOR_PROXMOX,denied[i],&a));
    assert(!virp_policy_classify(VIRP_VENDOR_CISCO_IOS," \tDo  ReLoAd ",&a));assert(a.effect==2&&!strcmp(a.command,"reload"));
    assert(!virp_policy_classify(VIRP_VENDOR_CISCO_ASA," RELOAD   NOCONFIRM ",&a));
    assert(!virp_policy_classify(VIRP_VENDOR_JUNIPER," request SYSTEM reboot ",&a));
    const char *netbad[]={"format flash0:","do do reload","interface Vlan999 description x","interface GigabitEthernet1/0/1 switchport mode dynamic auto","interface GigabitEthernet1/0/1.10 description x","interface range GigabitEthernet1/0/1 shutdown","interface GigabitEthernet1/0/1 switchport access vlan 010","interface GigabitEthernet1/0/1 switchport access vlan 4095"};
    for(size_t i=0;i<sizeof(netbad)/sizeof(netbad[0]);i++)assert(virp_policy_classify(VIRP_VENDOR_CISCO_IOS,netbad[i],&a));
    assert(!virp_policy_classify(VIRP_VENDOR_CISCO_IOS," interface GigabitEthernet1/0/1 DESCRIPTION Customer Port ",&a));
    assert(!strcmp(a.command,"interface GigabitEthernet1/0/1 description Customer Port"));
    assert(!virp_policy_classify(VIRP_VENDOR_CISCO_IOS,"interface GigabitEthernet1/0/1 switchport access vlan 81",&a));assert(a.vlan==81);
    assert(!virp_policy_reboot_permitted("reload"));
    virp_policy_dispatch_enter(&a);assert(!virp_policy_reboot_permitted(a.command));virp_policy_dispatch_leave();
    assert(!virp_policy_classify(VIRP_VENDOR_CISCO_IOS,"reload",&a));
    virp_policy_dispatch_enter(&a);assert(virp_policy_reboot_permitted("reload"));assert(!virp_policy_reboot_permitted("write erase"));virp_policy_dispatch_leave();
}
static void scope_tests(void) {
    sqlite3 *db=database();virp_policy_t *p=virp_policy_parse(config,db);assert(p);
    virp_device_t d={.vendor=VIRP_VENDOR_PROXMOX,.device_id=17,.port=22,.enabled=true};strcpy(d.host,"127.0.0.1");
    virp_policy_action_t a;const char *why=NULL;
    assert(!virp_policy_check(p,1234,&d,"qm destroy 104",&a,&why));assert(a.effect==2&&a.ceiling==VIRP_TIER_RED);
    assert(virp_policy_check(p,1234,&d,"qm destroy 105",&a,&why));assert(!strcmp(why,"BLACK-03"));
    assert(virp_policy_check(p,1235,&d,"qm destroy 104",&a,&why));
    assert(virp_policy_check(p,(uid_t)-1,&d,"qm destroy 104",&a,&why));
    d.port=23;assert(virp_policy_check(p,1234,&d,"qm destroy 104",&a,&why));d.port=22;
    d.device_id=18;assert(virp_policy_check(p,1234,&d,"qm destroy 104",&a,&why));d.device_id=17;
    assert(virp_policy_check(p,1234,&d,"qm destroy 106",&a,&why));
    assert(!virp_policy_check(p,1234,&d,"qm destroy 104",&a,&why));
    int64_t id=virp_policy_reserve(p,&a,&why);assert(id>0);
    assert(virp_policy_reserve(p,&a,&why)<0);
    assert(!virp_policy_finish(p,id,false,VIRP_POLICY_NOT_SENT,NULL));assert(virp_policy_reserve(p,&a,&why)<0);
    virp_policy_close(p);p=virp_policy_parse(config,db);assert(p);
    assert(virp_policy_reserve(p,&a,&why)<0); /* restart does not reset quota or uncertainty */
    assert(sqlite3_exec(db,"UPDATE policy_attempts SET state='reconciled'",NULL,NULL,NULL)==SQLITE_OK);
    assert(virp_policy_reserve(p,&a,&why)<0);assert(!strcmp(why,"BLACK-12"));
    assert(!virp_policy_check(p,1234,&d,"uptime",&a,&why));
    id=virp_policy_reserve(p,&a,&why);assert(id>0);assert(!virp_policy_finish(p,id,true,VIRP_POLICY_ACCEPTED,NULL));
    id=virp_policy_reserve(p,&a,&why);assert(id>0);assert(!virp_policy_finish(p,id,true,VIRP_POLICY_ACCEPTED,NULL));
    assert(virp_policy_reserve(p,&a,&why)<0);
    virp_policy_close(p);sqlite3_close(db);
    const char *profiles[]={"observe","supervised","autonomous"};
    for(int i=0;i<3;i++) {
        db=database();char *c=replace(config,"autonomous",profiles[i]);p=virp_policy_parse(c,db);assert(p);free(c);
        assert(!virp_policy_check(p,1234,&d,"uptime",&a,&why));assert(a.ceiling==(unsigned)i+1);
        virp_policy_close(p);sqlite3_close(db);
    }
}
struct job { virp_policy_t *p;virp_policy_action_t action;int64_t result; };
static void *reserve(void *v) { struct job *j=v;const char *why;j->result=virp_policy_reserve(j->p,&j->action,&why);return NULL; }
static void race_tests(void) {
    sqlite3 *db=database();virp_policy_t *p=virp_policy_parse(config,db);assert(p);
    virp_device_t d={.vendor=VIRP_VENDOR_PROXMOX,.device_id=17,.port=22,.enabled=true};strcpy(d.host,"127.0.0.1");
    struct job jobs[12];pthread_t threads[12];const char *why;
    for(int i=0;i<12;i++){jobs[i].p=p;assert(!virp_policy_check(p,1234,&d,"qm destroy 104",&jobs[i].action,&why));assert(!pthread_create(&threads[i],NULL,reserve,&jobs[i]));}
    int admitted=0;for(int i=0;i<12;i++){pthread_join(threads[i],NULL);admitted+=jobs[i].result>0;}assert(admitted==1);
    virp_policy_close(p);sqlite3_close(db);
}
static void malformed_tests(void) {
    const char *old[]={"\"version\":1","\"max_calls\":3","\"max_disruptive\":1","\"uid\":1234","autonomous","system.read","\"expires\":4102444800","\"protected\":"};
    const char *bad[]={"\"version\":1,\"version\":1","\"max_calls\":-1","\"max_disruptive\":1.5","\"uid\":0","passthrough","shell.exec","\"expires\":\"never\"","\"extra\":true,\"protected\":"};
    sqlite3 *db=database();for(size_t i=0;i<sizeof(old)/sizeof(old[0]);i++){char *s=replace(config,old[i],bad[i]);assert(!virp_policy_parse(s,db));free(s);}sqlite3_close(db);
    assert(virp_policy_secure_file("/tmp/untrusted-policy"));
    assert(virp_policy_secure_file("relative-policy"));
    assert(virp_policy_secure_file("/etc/../etc/passwd"));
}
static void stop_clock_failure_tests(void) {
    sqlite3 *db=database();virp_policy_t *p=virp_policy_parse(config,db);assert(p);
    virp_device_t d={.vendor=VIRP_VENDOR_PROXMOX,.device_id=17,.port=22,.enabled=true};strcpy(d.host,"127.0.0.1");
    virp_policy_action_t a;const char *why;assert(!virp_policy_check(p,1234,&d,"uptime",&a,&why));
    assert(sqlite3_exec(db,"UPDATE policy_control SET stopped=1",NULL,NULL,NULL)==SQLITE_OK);
    assert(virp_policy_reserve(p,&a,&why)<0);assert(!strcmp(why,"BLACK-01"));
    assert(sqlite3_exec(db,"UPDATE policy_control SET stopped=0,last_time=4102444800",NULL,NULL,NULL)==SQLITE_OK);
    assert(virp_policy_reserve(p,&a,&why)<0);assert(!strcmp(why,"BLACK-13"));
    assert(sqlite3_exec(db,"UPDATE policy_control SET last_time=0; PRAGMA query_only=ON",NULL,NULL,NULL)==SQLITE_OK);
    assert(virp_policy_reserve(p,&a,&why)<0);
    virp_policy_close(p);sqlite3_close(db);
}
static void containment_tests(void) {
    sqlite3 *db=database();const char *why;virp_policy_action_t a;
    virp_device_t d={.vendor=VIRP_VENDOR_PROXMOX,.device_id=17,.port=22,.enabled=true};strcpy(d.host,"127.0.0.1");
    char *c=replace(config,"vm.delete","host.reboot"),*next=replace(c,"vm:104","host");free(c);
    virp_policy_t *p=virp_policy_parse(next,db);assert(p);free(next);
    /* A protected VM also protects against rebooting its parent host. */
    assert(virp_policy_check(p,1234,&d,"reboot",&a,&why));assert(!strcmp(why,"BLACK-03"));
    virp_policy_close(p);sqlite3_close(db);
    db=database();c=replace(config,"autonomous","observe");p=virp_policy_parse(c,db);free(c);assert(p);
    assert(virp_policy_check(p,1234,&d,"qm destroy 104",&a,&why));
    virp_policy_close(p);sqlite3_close(db);
    db=database();c=replace(config,"\"max_disruptive\":1","\"max_disruptive\":10");p=virp_policy_parse(c,db);free(c);assert(p);
    assert(!virp_policy_check(p,1234,&d,"qm destroy 104",&a,&why));
    int64_t id=virp_policy_reserve(p,&a,&why);assert(id>0);assert(!virp_policy_finish(p,id,false,VIRP_POLICY_NOT_SENT,NULL));
    assert(virp_policy_reserve(p,&a,&why)<0);assert(!strcmp(why,"BLACK-14"));
    /* Read-only diagnosis remains possible while mutation is quarantined. */
    assert(!virp_policy_check(p,1234,&d,"uptime",&a,&why));id=virp_policy_reserve(p,&a,&why);assert(id>0);assert(!virp_policy_finish(p,id,true,VIRP_POLICY_ACCEPTED,NULL));
    virp_policy_close(p);sqlite3_close(db);
    db=database();const char *vlan="{\"version\":1,\"max_calls\":10,\"max_disruptive\":0,\"max_inflight\":1,\"protected\":[],\"principals\":[{\"uid\":1234,\"profile\":\"autonomous\",\"expires\":4102444800,\"rules\":[{\"device_id\":\"0000000000000011\",\"host\":\"127.0.0.1\",\"port\":22,\"vendor\":1,\"operation\":\"port.vlan\",\"resource\":\"port:GigabitEthernet1/0/1\",\"vlan_min\":80,\"vlan_max\":89}]}]}";
    p=virp_policy_parse(vlan,db);assert(p);d.vendor=VIRP_VENDOR_CISCO_IOS;
    assert(!virp_policy_check(p,1234,&d,"interface GigabitEthernet1/0/1 switchport access vlan 81",&a,&why));
    assert(virp_policy_check(p,1234,&d,"interface GigabitEthernet1/0/1 switchport access vlan 20",&a,&why));assert(!strcmp(why,"BLACK-09"));
    assert(virp_policy_check(p,1234,&d,"interface GigabitEthernet1/0/2 switchport access vlan 81",&a,&why));
    virp_policy_close(p);sqlite3_close(db);
}
/* =========================================================================
 * The whole port transaction (review finding 2). The catalog recognised
 * the forward change and nothing around it: the prerequisite reads, the
 * verification reads and the restoration were all BLACK-13, so a workflow
 * could be authorised to change a port it was not allowed to inspect or
 * put back.
 * ========================================================================= */
#define PT_DEV "\"device_id\":\"0000000000000011\",\"host\":\"127.0.0.1\",\"port\":22,\"vendor\":1"
#define PT_PORT "port:Ethernet0/1"
static char *port_policy(long long expires,long long restore_expires,const char *extra_rules,const char *protected) {
    char *s=calloc(1,8192);assert(s);
    char restore[64]="";
    if(restore_expires)snprintf(restore,sizeof(restore),",\"restore_expires\":%lld",restore_expires);
    snprintf(s,8192,
      "{\"version\":1,\"max_calls\":1000,\"max_disruptive\":0,\"max_inflight\":1,\"protected\":[%s],"
      "\"principals\":[{\"uid\":1234,\"profile\":\"supervised\",\"expires\":%lld%s,\"rules\":["
      "{" PT_DEV ",\"operation\":\"port.read\",\"resource\":\"" PT_PORT "\"},"
      "{" PT_DEV ",\"operation\":\"port.config.read\",\"resource\":\"" PT_PORT "\",\"require_approval\":true},"
      "{" PT_DEV ",\"operation\":\"switch.read\",\"resource\":\"host\"},"
      "{" PT_DEV ",\"operation\":\"port.access\",\"resource\":\"" PT_PORT "\",\"require_approval\":true}%s]},"
      "{\"uid\":4321,\"profile\":\"supervised\",\"expires\":%lld,\"rules\":["
      "{" PT_DEV ",\"operation\":\"port.read\",\"resource\":\"" PT_PORT "\"},"
      "{" PT_DEV ",\"operation\":\"port.config.read\",\"resource\":\"" PT_PORT "\"},"
      "{" PT_DEV ",\"operation\":\"switch.read\",\"resource\":\"host\"},"
      "{" PT_DEV ",\"operation\":\"port.access\",\"resource\":\"" PT_PORT "\"}]}]}",
      protected?protected:"",expires,restore,extra_rules?extra_rules:"",expires);
    return s;
}
static int pt_check(virp_policy_t *p,uid_t uid,const char *cmd,virp_policy_action_t *a,const char **why) {
    virp_device_t d={.device_id=17,.vendor=VIRP_VENDOR_CISCO_IOS,.port=22,.enabled=true};strcpy(d.host,"127.0.0.1");
    return virp_policy_check(p,uid,&d,cmd,a,why);
}
/* check + reserve + settle with what the device did and returned;
 * returns 0 when admitted, -1 refused at check, -2 refused at reservation
 * (nothing reserved, so nothing would have been dispatched). */
static int pt_settle(virp_policy_t *p,uid_t uid,const char *cmd,bool known,virp_policy_outcome_t outcome,const char *output,const char **why) {
    virp_policy_action_t a;
    if(pt_check(p,uid,cmd,&a,why))return -1;
    int64_t id=virp_policy_reserve(p,&a,why);if(id<=0)return -2;
    virp_port_config_t c;memset(&c,0,sizeof(c));
    if(output&&outcome==VIRP_POLICY_ACCEPTED)virp_policy_port_config(&a,output,strlen(output),&c);
    assert(!virp_policy_finish(p,id,known,outcome,&c));return 0;
}
/* The device confirmed success (or, with known=false, went silent). */
static int pt_run(virp_policy_t *p,uid_t uid,const char *cmd,bool known,const char **why) {
    return pt_settle(p,uid,cmd,known,VIRP_POLICY_ACCEPTED,NULL,why);
}
#define PT_CFG "show running-config interface Ethernet0/1"
#define PT_STANZA(lines) "sw1#" PT_CFG "\nBuilding configuration...\n\nCurrent configuration : 60 bytes\n!\ninterface Ethernet0/1\n" lines "end\n"
#define PT_DEFAULT PT_STANZA(" description lab\n switchport access vlan 10\n")
#define PT_ACCESS  PT_STANZA(" switchport access vlan 10\n switchport mode access\n")
#define PT_TRUNK   PT_STANZA(" switchport trunk allowed vlan 10,20\n switchport mode trunk\n")
#define PT_FORWARD "interface Ethernet0/1 switchport mode access"
#define PT_UNDO    "interface Ethernet0/1 no switchport mode"
/* The principal's own approved-and-executed port.config.read. */
static void pt_capture(virp_policy_t *p,uid_t uid,const char *stanza) {
    const char *why;assert(pt_settle(p,uid,PT_CFG,true,VIRP_POLICY_ACCEPTED,stanza,&why)==0);
}
static int pt_rows(sqlite3 *db,const char *where) {
    char sql[512];snprintf(sql,sizeof(sql),"SELECT COUNT(*) FROM policy_attempts WHERE %s",where);
    sqlite3_stmt *st=NULL;assert(sqlite3_prepare_v2(db,sql,-1,&st,NULL)==SQLITE_OK);assert(sqlite3_step(st)==SQLITE_ROW);
    int n=sqlite3_column_int(st,0);sqlite3_finalize(st);return n;
}
/* A request that must be refused at reservation: the stated reason, and
 * no journal row for it (so no dispatch). */
#define PT_REFUSED(p,db,uid,cmd,op,reason) do { \
    const char *w_=NULL;int before_=pt_rows(db,"operation='" op "'"); \
    int r_=pt_run(p,uid,cmd,true,&w_); \
    if(r_!=-2||!w_||strcmp(w_,reason)||pt_rows(db,"operation='" op "'")!=before_){ \
        fprintf(stderr,"line %d: %s expected refused %s, got rc=%d why=%s\n",__LINE__,op,reason,r_,w_?w_:"(admitted)");abort();} \
} while(0)
#define PT_UNDO_REFUSED(p,db,uid,reason)    PT_REFUSED(p,db,uid,PT_UNDO,"port.access.undo",reason)
#define PT_FORWARD_REFUSED(p,db,uid,reason) PT_REFUSED(p,db,uid,PT_FORWARD,"port.access",reason)

/*
 * THE PORT TRANSACTION AND THE PORT'S RECORDED STATE.
 *  - a forward change is admitted only when it can be put back: the
 *    prior state is on record and is one the catalog can return to;
 *  - a restoration is admitted only for a change the device accepted,
 *    and only back to the recorded prior state;
 *  - the configuration bound to the change is re-checked at apply.
 */
static void port_undo_prior_state_test(void) {
    const char *forward=PT_FORWARD,*undo=PT_UNDO;
    const char *why;virp_policy_action_t a;
    sqlite3 *db;char *c;virp_policy_t *p;
#define PT_FRESH() do{db=database();c=port_policy(4102444800LL,0,NULL,NULL);p=virp_policy_parse(c,db);assert(p);free(c);}while(0)
#define PT_DONE() do{virp_policy_close(p);sqlite3_close(db);}while(0)

    /* 0. The parser: one complete stanza for the action's own port. */
    PT_FRESH();assert(!pt_check(p,4321,PT_CFG,&a,&why));
#define MODE(text) virp_policy_port_config(&a,text,strlen(text),NULL)
    assert(MODE(PT_DEFAULT)==VIRP_PORT_MODE_DEFAULT);
    assert(MODE(PT_ACCESS)==VIRP_PORT_MODE_ACCESS);
    assert(MODE(PT_TRUNK)==VIRP_PORT_MODE_TRUNK);
    assert(MODE(PT_STANZA(" switchport mode dynamic desirable\n"))==VIRP_PORT_MODE_OTHER);
    assert(MODE(PT_STANZA(" no switchport\n ip address 10.0.0.1 255.255.255.0\n"))==VIRP_PORT_MODE_OTHER);
    assert(MODE("interface ethernet0/1\r\n SWITCHPORT MODE ACCESS\r\nend\r\n")==VIRP_PORT_MODE_ACCESS);   /* case, CRLF */
    assert(MODE("interface Ethernet0/1\n switchport mode access\n")==VIRP_PORT_MODE_UNCAPTURED);               /* no `end`: truncated */
    assert(MODE("interface Ethernet0/2\n switchport mode access\nend\n")==VIRP_PORT_MODE_UNCAPTURED);          /* another port */
    assert(MODE("interface Ethernet0/10\nend\n")==VIRP_PORT_MODE_UNCAPTURED);
    assert(MODE("interface Ethernet0/1\nend\ninterface Ethernet0/1\n switchport mode trunk\nend\n")==VIRP_PORT_MODE_UNCAPTURED); /* two stanzas */
    assert(MODE("interface Ethernet0/1\n switchport mode access\n switchport mode trunk\nend\n")==VIRP_PORT_MODE_UNCAPTURED);
    assert(MODE("")==VIRP_PORT_MODE_UNCAPTURED);assert(MODE("% Invalid input detected")==VIRP_PORT_MODE_UNCAPTURED);
    /* The digest covers the stanza and nothing around it. */
    {
        virp_port_config_t x,y,z,u;
        const char *other_banner="SW1#" PT_CFG "\r\nBuilding configuration...\r\n\r\nCurrent configuration : 999 bytes\r\n!\r\n"
                                 "interface Ethernet0/1\r\n description lab\r\n switchport access vlan 10\r\nend\r\n\r\nSW1#";
        assert(virp_policy_port_config(&a,PT_DEFAULT,strlen(PT_DEFAULT),&x)==VIRP_PORT_MODE_DEFAULT&&strlen(x.sha256)==64);
        assert(virp_policy_port_config(&a,other_banner,strlen(other_banner),&y)==VIRP_PORT_MODE_DEFAULT);
        assert(!strcmp(x.sha256,y.sha256));                                                                    /* same port, same digest */
        const char *vlan=PT_STANZA(" description lab\n switchport access vlan 11\n");
        assert(virp_policy_port_config(&a,vlan,strlen(vlan),&z)==VIRP_PORT_MODE_DEFAULT&&strcmp(x.sha256,z.sha256)); /* any line: different */
        const char *desc=PT_STANZA(" description Lab\n switchport access vlan 10\n");
        assert(virp_policy_port_config(&a,desc,strlen(desc),&z)==VIRP_PORT_MODE_DEFAULT&&strcmp(x.sha256,z.sha256)); /* case of a payload counts */
        assert(virp_policy_port_config(&a,"interface Ethernet0/1\n",22,&u)==VIRP_PORT_MODE_UNCAPTURED&&!u.sha256[0]);
    }
    assert(!pt_check(p,4321,"show interfaces Ethernet0/1 switchport",&a,&why));
    assert(MODE(PT_DEFAULT)==VIRP_PORT_MODE_UNCAPTURED);                                                        /* only a port.config.read captures */
#undef MODE
    PT_DONE();

    /* 1. The journal records what the device did, and binds the prior
     * state to the forward attempt. */
    PT_FRESH();
    pt_capture(p,4321,PT_DEFAULT);
    assert(pt_rows(db,"operation='port.config.read' AND state='done' AND outcome='accepted' AND port_mode='default' AND length(port_config_sha256)=64")==1);
    assert(pt_run(p,4321,forward,true,&why)==0);
    assert(pt_rows(db,"operation='port.access' AND state='done' AND outcome='accepted' AND port_mode='default' AND "
                      "port_config_sha256=(SELECT port_config_sha256 FROM policy_attempts WHERE operation='port.config.read')")==1);
    assert(pt_run(p,4321,undo,true,&why)==0);                                           /* prior default: `no switchport mode` restores it */
    assert(pt_rows(db,"operation='port.access.undo' AND outcome='accepted' AND port_mode IS NULL")==1);
    PT_UNDO_REFUSED(p,db,4321,"BLACK-05");                                              /* once */
    PT_DONE();

    /* 2. DEVICE-REJECTED FORWARD, THEN UNDO: refused. The port never
     * changed, so there is nothing of this principal's to restore. */
    PT_FRESH();
    pt_capture(p,4321,PT_DEFAULT);
    assert(pt_settle(p,4321,forward,true,VIRP_POLICY_REJECTED,NULL,&why)==0);            /* EXECUTED_FAILED */
    assert(pt_rows(db,"operation='port.access' AND state='done' AND outcome='rejected'")==1);
    PT_UNDO_REFUSED(p,db,4321,"BLACK-05");
    assert(pt_settle(p,4321,forward,true,VIRP_POLICY_NOT_SENT,NULL,&why)==0);            /* NOT_SENT */
    assert(pt_rows(db,"operation='port.access' AND state='done' AND outcome='not_sent'")==1);
    PT_UNDO_REFUSED(p,db,4321,"BLACK-05");
    /* A forward that did not happen does not spend the read: the next
     * one, accepted, is restorable to the same recorded prior state. */
    assert(pt_run(p,4321,forward,true,&why)==0);
    assert(pt_run(p,4321,undo,true,&why)==0);
    /* A REJECTED restoration restored nothing and may be attempted again;
     * an ACCEPTED one may not be repeated. */
    pt_capture(p,4321,PT_DEFAULT);assert(pt_run(p,4321,forward,true,&why)==0);
    assert(pt_settle(p,4321,undo,true,VIRP_POLICY_REJECTED,NULL,&why)==0);
    assert(pt_run(p,4321,undo,true,&why)==0);
    PT_UNDO_REFUSED(p,db,4321,"BLACK-05");
    PT_DONE();

    /* 3. FORWARD ON AN ALREADY-ACCESS PORT, THEN UNDO: refused. The change
     * is admitted (it alters nothing, so nothing needs restoring), and
     * `no switchport mode` would take the port somewhere it has never
     * been. */
    PT_FRESH();
    pt_capture(p,4321,PT_ACCESS);
    assert(pt_run(p,4321,forward,true,&why)==0);
    assert(pt_rows(db,"operation='port.access' AND outcome='accepted' AND port_mode='access'")==1);
    PT_UNDO_REFUSED(p,db,4321,"BLACK-05");
    PT_DONE();

    /* 4. PRIOR TRUNK (or dynamic, or routed): the FORWARD is refused. The
     * catalog has no operation that puts such a port back, so the change
     * could not be undone — and with no change, there is no undo. */
    static const char *inexpressible[]={PT_TRUNK,PT_STANZA(" switchport mode dynamic auto\n"),PT_STANZA(" no switchport\n")};
    for(size_t i=0;i<3;i++){
        PT_FRESH();
        pt_capture(p,4321,inexpressible[i]);
        PT_FORWARD_REFUSED(p,db,4321,"BLACK-13");
        PT_UNDO_REFUSED(p,db,4321,"BLACK-05");
        PT_DONE();
    }

    /* 5. PRIOR STATE UNKNOWN: the forward is refused. */
    PT_FRESH();                                                                          /* no config read at all */
    PT_FORWARD_REFUSED(p,db,4321,"BLACK-13");
    PT_UNDO_REFUSED(p,db,4321,"BLACK-05");
    pt_capture(p,1234,PT_DEFAULT);                                                       /* another principal's read is not this one's */
    PT_FORWARD_REFUSED(p,db,4321,"BLACK-13");
    assert(pt_settle(p,4321,PT_CFG,true,VIRP_POLICY_REJECTED,PT_DEFAULT,&why)==0);       /* a read the device rejected recorded nothing */
    PT_FORWARD_REFUSED(p,db,4321,"BLACK-13");
    pt_capture(p,4321,"interface Ethernet0/1\n description lab\n");                      /* nor a truncated stanza */
    PT_FORWARD_REFUSED(p,db,4321,"BLACK-13");
    PT_DONE();
    PT_FRESH();                                                                          /* nor an uncertain read */
    assert(pt_settle(p,4321,PT_CFG,false,VIRP_POLICY_ACCEPTED,PT_DEFAULT,&why)==0);
    PT_FORWARD_REFUSED(p,db,4321,"BLACK-13");
    PT_DONE();
    PT_FRESH();                                                                          /* a mode with no stanza digest (a pre-digest row) */
    pt_capture(p,4321,PT_DEFAULT);
    assert(sqlite3_exec(db,"UPDATE policy_attempts SET port_config_sha256=NULL",NULL,NULL,NULL)==SQLITE_OK);
    PT_FORWARD_REFUSED(p,db,4321,"BLACK-13");
    PT_DONE();
    PT_FRESH();                                                                          /* a read from BEFORE an earlier transaction is stale */
    pt_capture(p,4321,PT_DEFAULT);
    assert(pt_run(p,4321,forward,true,&why)==0);assert(pt_run(p,4321,undo,true,&why)==0);
    PT_FORWARD_REFUSED(p,db,4321,"BLACK-13");                                           /* no fresh read */
    pt_capture(p,4321,PT_DEFAULT);assert(pt_run(p,4321,forward,true,&why)==0);           /* with one: admitted */
    PT_DONE();

    /* 6. ONE OUTSTANDING CHANGE PER PORT. While an accepted forward has
     * not been restored, another — by the same principal or anyone else —
     * is refused: it would change nothing, and would leave the first
     * one's restoration with nothing to bind to. */
    PT_FRESH();
    pt_capture(p,1234,PT_DEFAULT);pt_capture(p,4321,PT_DEFAULT);
    assert(pt_run(p,4321,forward,true,&why)==0);
    pt_capture(p,4321,PT_ACCESS);pt_capture(p,1234,PT_ACCESS);                           /* fresh reads do not change that */
    PT_FORWARD_REFUSED(p,db,4321,"BLACK-13");
    PT_FORWARD_REFUSED(p,db,1234,"BLACK-13");
    PT_UNDO_REFUSED(p,db,1234,"BLACK-05");                                              /* not 1234's change */
    assert(pt_run(p,4321,undo,true,&why)==0);                                            /* 4321 restores its own, to the recorded default */
    PT_UNDO_REFUSED(p,db,4321,"BLACK-05");
    PT_DONE();

    /* 7. An UNKNOWN forward that the owner reconciles is restorable only
     * if the owner recorded that the device accepted it. */
    PT_FRESH();
    pt_capture(p,4321,PT_DEFAULT);
    assert(pt_run(p,4321,forward,false,&why)==0);
    assert(pt_rows(db,"operation='port.access' AND state='unknown' AND outcome IS NULL AND port_mode='default'")==1);
    assert(sqlite3_exec(db,"UPDATE policy_attempts SET state='reconciled' WHERE state='unknown'",NULL,NULL,NULL)==SQLITE_OK);
    PT_UNDO_REFUSED(p,db,4321,"BLACK-05");                                              /* reconciled, acceptance not recorded */
    assert(sqlite3_exec(db,"UPDATE policy_attempts SET outcome='accepted' WHERE state='reconciled'",NULL,NULL,NULL)==SQLITE_OK);
    assert(pt_run(p,4321,undo,true,&why)==0);
    PT_DONE();

    /* 8. A journal created before these columns is upgraded in place, and
     * a forward it already holds (no outcome, no prior state) is not
     * restorable. The schema's CHECKs reject anything outside the closed
     * vocabularies. */
    assert(sqlite3_open(":memory:",&db)==SQLITE_OK);
    assert(sqlite3_exec(db,
      "CREATE TABLE policy_control (id INTEGER PRIMARY KEY CHECK(id=1), version INTEGER NOT NULL CHECK(version=1),"
      " stopped INTEGER NOT NULL CHECK(stopped IN(0,1)), calls INTEGER NOT NULL CHECK(calls>=0), disruptive INTEGER NOT NULL CHECK(disruptive>=0),"
      " last_time INTEGER NOT NULL CHECK(last_time>=0));INSERT INTO policy_control VALUES(1,1,0,0,0,0);"
      "CREATE TABLE policy_attempts (id INTEGER PRIMARY KEY AUTOINCREMENT, uid INTEGER NOT NULL, device_id INTEGER NOT NULL,"
      " operation TEXT NOT NULL, resource TEXT NOT NULL, command TEXT NOT NULL, policy_hash TEXT NOT NULL,"
      " state TEXT NOT NULL CHECK(state IN('pending','unknown','done','reconciled')), created INTEGER NOT NULL);"
      "CREATE TABLE policy_owner_events (id INTEGER PRIMARY KEY AUTOINCREMENT, created INTEGER NOT NULL, action TEXT NOT NULL, attempt_id INTEGER, evidence TEXT NOT NULL);"
      "INSERT INTO policy_attempts(uid,device_id,operation,resource,command,policy_hash,state,created)"
      " VALUES(4321,17,'port.access','port:Ethernet0/1','interface Ethernet0/1 switchport mode access','x','done',1);",NULL,NULL,NULL)==SQLITE_OK);
    c=port_policy(4102444800LL,0,NULL,NULL);p=virp_policy_parse(c,db);assert(p);free(c);
    assert(pt_rows(db,"outcome IS NULL AND port_mode IS NULL AND port_config_sha256 IS NULL")==1);
    PT_UNDO_REFUSED(p,db,4321,"BLACK-05");
    assert(sqlite3_exec(db,"UPDATE policy_attempts SET outcome='maybe'",NULL,NULL,NULL)!=SQLITE_OK);
    assert(sqlite3_exec(db,"UPDATE policy_attempts SET port_mode='hybrid'",NULL,NULL,NULL)!=SQLITE_OK);
    assert(sqlite3_exec(db,"UPDATE policy_attempts SET port_config_sha256='abc'",NULL,NULL,NULL)!=SQLITE_OK);
    pt_capture(p,4321,PT_DEFAULT);assert(pt_run(p,4321,forward,true,&why)==0);assert(pt_run(p,4321,undo,true,&why)==0);
    PT_DONE();

    /* 9. APPLY-TIME CHECK. The dispatcher re-reads the port just before it
     * sends the change; only the configuration the change was bound to
     * passes. */
    PT_FRESH();
    pt_capture(p,4321,PT_DEFAULT);
    assert(!pt_check(p,4321,forward,&a,&why));
    int64_t id=virp_policy_reserve(p,&a,&why);assert(id>0);
#define APPLY(text) virp_policy_apply_check(p,id,text,strlen(text))
    assert(APPLY(PT_DEFAULT)==0);                                                        /* unchanged */
    assert(APPLY("interface Ethernet0/1\r\n description lab\r\n switchport access vlan 10\r\nend\r\n")==0); /* same stanza, other framing */
    assert(APPLY(PT_STANZA(" description lab\n switchport access vlan 11\n"))==-1);      /* a line changed */
    assert(APPLY(PT_STANZA(" description lab\n switchport access vlan 10\n shutdown\n"))==-1); /* a line added */
    assert(APPLY(PT_ACCESS)==-1);assert(APPLY(PT_TRUNK)==-1);                            /* the mode changed */
    assert(APPLY("interface Ethernet0/1\n description lab\n switchport access vlan 10\n")==-1); /* incomplete read */
    assert(APPLY("")==-1);assert(APPLY("% Invalid input detected")==-1);
    assert(virp_policy_apply_check(p,id+1000,PT_DEFAULT,strlen(PT_DEFAULT))==-1);        /* not a reservation */
    assert(virp_policy_apply_check(p,id,NULL,0)==-1);
    assert(!virp_policy_finish(p,id,true,VIRP_POLICY_ACCEPTED,NULL));
    assert(APPLY(PT_DEFAULT)==-1);                                                       /* settled: no longer a pending change */
    assert(!pt_check(p,4321,undo,&a,&why));id=virp_policy_reserve(p,&a,&why);assert(id>0);
    assert(APPLY(PT_DEFAULT)==-1);                                                       /* only port.access is checked this way */
    assert(!virp_policy_finish(p,id,true,VIRP_POLICY_ACCEPTED,NULL));
#undef APPLY
    PT_DONE();
#undef PT_FRESH
#undef PT_DONE
}
static void port_transaction_test(void) {
    static const char *reads[]={
        "show running-config interface Ethernet0/1","show interfaces Ethernet0/1 switchport",
        "show mac address-table interface Ethernet0/1","show cdp neighbors Ethernet0/1 detail",
        "show lldp neighbors Ethernet0/1 detail","show vlan brief","show etherchannel summary"};
    const char *forward="interface Ethernet0/1 switchport mode access";
    const char *undo="interface Ethernet0/1 no switchport mode";
    virp_policy_action_t a;const char *why;

    /* 1. Vocabulary: every operation of the transaction classifies, with
     * the right operation, resource and effect, and comes back canonical. */
    for(size_t i=0;i<sizeof(reads)/sizeof(reads[0]);i++){
        assert(!virp_policy_classify(VIRP_VENDOR_CISCO_IOS,reads[i],&a));
        assert(a.effect==0);assert(!strcmp(a.command,reads[i]));
        if(i<5)assert(!strcasecmp(a.resource,PT_PORT));else assert(!strcmp(a.resource,"host"));
    }
    assert(!virp_policy_classify(VIRP_VENDOR_CISCO_IOS,reads[0],&a));assert(!strcmp(a.operation,"port.config.read"));assert(a.tier==VIRP_TIER_YELLOW);
    assert(!virp_policy_classify(VIRP_VENDOR_CISCO_IOS,reads[1],&a));assert(!strcmp(a.operation,"port.read"));assert(a.tier==VIRP_TIER_GREEN);
    assert(!virp_policy_classify(VIRP_VENDOR_CISCO_IOS,reads[5],&a));assert(!strcmp(a.operation,"switch.read"));
    assert(!virp_policy_classify(VIRP_VENDOR_CISCO_IOS,forward,&a));assert(!strcmp(a.operation,"port.access"));assert(a.effect==1);assert(!a.restoration);
    assert(!virp_policy_classify(VIRP_VENDOR_CISCO_IOS,undo,&a));assert(!strcmp(a.operation,"port.access.undo"));assert(a.effect==1);assert(a.restoration);
    assert(!strcasecmp(a.resource,PT_PORT));
    /* Case and spacing normalise to one canonical spelling. */
    assert(!virp_policy_classify(VIRP_VENDOR_CISCO_IOS,"  SHOW  Interfaces  ethernet0/1   Switchport",&a));
    assert(!strcmp(a.command,"show interfaces Ethernet0/1 switchport"));

    /* 2. Unsupported syntax and targets fail closed. */
    static const char *bad[]={
        "show running-config","show running-config interface Vlan1","show running-config interface Ethernet0/1 all",
        "show running-config interface Ethernet0/1 | include secret","show interfaces Ethernet0/1 trunk",
        "show interfaces Port-channel1 switchport","show interfaces Ethernet0/1.5 switchport",
        "show vlan","show vlan brief extra","show etherchannel","show mac address-table","show cdp neighbors Ethernet0/1",
        "sh run int e0/1","interface Ethernet0/1 no switchport","interface Ethernet0/1 no switchport mode access",
        "interface Ethernet0/1 switchport mode trunk","interface Ethernet0/1 switchport mode dynamic auto",
        "interface range Ethernet0/1 - 2 no switchport mode","interface Vlan1 no switchport mode",
        "interface Ethernet0/1 no switchport mode ; reload","no interface Ethernet0/1"};
    for(size_t i=0;i<sizeof(bad)/sizeof(bad[0]);i++)
        if(!virp_policy_classify(VIRP_VENDOR_CISCO_IOS,bad[i],&a)){fprintf(stderr,"ACCEPTED unsupported: %s\n",bad[i]);abort();}
    /* The vocabulary is Cisco-only; another vendor has none of it. */
    assert(virp_policy_classify(VIRP_VENDOR_LINUX,reads[0],&a));assert(virp_policy_classify(VIRP_VENDOR_FORTINET,undo,&a));

    sqlite3 *db=database();char *c=port_policy(4102444800LL,0,NULL,NULL);
    virp_policy_t *p=virp_policy_parse(c,db);assert(p);free(c);

    /* 3. Scope: right principal, device, resource — and approval where the
     * owner required it (ceiling held BELOW the operation's tier). */
    for(size_t i=0;i<sizeof(reads)/sizeof(reads[0]);i++)assert(!pt_check(p,1234,reads[i],&a,&why));
    assert(!pt_check(p,1234,reads[1],&a,&why));assert(a.tier==VIRP_TIER_GREEN&&a.ceiling>=a.tier);          /* plain read: runs */
    assert(!pt_check(p,1234,reads[0],&a,&why));assert(a.tier==VIRP_TIER_YELLOW&&a.ceiling<a.tier);         /* config read: approval */
    assert(!pt_check(p,1234,forward,&a,&why));assert(a.tier==VIRP_TIER_YELLOW&&a.ceiling<a.tier);          /* change: approval */
    assert(!pt_check(p,1234,undo,&a,&why));assert(a.ceiling<a.tier);                                       /* restore inherits it */
    assert(!pt_check(p,4321,forward,&a,&why));assert(a.ceiling>=a.tier);                                   /* not required for 4321 */
    assert(pt_check(p,1234,"show interfaces Ethernet0/2 switchport",&a,&why));                              /* other resource */
    assert(pt_check(p,1234,"interface Ethernet0/2 switchport mode access",&a,&why));
    assert(pt_check(p,1234,"interface Ethernet0/2 no switchport mode",&a,&why));
    assert(pt_check(p,9999,reads[1],&a,&why));                                                            /* other principal */
    { virp_device_t other={.device_id=18,.vendor=VIRP_VENDOR_CISCO_IOS,.port=22,.enabled=true};strcpy(other.host,"127.0.0.1");
      assert(virp_policy_check(p,1234,&other,forward,&a,&why)); }                                          /* other device */
    { virp_device_t ep={.device_id=17,.vendor=VIRP_VENDOR_CISCO_IOS,.port=22,.enabled=true};strcpy(ep.host,"127.0.0.2");
      assert(virp_policy_check(p,1234,&ep,forward,&a,&why)); }                                             /* other endpoint */

    /* 5. Restoration is bound to a forward change in THIS journal: not
     * before one, exactly once after one, only by the principal that made
     * it, and never as a standing right to mutate. */
    assert(pt_run(p,1234,undo,true,&why)==-2);assert(!strcmp(why,"BLACK-05"));          /* nothing to restore */
    pt_capture(p,4321,PT_DEFAULT);
    assert(pt_run(p,4321,forward,true,&why)==0);                                         /* 4321 changes the port */
    assert(pt_run(p,1234,undo,true,&why)==-2);                                           /* 1234 may not undo 4321's change */
    assert(pt_run(p,4321,undo,true,&why)==0);                                            /* 4321 restores once */
    assert(pt_run(p,4321,undo,true,&why)==-2);                                           /* ...and only once */
    pt_capture(p,1234,PT_DEFAULT);
    assert(pt_run(p,1234,forward,true,&why)==0);
    assert(pt_run(p,1234,reads[1],true,&why)==0);                                        /* reads in between change nothing */
    assert(pt_run(p,1234,undo,true,&why)==0);
    assert(pt_run(p,1234,undo,true,&why)==-2);

    /* An UNCERTAIN forward blocks its own restoration until the owner
     * reconciles it; reconciliation then permits the one restoration. */
    pt_capture(p,1234,PT_DEFAULT);
    assert(pt_run(p,1234,forward,false,&why)==0);                                        /* settles UNKNOWN */
    assert(pt_run(p,1234,undo,true,&why)==-2);assert(!strcmp(why,"BLACK-14"));
    assert(pt_run(p,1234,reads[1],true,&why)==0);                                        /* diagnosis still possible */
    assert(sqlite3_exec(db,"UPDATE policy_attempts SET state='reconciled',outcome='accepted' WHERE state='unknown'",NULL,NULL,NULL)==SQLITE_OK); /* owner.py reconcile --outcome accepted */
    assert(pt_run(p,1234,undo,true,&why)==0);
    virp_policy_close(p);sqlite3_close(db);

    /* 4. Preflight: a change is not admitted unless the reads that verify
     * it are granted too. A policy that forgets them cannot change a port. */
    db=database();
    const char *only_change="{\"version\":1,\"max_calls\":10,\"max_disruptive\":0,\"max_inflight\":1,\"protected\":[],"
      "\"principals\":[{\"uid\":1234,\"profile\":\"supervised\",\"expires\":4102444800,\"rules\":["
      "{" PT_DEV ",\"operation\":\"port.access\",\"resource\":\"" PT_PORT "\"}]}]}";
    p=virp_policy_parse(only_change,db);assert(p);
    assert(pt_check(p,1234,forward,&a,&why));assert(!strcmp(why,"BLACK-13"));
    virp_policy_close(p);sqlite3_close(db);

    /* 6. Protected resources stay protected, restoration included. */
    db=database();c=port_policy(4102444800LL,0,NULL,"{\"device_id\":\"0000000000000011\",\"resource\":\"" PT_PORT "\",\"reason\":\"BLACK-04\"}");
    p=virp_policy_parse(c,db);assert(p);free(c);
    assert(pt_check(p,1234,forward,&a,&why));assert(!strcmp(why,"BLACK-04"));
    assert(pt_check(p,1234,undo,&a,&why));assert(!strcmp(why,"BLACK-04"));
    assert(!pt_check(p,1234,reads[1],&a,&why));                                           /* reads are not mutations */
    virp_policy_close(p);sqlite3_close(db);

    /* 7. Expiry separates NEW WORK from RESTORATION. After `expires`
     * nothing new is admitted. Until `restore_expires`, and only then, the
     * one outstanding change may still be put back. */
    long long now=(long long)time(NULL);
    db=database();c=port_policy(4102444800LL,0,NULL,NULL);p=virp_policy_parse(c,db);assert(p);free(c);
    pt_capture(p,1234,PT_DEFAULT);
    assert(pt_run(p,1234,forward,true,&why)==0);                                         /* change made while valid */
    virp_policy_close(p);
    c=port_policy(now-10,now+600,NULL,NULL);p=virp_policy_parse(c,db);assert(p);free(c); /* now expired, restoration window open */
    assert(pt_check(p,1234,reads[1],&a,&why));                                            /* new read: refused */
    assert(pt_check(p,1234,forward,&a,&why));                                             /* new change: refused */
    assert(pt_run(p,1234,undo,true,&why)==0);                                             /* restoration: admitted */
    assert(pt_run(p,1234,undo,true,&why)<0);                                              /* once */
    virp_policy_close(p);sqlite3_close(db);
    db=database();c=port_policy(4102444800LL,0,NULL,NULL);p=virp_policy_parse(c,db);assert(p);free(c);
    pt_capture(p,1234,PT_DEFAULT);assert(pt_run(p,1234,forward,true,&why)==0);virp_policy_close(p);
    c=port_policy(now-20,now-10,NULL,NULL);p=virp_policy_parse(c,db);assert(p);free(c);  /* restoration window closed too */
    assert(pt_check(p,1234,undo,&a,&why));
    virp_policy_close(p);
    c=port_policy(now-10,0,NULL,NULL);p=virp_policy_parse(c,db);assert(p);free(c);       /* no window declared: none exists */
    assert(pt_check(p,1234,undo,&a,&why));
    virp_policy_close(p);sqlite3_close(db);

    /* Schema: the new fields are validated, not just tolerated. */
    db=database();
    c=port_policy(4102444800LL,4102444700LL,NULL,NULL);assert(!virp_policy_parse(c,db));free(c);            /* window ends before expiry */
    c=port_policy(4102444800LL,0,",{" PT_DEV ",\"operation\":\"port.access.undo\",\"resource\":\"" PT_PORT "\"}",NULL);
    assert(!virp_policy_parse(c,db));free(c);                                                              /* restoration is never granted directly */
    c=port_policy(4102444800LL,0,",{" PT_DEV ",\"operation\":\"port.read\",\"resource\":\"port:Ethernet0/3\",\"require_approval\":\"yes\"}",NULL);
    assert(!virp_policy_parse(c,db));free(c);                                                              /* strict boolean */
    sqlite3_close(db);
}
static void crash_journal_test(void) {
    char path[]="/tmp/virp-policy-crash-XXXXXX";int fd=mkstemp(path);assert(fd>=0);close(fd);
    pid_t child=fork();assert(child>=0);
    if(!child) {
        sqlite3 *db=NULL;assert(sqlite3_open(path,&db)==SQLITE_OK);
        char *schema=readall("deploy/policy-schema.sql");assert(sqlite3_exec(db,schema,NULL,NULL,NULL)==SQLITE_OK);free(schema);
        virp_policy_t *p=virp_policy_parse(config,db);assert(p);
        virp_device_t d={.vendor=VIRP_VENDOR_PROXMOX,.device_id=17,.port=22,.enabled=true};strcpy(d.host,"127.0.0.1");
        virp_policy_action_t a;const char *why;
        assert(!virp_policy_check(p,1234,&d,"qm destroy 104",&a,&why));assert(virp_policy_reserve(p,&a,&why)>0);
        _exit(0); /* crash boundary: no finish, sqlite_close, or policy cleanup */
    }
    int status;assert(waitpid(child,&status,0)==child&&WIFEXITED(status)&&WEXITSTATUS(status)==0);
    sqlite3 *db=NULL;assert(sqlite3_open(path,&db)==SQLITE_OK);
    sqlite3_stmt *st=NULL;assert(sqlite3_prepare_v2(db,"SELECT calls,disruptive,(SELECT COUNT(*) FROM policy_attempts WHERE state='pending') FROM policy_control",-1,&st,NULL)==SQLITE_OK);
    assert(sqlite3_step(st)==SQLITE_ROW);assert(sqlite3_column_int(st,0)==1&&sqlite3_column_int(st,1)==1&&sqlite3_column_int(st,2)==1);sqlite3_finalize(st);
    virp_policy_t *p=virp_policy_parse(config,db);assert(p);
    virp_device_t d={.vendor=VIRP_VENDOR_PROXMOX,.device_id=17,.port=22,.enabled=true};strcpy(d.host,"127.0.0.1");
    virp_policy_action_t a;const char *why;assert(!virp_policy_check(p,1234,&d,"qm destroy 104",&a,&why));assert(virp_policy_reserve(p,&a,&why)<0);
    virp_policy_close(p);sqlite3_close(db);unlink(path);
}
static void collector_tests(void) {
    sqlite3 *db=database();char *c=replace(config,"\"version\":1","\"trusted_appenders\":[{\"uid\":4321,\"types\":[\"evidence_item\"]}],\"version\":1");
    virp_policy_t *p=virp_policy_parse(c,db);assert(p);
    assert(virp_policy_can_append(p,4321,"evidence_item"));
    assert(!virp_policy_can_append(p,1234,"evidence_item"));
    assert(!virp_policy_can_append(p,4321,"observation"));
    assert(!virp_policy_can_append(p,4322,"evidence_item"));
    virp_device_t d={.vendor=VIRP_VENDOR_PROXMOX,.device_id=17,.port=22,.enabled=true};strcpy(d.host,"127.0.0.1");
    virp_policy_action_t a;const char *why;assert(virp_policy_check(p,4321,&d,"uptime",&a,&why));
    virp_policy_close(p);
    char *bad=replace(c,"4321","1234");assert(!virp_policy_parse(bad,db));free(bad);
    bad=replace(c,"evidence_item","observation");assert(!virp_policy_parse(bad,db));free(bad);
    free(c);sqlite3_close(db);
}
static void unknown_read_test(void) {
    sqlite3 *db=database();virp_policy_t *p=virp_policy_parse(config,db);assert(p);
    virp_device_t d={.vendor=VIRP_VENDOR_PROXMOX,.device_id=17,.port=22,.enabled=true};strcpy(d.host,"127.0.0.1");
    virp_policy_action_t a;const char *why;
    assert(!virp_policy_check(p,1234,&d,"uptime",&a,&why));int64_t id=virp_policy_reserve(p,&a,&why);assert(id>0);assert(!virp_policy_finish(p,id,false,VIRP_POLICY_NOT_SENT,NULL));
    assert(!virp_policy_check(p,1234,&d,"qm destroy 104",&a,&why));id=virp_policy_reserve(p,&a,&why);assert(id>0);assert(!virp_policy_finish(p,id,false,VIRP_POLICY_NOT_SENT,NULL));
    sqlite3_stmt *st=NULL;assert(sqlite3_prepare_v2(db,"SELECT COUNT(*) FROM policy_attempts WHERE state='unknown'",-1,&st,NULL)==SQLITE_OK);assert(sqlite3_step(st)==SQLITE_ROW&&sqlite3_column_int(st,0)==2);sqlite3_finalize(st);
    virp_policy_close(p);sqlite3_close(db);
}
int main(void) {
    classify_tests();scope_tests();race_tests();malformed_tests();stop_clock_failure_tests();containment_tests();crash_journal_test();collector_tests();unknown_read_test();port_transaction_test();port_undo_prior_state_test();
    puts("PASS policy: closed grammar, identity/target scope, profiles, protected resources, quotas, concurrency, restart, STOP, uncertainty and storage failure; port transaction vocabulary, preflight, journal-bound restoration and expiry; a forward change only when the prior port state is on record and restorable; restoration only of a device-accepted change, to that state; apply-time configuration check");return 0;
}
