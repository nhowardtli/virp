#define _POSIX_C_SOURCE 200809L
#include "virp_policy.h"
#include "third_party/cJSON.h"
#include <openssl/evp.h>
#include <pthread.h>
#include <sys/stat.h>
#include <sys/file.h>
#include <fcntl.h>
#include <unistd.h>
#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <time.h>
#include <limits.h>

struct virp_policy {
    cJSON *root;
    sqlite3 *db;
    pthread_mutex_t lock;
    bool owns_db;
    int custody_fd;
    time_t start_wall;
    struct timespec start_mono;
    char digest[65];
};
static _Thread_local const virp_policy_action_t *dispatch_action;
void virp_policy_dispatch_enter(const virp_policy_action_t *a) { dispatch_action=a; }
void virp_policy_dispatch_leave(void) { dispatch_action=NULL; }
bool virp_policy_reboot_permitted(const char *command) {
    return dispatch_action && !strcmp(dispatch_action->operation,"host.reboot") &&
        !strcmp(dispatch_action->command,command);
}

static int normalize(const char *in,char out[512]) {
    size_t n=0; bool space=false;
    if (!in || strlen(in)>=512) return -1;
    for (const unsigned char *s=(const unsigned char *)in;*s;s++) {
        if (*s==' ' || *s=='\t') { if(n) space=true; continue; }
        /* Shell operators, quoting, escapes, control/Unicode and expansion are
         * outside the supported grammar, including within descriptions. */
        if (*s<33 || *s>126 || strchr(";|&$`<>\\\"'{}[]!",*s)) return -1;
        if(space) out[n++]=' ';
        space=false; out[n++]=(char)*s;
    }
    out[n]=0; return n ? 0:-1;
}
static bool number(const char *s,unsigned *v) {
    if(!s || !*s || (*s=='0' && s[1])) return false;
    unsigned long x=0;
    for(;*s;s++) { if(*s<'0'||*s>'9')return false; x=x*10+(unsigned)(*s-'0'); if(x>100000000)return false; }
    *v=(unsigned)x;return true;
}
static bool physical(const char *s) {
    static const char *names[]={"Ethernet","GigabitEthernet"};
    for(size_t i=0;i<sizeof(names)/sizeof(names[0]);i++) {
        size_t n=strlen(names[i]); if(strncasecmp(s,names[i],n))continue;
        const char *t=s+n;bool digit=false;
        if(!isdigit((unsigned char)*t))return false;
        for(;*t;t++) { if(isdigit((unsigned char)*t))digit=true; else if(*t=='/'&&digit)digit=false;else return false; }
        return digit;
    }
    return false;
}
static int op(virp_policy_action_t *a,const char *name,unsigned effect) {
    snprintf(a->operation,sizeof(a->operation),"%s",name);a->effect=effect;
    a->tier=effect==0?VIRP_TIER_GREEN:effect==1?VIRP_TIER_YELLOW:VIRP_TIER_RED;return 0;
}
/* Canonical spelling of one physical port from its (case-folded) text. */
static bool canon_port(const char *in,size_t n,char out[80]) {
    char tmp[80];if(!n||n>=sizeof(tmp))return false;
    memcpy(tmp,in,n);tmp[n]=0;
    if(!physical(tmp))return false;
    const char *prefix=!strncasecmp(tmp,"gigabitethernet",15)?"GigabitEthernet":"Ethernet";
    snprintf(out,80,"%s%s",prefix,tmp+strlen(prefix));return true;
}
/*
 * THE PORT TRANSACTION'S READS (review finding 2). The catalog admitted
 * the forward change `interface PORT switchport mode access` and nothing
 * else a workflow needs around it, so a change could be authorised on a
 * port the same principal could neither inspect beforehand nor verify
 * afterwards. Each read below is one exact form, on one physical port,
 * with no options, filters or pipes:
 *
 *   port.config.read   show running-config interface PORT      (YELLOW:
 *                      device configuration is a sensitive read)
 *   port.read          show interfaces PORT switchport
 *                      show mac address-table interface PORT
 *                      show cdp neighbors PORT detail
 *                      show lldp neighbors PORT detail
 *   switch.read        show vlan brief / show etherchannel summary
 *                      (resource `host`: they describe the whole switch)
 */
static int port_read(virp_policy_action_t *a,const char *s) {
    static const struct { const char *prefix,*suffix,*operation;bool sensitive; } forms[]={
        {"show running-config interface ","","port.config.read",true},
        {"show interfaces "," switchport","port.read",false},
        {"show mac address-table interface ","","port.read",false},
        {"show cdp neighbors "," detail","port.read",false},
        {"show lldp neighbors "," detail","port.read",false},
    };
    size_t len=strlen(s);
    for(size_t i=0;i<sizeof(forms)/sizeof(forms[0]);i++) {
        size_t pl=strlen(forms[i].prefix),sl=strlen(forms[i].suffix);
        if(len<=pl+sl||strncmp(s,forms[i].prefix,pl)||strcmp(s+len-sl,forms[i].suffix))continue;
        char port[80];
        if(memchr(s+pl,' ',len-pl-sl)||!canon_port(s+pl,len-pl-sl,port))return -1;
        char canonical[512];
        snprintf(canonical,sizeof(canonical),"%s%s%s",forms[i].prefix,port,forms[i].suffix);
        snprintf(a->command,sizeof(a->command),"%s",canonical);
        snprintf(a->resource,sizeof(a->resource),"port:%s",port);
        op(a,forms[i].operation,0);
        if(forms[i].sensitive)a->tier=VIRP_TIER_YELLOW;
        return 0;
    }
    return 1; /* not one of these forms */
}
int virp_policy_classify(virp_vendor_t v,const char *cmd,virp_policy_action_t *a) {
    if(!a)return -1;
    memset(a,0,sizeof(*a)); if(normalize(cmd,a->command))return -1;
    snprintf(a->resource,sizeof(a->resource),"host");
    bool cisco=v==VIRP_VENDOR_CISCO_IOS||v==VIRP_VENDOR_CISCO_IOSXE;
    bool cli=cisco||v==VIRP_VENDOR_CISCO_ASA||v==VIRP_VENDOR_JUNIPER||v==VIRP_VENDOR_FORTINET;
    if(cli) {
        /* Normalize keywords consistently. Description payload case is kept. */
        char lower[512];
        for(size_t i=0;i<=strlen(a->command);i++)lower[i]=(char)tolower((unsigned char)a->command[i]);
        char *desc=strstr(lower," description ");
        size_t limit=desc?(size_t)(desc-lower)+13:strlen(lower);
        for(size_t i=0;i<limit;i++)a->command[i]=lower[i];
        if(cisco && !strncmp(a->command,"do ",3))memmove(a->command,a->command+3,strlen(a->command+3)+1);
    }
    const char *s=a->command;
    if((cli && (!strcmp(s,"show version")||!strcmp(s,"show clock")||!strcmp(s,"show interfaces")||!strcmp(s,"show interfaces status")||!strcmp(s,"show ip route"))) ||
       (v==VIRP_VENDOR_FORTINET && !strcmp(s,"get system status")) ||
       ((v==VIRP_VENDOR_LINUX||v==VIRP_VENDOR_PROXMOX||v==VIRP_VENDOR_MOCK) && (!strcmp(s,"uptime")||!strcmp(s,"hostname")||!strcmp(s,"uname -sr"))) ||
       (v==VIRP_VENDOR_MOCK && !strcmp(s,"show version")))return op(a,"system.read",0);
    if((cisco && !strcmp(s,"reload")) || (v==VIRP_VENDOR_CISCO_ASA && !strcmp(s,"reload noconfirm")) ||
       (v==VIRP_VENDOR_JUNIPER && !strcmp(s,"request system reboot")) ||
       (v==VIRP_VENDOR_FORTINET && !strcmp(s,"execute reboot")) ||
       ((v==VIRP_VENDOR_LINUX||v==VIRP_VENDOR_PROXMOX||v==VIRP_VENDOR_MOCK) && (!strcmp(s,"reboot")||!strcmp(s,"systemctl reboot"))))return op(a,"host.reboot",2);
    if(v==VIRP_VENDOR_LINUX||v==VIRP_VENDOR_PROXMOX) {
        char tool[8],verb[16],id[16],tail;unsigned vmid;
        if(sscanf(s,"%7s %15s %15s %c",tool,verb,id,&tail)==3 &&
           (!strcmp(tool,"qm")||!strcmp(tool,"pct"))&&number(id,&vmid)&&vmid>=100) {
            snprintf(a->resource,sizeof(a->resource),"%s:%u",!strcmp(tool,"qm")?"vm":"ct",vmid);
            if(!strcmp(verb,"status"))return op(a,"vm.read",0);
            if(!strcmp(verb,"reboot"))return op(a,"vm.reboot",2);
            if(!strcmp(verb,"destroy"))return op(a,"vm.delete",2);
            if(!strcmp(verb,"start"))return op(a,"vm.start",1);
        }
    }
    if(cisco) {
        int r=port_read(a,s);if(r<=0)return r;
        if(!strcmp(s,"show vlan brief")||!strcmp(s,"show etherchannel summary"))return op(a,"switch.read",0);
    }
    if(cisco && !strncmp(s,"interface ",10)) {
        const char *end=strchr(s+10,' ');if(!end || end-s-10>=80)return -1;
        char port[80];memcpy(port,s+10,(size_t)(end-s-10));port[end-s-10]=0;
        if(!physical(port))return -1;
        snprintf(a->resource,sizeof(a->resource),"port:%s",port);
        char line_copy[384];snprintf(line_copy,sizeof(line_copy),"%s",end+1);
        const char *line=line_copy;
        const char *prefix=!strncasecmp(port,"gigabitethernet",14)?"GigabitEthernet":"Ethernet";
        const char *suffix=port+strlen(prefix);
        snprintf(a->command,sizeof(a->command),"interface %s%s %s",prefix,suffix,line);
        if(!strncmp(line,"description ",12) && line[12] && strlen(line+12)<=128)return op(a,"port.description",1);
        if(!strncmp(line,"switchport access vlan ",23)&&number(line+23,&a->vlan)&&a->vlan>=1&&a->vlan<=4094)return op(a,"port.vlan",1);
        if(!strcmp(line,"switchport mode access"))return op(a,"port.access",1);
        /* RESTORATION of port.access: removes the access-mode line the
         * forward change added. It is a mutation like any other, and is
         * NOT a grantable operation: see virp_policy_check (authority is
         * the forward grant's, no wider) and virp_policy_reserve (bound
         * to an outstanding forward change in the journal). */
        if(!strcmp(line,"no switchport mode")){a->restoration=true;return op(a,"port.access.undo",1);}
        /* DTP, trunk changes, interface creation and security weakening have
         * no executable representation in this catalog. */
    }
    return -1;
}
static cJSON *get(cJSON *o,const char *key) { return cJSON_GetObjectItemCaseSensitive(o,key); }
static const char *str(cJSON *o,const char *key) { cJSON *x=get(o,key);return cJSON_IsString(x)?x->valuestring:NULL; }
static bool integer(cJSON *o,const char *key,double min,double max) {
    cJSON *x=get(o,key);return cJSON_IsNumber(x)&&x->valuedouble>=min&&x->valuedouble<=max&&x->valuedouble==(double)(int64_t)x->valuedouble;
}
static int64_t num(cJSON *o,const char *key) { return (int64_t)get(o,key)->valuedouble; }
static bool fields(cJSON *o,const char *names) {
    if(!cJSON_IsObject(o))return false;
    for(cJSON *x=o->child;x;x=x->next) {
        if(!x->string)return false;
        char k[80];if(snprintf(k,sizeof(k),"|%s|",x->string)>=(int)sizeof(k)||!strstr(names,k))return false;
        for(cJSON *y=x->next;y;y=y->next)if(!strcmp(x->string,y->string))return false;
    }
    return true;
}
static bool ident(const char *s,size_t max) {
    if(!s || !*s || strlen(s)>=max)return false;
    for(;*s;s++)if(!isalnum((unsigned char)*s)&&!strchr("._:-/",*s))return false;
    return true;
}
static bool device_id(const char *s) {
    if(!s||strlen(s)!=16)return false;
    for(int i=0;i<16;i++)if(!isdigit((unsigned char)s[i])&&(s[i]<'a'||s[i]>'f'))return false;
    return strcmp(s,"0000000000000000")!=0;
}
/* Grantable operations. "port.access.undo" is deliberately absent: a
 * restoration is never granted by a rule of its own. */
static const char *operations[]={"system.read","host.reboot","vm.read","vm.reboot","vm.delete","vm.start","port.description","port.vlan","port.access","port.read","port.config.read","switch.read"};
/* Operations whose gate tier is GREEN: nothing sits below GREEN, so an
 * approval requirement on one of these cannot be expressed and is refused
 * at load rather than silently ignored. */
static bool green_op(const char *s) { return !strcmp(s,"system.read")||!strcmp(s,"vm.read")||!strcmp(s,"port.read")||!strcmp(s,"switch.read"); }
/* Every read operation, for the journal's "an uncertain READ does not
 * quarantine mutation" rule. Keep in step with the catalog. */
#define POLICY_READ_OPS "'system.read','vm.read','port.read','port.config.read','switch.read'"
static bool valid_op(const char *s) { if(!s)return false;for(size_t i=0;i<sizeof(operations)/sizeof(operations[0]);i++)if(!strcmp(s,operations[i]))return true;return false; }
static bool valid_reason(const char *s) { return s&&strlen(s)==8&&!strncmp(s,"BLACK-",6)&&s[6]>='0'&&s[6]<='1'&&s[7]>='0'&&s[7]<='9'&&atoi(s+6)>=1&&atoi(s+6)<=14; }
virp_policy_t *virp_policy_parse(const char *json,sqlite3 *db) {
    if(!json||!db||strlen(json)>1024*1024||strstr(json,"\\u0000"))return NULL;
    cJSON *r=cJSON_ParseWithOpts(json,NULL,1);
    if(!fields(r,"|version||max_calls||max_disruptive||max_inflight||principals||protected||trusted_appenders|")||!integer(r,"version",1,1)||
       !integer(r,"max_calls",1,1000000)||!integer(r,"max_disruptive",0,1000000)||!integer(r,"max_inflight",1,64))goto bad;
    cJSON *ps=get(r,"principals"),*protected=get(r,"protected");
    if(!cJSON_IsArray(ps)||cJSON_GetArraySize(ps)>64||!cJSON_IsArray(protected)||cJSON_GetArraySize(protected)>512)goto bad;
    cJSON *x; cJSON_ArrayForEach(x,protected) {
        if(!fields(x,"|device_id||resource||reason|")||!device_id(str(x,"device_id"))||
           !(ident(str(x,"resource"),96)||(str(x,"resource")&&!strcmp(str(x,"resource"),"*")))||!valid_reason(str(x,"reason")))goto bad;
    }
    cJSON_ArrayForEach(x,ps) {
        const char *profile=str(x,"profile");
        if(!fields(x,"|uid||profile||expires||restore_expires||rules|")||!integer(x,"uid",1,UINT_MAX-1)||!integer(x,"expires",1,4102444800.0)||!profile||
           (strcmp(profile,"observe")&&strcmp(profile,"supervised")&&strcmp(profile,"autonomous")))goto bad;
        /* Optional restoration window: an absolute time, not before
         * `expires`, until which an outstanding change may still be put
         * back after new work has stopped. Absent = no such window. */
        if(get(x,"restore_expires")&&(!integer(x,"restore_expires",1,4102444800.0)||num(x,"restore_expires")<num(x,"expires")))goto bad;
        for(cJSON *y=x->next;y;y=y->next)if(cJSON_IsNumber(get(y,"uid"))&&num(y,"uid")==num(x,"uid"))goto bad;
        cJSON *rules=get(x,"rules"),*rule;
        if(!cJSON_IsArray(rules)||cJSON_GetArraySize(rules)>512)goto bad;
        cJSON_ArrayForEach(rule,rules) {
            if(!fields(rule,"|device_id||host||port||vendor||operation||resource||vlan_min||vlan_max||require_approval|")||!device_id(str(rule,"device_id"))||
               !ident(str(rule,"host"),256)||!integer(rule,"port",1,65535)||!integer(rule,"vendor",1,99)||!valid_op(str(rule,"operation"))||!ident(str(rule,"resource"),96))goto bad;
            if(!strcmp(str(rule,"operation"),"port.vlan")) {
                if(!integer(rule,"vlan_min",1,4094)||!integer(rule,"vlan_max",1,4094)||num(rule,"vlan_min")>num(rule,"vlan_max"))goto bad;
            } else if(get(rule,"vlan_min")||get(rule,"vlan_max"))goto bad;
            if(get(rule,"require_approval")&&(!cJSON_IsBool(get(rule,"require_approval"))||
               (cJSON_IsTrue(get(rule,"require_approval"))&&green_op(str(rule,"operation")))))goto bad;
        }
    }
    cJSON *appenders=get(r,"trusted_appenders");
    if(appenders) {
        if(!cJSON_IsArray(appenders)||cJSON_GetArraySize(appenders)>16)goto bad;
        cJSON_ArrayForEach(x,appenders) {
            if(!fields(x,"|uid||types|")||!integer(x,"uid",1,UINT_MAX-1))goto bad;
            cJSON *types=get(x,"types"),*type;
            if(!cJSON_IsArray(types)||cJSON_GetArraySize(types)!=1)goto bad;
            cJSON_ArrayForEach(type,types)if(!cJSON_IsString(type)||strcmp(type->valuestring,"evidence_item"))goto bad;
            cJSON *principal;cJSON_ArrayForEach(principal,ps)if(num(principal,"uid")==num(x,"uid"))goto bad;
            for(cJSON *y=x->next;y;y=y->next)if(cJSON_IsNumber(get(y,"uid"))&&num(y,"uid")==num(x,"uid"))goto bad;
        }
    }
    sqlite3_stmt *st=NULL;
    if(sqlite3_prepare_v2(db,"SELECT version,stopped,calls,disruptive,last_time FROM policy_control WHERE id=1",-1,&st,NULL)!=SQLITE_OK)goto bad;
    bool schema=sqlite3_step(st)==SQLITE_ROW&&sqlite3_column_int(st,0)==1;
    sqlite3_finalize(st);if(!schema)goto bad;
    /* Additive journal columns (2026-12-11): `outcome`, `port_mode` and
     * `port_config_sha256`.
     * A journal created before them gains them here, NULL on every old
     * row — and NULL never makes a restoration admissible. Nullable and
     * unnamed by the previous binary's statements, so a rollback to it
     * still opens this journal. */
    if(sqlite3_prepare_v2(db,"SELECT outcome,port_mode,port_config_sha256 FROM policy_attempts LIMIT 0",-1,&st,NULL)!=SQLITE_OK) {
        if(sqlite3_exec(db,"BEGIN IMMEDIATE;"
            "ALTER TABLE policy_attempts ADD COLUMN outcome TEXT CHECK(outcome IS NULL OR outcome IN('accepted','rejected','not_sent'));"
            "ALTER TABLE policy_attempts ADD COLUMN port_mode TEXT CHECK(port_mode IS NULL OR port_mode IN('default','access','trunk','other'));"
            "ALTER TABLE policy_attempts ADD COLUMN port_config_sha256 TEXT CHECK(port_config_sha256 IS NULL OR length(port_config_sha256)=64);"
            "COMMIT",NULL,NULL,NULL)!=SQLITE_OK){sqlite3_exec(db,"ROLLBACK",NULL,NULL,NULL);goto bad;}
        if(sqlite3_prepare_v2(db,"SELECT outcome,port_mode,port_config_sha256 FROM policy_attempts LIMIT 0",-1,&st,NULL)!=SQLITE_OK)goto bad;
    }
    sqlite3_finalize(st);
    virp_policy_t *p=calloc(1,sizeof(*p));if(!p)goto bad;
    p->root=r;p->db=db;p->custody_fd=-1;p->start_wall=time(NULL);
    clock_gettime(CLOCK_MONOTONIC,&p->start_mono);pthread_mutex_init(&p->lock,NULL);
    unsigned char digest[32];unsigned n=0;
    if(!EVP_Digest(json,strlen(json),digest,&n,EVP_sha256(),NULL)||n!=32){virp_policy_close(p);return NULL;}
    for(unsigned i=0;i<32;i++)snprintf(p->digest+2*i,3,"%02x",digest[i]);
    return p;
bad:cJSON_Delete(r);return NULL;
}

/* Walk every component using directory FDs: no symlinks, writable ancestors,
 * hardlinks or non-root custody. Return an open descriptor, not a checked name. */
static int secure_open(const char *path,int flags,bool runtime) {
    if(!path||path[0]!='/'||strlen(path)>=PATH_MAX)return -1;
    char buf[PATH_MAX];snprintf(buf,sizeof(buf),"%s",path+1);
    int dir=open("/",O_RDONLY|O_DIRECTORY|O_CLOEXEC);if(dir<0)return -1;
    char *save=NULL,*part=strtok_r(buf,"/",&save);if(!part){close(dir);return -1;}
    while(part) {
        if(!strcmp(part,".")||!strcmp(part,"..")){close(dir);return -1;}
        char *next=strtok_r(NULL,"/",&save);
        int fd=openat(dir,part,(next?O_RDONLY|O_DIRECTORY:flags)|O_NOFOLLOW|O_CLOEXEC);
        close(dir);if(fd<0)return -1;
        struct stat st;
        if(fstat(fd,&st)||(st.st_uid!=0&&(!runtime||st.st_uid!=geteuid()))||(st.st_mode&022)||(!next&&(!S_ISREG(st.st_mode)||st.st_nlink!=1))){close(fd);return -1;}
        dir=fd;part=next;
    }
    return dir;
}
int virp_policy_secure_file(const char *path) { int fd=secure_open(path,O_RDONLY,false);if(fd<0)return -1;close(fd);return 0; }
int virp_policy_secure_runtime_file(const char *path) { int fd=secure_open(path,O_RDONLY,true);if(fd<0)return -1;close(fd);return 0; }
virp_policy_t *virp_policy_load(const char *path,const char *journal) {
    int fd=secure_open(path,O_RDONLY,false);if(fd<0)return NULL;
    struct stat st;if(fstat(fd,&st)||st.st_size<2||st.st_size>1024*1024){close(fd);return NULL;}
    char *s=calloc(1,(size_t)st.st_size+1);if(!s){close(fd);return NULL;}
    size_t used=0;
    while(used<(size_t)st.st_size){ssize_t n=read(fd,s+used,(size_t)st.st_size-used);if(n<=0)break;used+=(size_t)n;}
    close(fd);if(used!=(size_t)st.st_size||strlen(s)!=used){free(s);return NULL;}
    int jf=secure_open(journal,O_RDWR,true);if(jf<0){free(s);return NULL;}
    struct stat before,after;int sr=fstat(jf,&before);
    if(sr || (before.st_mode & 077) || flock(jf,LOCK_EX|LOCK_NB)){close(jf);free(s);return NULL;}
    sqlite3 *db=NULL;
    if(sr||sqlite3_open_v2(journal,&db,SQLITE_OPEN_READWRITE|SQLITE_OPEN_FULLMUTEX|SQLITE_OPEN_NOFOLLOW,NULL)!=SQLITE_OK){close(jf);sqlite3_close(db);free(s);return NULL;}
    /* Root-only ancestors prevent rename races by agent identities. */
    if(lstat(journal,&after)||before.st_dev!=after.st_dev||before.st_ino!=after.st_ino){close(jf);sqlite3_close(db);free(s);return NULL;}
    sqlite3_busy_timeout(db,5000);
    if(sqlite3_exec(db,"PRAGMA trusted_schema=OFF;PRAGMA synchronous=FULL;PRAGMA foreign_keys=ON;",NULL,NULL,NULL)!=SQLITE_OK){close(jf);sqlite3_close(db);free(s);return NULL;}
    virp_policy_t *p=virp_policy_parse(s,db);free(s);
    if(!p){sqlite3_close(db);close(jf);}else {
        p->owns_db=true;p->custody_fd=jf;
        cJSON *principal; cJSON_ArrayForEach(principal,get(p->root,"principals")) {
            if(num(principal,"uid")==geteuid()){virp_policy_close(p);return NULL;}
        }
        cJSON_ArrayForEach(principal,get(p->root,"trusted_appenders")) {
            if(num(principal,"uid")==geteuid()){virp_policy_close(p);return NULL;}
        }
        /* Exclusive custody proves no other production dispatcher owns these
         * pending attempts. A prior process may have acted before crashing. */
        if(virp_policy_adopt_abandoned(p)){virp_policy_close(p);return NULL;}
    }
    return p;
}
/* A reservation still 'pending' when a dispatcher starts was left by a
 * process that died mid-operation: the device may or may not have acted.
 * It becomes UNKNOWN — never 'done', never retried — and, if it was a
 * mutation, blocks further mutation until the owner reconciles it.
 * virp_policy_load() calls this under exclusive journal custody. An
 * embedder that restarts on an existing journal MUST call it too, and
 * must itself guarantee no other dispatcher is using that journal. */
int virp_policy_adopt_abandoned(virp_policy_t *p) {
    if(!p)return -1;
    pthread_mutex_lock(&p->lock);
    int rc=sqlite3_exec(p->db,"UPDATE policy_attempts SET state='unknown' WHERE state='pending'",NULL,NULL,NULL)==SQLITE_OK?0:-1;
    pthread_mutex_unlock(&p->lock);return rc;
}
void virp_policy_close(virp_policy_t *p) { if(!p)return;cJSON_Delete(p->root);if(p->owns_db)sqlite3_close(p->db);if(p->custody_fd>=0)close(p->custody_fd);pthread_mutex_destroy(&p->lock);free(p); }
bool virp_policy_can_append(virp_policy_t *p,uid_t uid,const char *type) {
    if(!p||!type||strcmp(type,"evidence_item"))return false;
    cJSON *x;cJSON_ArrayForEach(x,get(p->root,"trusted_appenders"))
        if(num(x,"uid")==uid)return true;
    return false;
}
static bool rule_matches(cJSON *rule,const char *id,const virp_device_t *d,const char *operation,const char *resource) {
    return !strcmp(id,str(rule,"device_id"))&&!strcmp(d->host,str(rule,"host"))&&d->port==num(rule,"port")&&d->vendor==num(rule,"vendor")&&
           !strcmp(operation,str(rule,"operation"))&&!strcasecmp(resource,str(rule,"resource"));
}
static bool has_rule(cJSON *principal,const char *id,const virp_device_t *d,const char *operation,const char *resource) {
    cJSON *rule;cJSON_ArrayForEach(rule,get(principal,"rules"))if(rule_matches(rule,id,d,operation,resource))return true;
    return false;
}
/* Is this principal's grant live for this action at `now`? */
static bool grant_live(cJSON *principal,const virp_policy_action_t *a,int64_t now) {
    if(now<num(principal,"expires"))return true;
    return a->restoration&&get(principal,"restore_expires")&&now<num(principal,"restore_expires");
}
int virp_policy_check(virp_policy_t *p,uid_t uid,const virp_device_t *d,const char *command,virp_policy_action_t *a,const char **why) {
    *why="BLACK-13";
    if(!p||!d||!d->enabled||uid==(uid_t)-1||virp_policy_classify(d->vendor,command,a))return -1;
    a->uid=uid;a->device_id=d->device_id;
    char id[17];snprintf(id,sizeof(id),"%016llx",(unsigned long long)d->device_id);
    cJSON *x;if(a->effect)cJSON_ArrayForEach(x,get(p->root,"protected")) {
        if(!strcmp(id,str(x,"device_id"))&&(!strcmp(str(x,"resource"),"*")||!strcasecmp(str(x,"resource"),"host")||!strcasecmp(a->resource,str(x,"resource"))||(a->effect==2&&!strcmp(a->resource,"host")))){*why=str(x,"reason");return -1;}
    }
    cJSON_ArrayForEach(x,get(p->root,"principals")) {
        if(num(x,"uid")!=(int64_t)uid)continue;
        /* EXPIRY separates new work from restoration. Past `expires`
         * nothing new is admitted. A restoration alone remains admissible
         * until the owner-declared `restore_expires`, and only if the
         * journal then shows a change of this principal's to restore. */
        if(!grant_live(x,a,(int64_t)time(NULL)))return -1;
        const char *profile=str(x,"profile");
        if(!strcmp(profile,"observe")&&a->effect)return -1;
        a->ceiling=!strcmp(profile,"observe")?VIRP_TIER_GREEN:!strcmp(profile,"supervised")?VIRP_TIER_YELLOW:VIRP_TIER_RED;
        /* A restoration's authority is the FORWARD grant's: same device,
         * endpoint and resource, same approval requirement, and nothing
         * a rule could widen. */
        const char *grant_op=a->restoration?"port.access":a->operation;
        cJSON *rule;cJSON_ArrayForEach(rule,get(x,"rules")) {
            if(!rule_matches(rule,id,d,grant_op,a->resource))continue;
            if(a->vlan&&(a->vlan<num(rule,"vlan_min")||a->vlan>num(rule,"vlan_max"))){*why="BLACK-09";return -1;}
            /* PREFLIGHT. A change is admitted only to a principal that
             * can also read what verifies it: the port's configuration
             * and state, and the switch-wide tables. (Its restoration is
             * authorised by construction, above.) */
            if(!strcmp(a->operation,"port.access")&&
               !(has_rule(x,id,d,"port.config.read",a->resource)&&has_rule(x,id,d,"port.read",a->resource)&&has_rule(x,id,d,"switch.read","host")))return -1;
            /* The owner may require independent approval for a rule: the
             * ceiling is then held one tier below the operation, so the
             * gate files a proposal instead of executing. */
            if(cJSON_IsTrue(get(rule,"require_approval"))&&a->ceiling>=a->tier)a->ceiling=(virp_trust_tier_t)(a->tier-1);
            *why=NULL;return 0;
        }
    }
    return -1;
}

int64_t virp_policy_reserve(virp_policy_t *p,const virp_policy_action_t *a,const char **why) {
    *why="BLACK-10";if(!p||!a)return -1;
    pthread_mutex_lock(&p->lock);sqlite3_stmt *st=NULL;int64_t id=-1;bool txn=false;
    if(sqlite3_exec(p->db,"BEGIN IMMEDIATE",NULL,NULL,NULL)!=SQLITE_OK)goto done;
    txn=true;
    if(sqlite3_prepare_v2(p->db,"SELECT stopped,calls,disruptive,last_time,(SELECT COUNT(*) FROM policy_attempts WHERE state='pending') FROM policy_control WHERE id=1",-1,&st,NULL)!=SQLITE_OK)goto done;
    if(sqlite3_step(st)!=SQLITE_ROW)goto done;
    int64_t now=(int64_t)time(NULL);bool expired=true;cJSON *x;
    struct timespec mono;
    if(clock_gettime(CLOCK_MONOTONIC,&mono) || now < p->start_wall + (mono.tv_sec-p->start_mono.tv_sec)-1){*why="BLACK-13";goto done;}
    cJSON_ArrayForEach(x,get(p->root,"principals"))if(num(x,"uid")==a->uid&&grant_live(x,a,now))expired=false;
    if(expired||now<sqlite3_column_int64(st,3)){*why="BLACK-13";goto done;}
    if(sqlite3_column_int(st,0)){*why="BLACK-01";goto done;}
    if(sqlite3_column_int64(st,1)>=num(p->root,"max_calls")||
       (a->effect==2&&sqlite3_column_int64(st,2)>=num(p->root,"max_disruptive"))){*why="BLACK-12";goto done;}
    if(sqlite3_column_int64(st,4)>=num(p->root,"max_inflight")){*why="BLACK-06";goto done;}
    sqlite3_finalize(st);st=NULL;
    /* An ambiguous mutation stops further mutation even when concurrency
     * allowance is greater than one. Unknown reads remain in the journal,
     * but cannot represent an uncertain mutation in this closed catalog. */
    if(a->effect) {
        if(sqlite3_prepare_v2(p->db,"SELECT COUNT(*) FROM policy_attempts WHERE (state='unknown' AND operation NOT IN (" POLICY_READ_OPS ")) OR (state='pending' AND device_id=? AND (resource=? COLLATE NOCASE OR resource='host' OR ?='host'))",-1,&st,NULL)!=SQLITE_OK)goto done;
        sqlite3_bind_int64(st,1,(sqlite3_int64)a->device_id);sqlite3_bind_text(st,2,a->resource,-1,SQLITE_TRANSIENT);sqlite3_bind_text(st,3,a->resource,-1,SQLITE_TRANSIENT);
        if(sqlite3_step(st)!=SQLITE_ROW||sqlite3_column_int64(st,0)){*why="BLACK-14";goto done;}
        sqlite3_finalize(st);st=NULL;
    }
    /* THE PORT TRANSACTION IS BOUND TO THE JOURNAL, IN BOTH DIRECTIONS.
     *
     * `last` is the most recent settled forward/undo on this exact port
     * that the DEVICE ACCEPTED. A forward the device rejected or that was
     * never sent changed nothing; a row with no recorded outcome (UNKNOWN
     * reconciled without one, or written before the journal recorded
     * outcomes) is not an accepted change either.
     *
     * FORWARD (port.access) — admitted only when it can be put back:
     *   - no accepted forward is outstanding on the port, by anyone. A
     *     second one would change nothing and would orphan the first
     *     one's restoration;
     *   - this principal's own accepted port.config.read of the port is
     *     on record, taken since the port's mode could last have changed
     *     here (a forward/undo that may have had effect, a reboot);
     *   - that read shows a state this catalog can return the port to:
     *     `default` (restored by `no switchport mode`) or `access`
     *     (nothing changes, so nothing needs restoring). trunk, dynamic
     *     and routed ports are refused: the change could not be undone.
     *   The read's mode and stanza digest are bound to the attempt; the
     *   dispatcher re-reads the port and compares before it sends
     *   (virp_policy_apply_check).
     *
     * RESTORATION (port.access.undo) — admitted only when `last` is a
     * forward by this same principal whose bound prior mode is `default`.
     * So it cannot precede a change, follow one that did not happen,
     * repeat, undo another principal's work, or take a port anywhere but
     * where the journal says it was. Prior `access`: nothing to restore.
     *
     * (An UNKNOWN forward was refused just above: the owner reconciles it
     * first, stating the outcome.) Inside the reservation's transaction,
     * so two requests cannot both pass. */
    char prior[16]="",prior_sha[65]="";bool bind_prior=false;
    if(a->restoration||!strcmp(a->operation,"port.access")) {
        if(sqlite3_prepare_v2(p->db,"SELECT operation,uid,port_mode FROM policy_attempts WHERE device_id=? AND resource=? COLLATE NOCASE AND operation IN ('port.access','port.access.undo') AND state IN ('done','reconciled') AND outcome='accepted' ORDER BY id DESC LIMIT 1",-1,&st,NULL)!=SQLITE_OK)goto done;
        sqlite3_bind_int64(st,1,(sqlite3_int64)a->device_id);sqlite3_bind_text(st,2,a->resource,-1,SQLITE_TRANSIENT);
        int rc=sqlite3_step(st);
        if(rc!=SQLITE_ROW&&rc!=SQLITE_DONE)goto done;
        bool outstanding=rc==SQLITE_ROW&&!strcmp((const char *)sqlite3_column_text(st,0),"port.access");
        bool own=outstanding&&sqlite3_column_int64(st,1)==(sqlite3_int64)a->uid;
        if(own&&sqlite3_column_type(st,2)==SQLITE_TEXT)snprintf(prior,sizeof(prior),"%s",(const char *)sqlite3_column_text(st,2));
        sqlite3_finalize(st);st=NULL;
        if(a->restoration) {
            if(!own||!strcmp(prior,"access")){*why="BLACK-05";goto done;}
            if(strcmp(prior,"default")){*why="BLACK-13";goto done;}
        } else {
            *why="BLACK-13";
            if(outstanding)goto done;
            if(sqlite3_prepare_v2(p->db,"SELECT port_mode,port_config_sha256 FROM policy_attempts WHERE device_id=?1 AND resource=?2 COLLATE NOCASE AND uid=?3 AND operation='port.config.read' AND state='done' AND outcome='accepted' AND port_mode IS NOT NULL AND port_config_sha256 IS NOT NULL"
                " AND id>COALESCE((SELECT MAX(id) FROM policy_attempts WHERE device_id=?1 AND ((resource=?2 COLLATE NOCASE AND operation IN ('port.access','port.access.undo')) OR operation='host.reboot')"
                " AND NOT (state IN ('done','reconciled') AND COALESCE(outcome,'') IN ('rejected','not_sent'))),0) ORDER BY id DESC LIMIT 1",-1,&st,NULL)!=SQLITE_OK)goto done;
            sqlite3_bind_int64(st,1,(sqlite3_int64)a->device_id);sqlite3_bind_text(st,2,a->resource,-1,SQLITE_TRANSIENT);sqlite3_bind_int64(st,3,a->uid);
            rc=sqlite3_step(st);
            if(rc!=SQLITE_ROW)goto done;                       /* prior state not on record */
            snprintf(prior,sizeof(prior),"%s",(const char *)sqlite3_column_text(st,0));
            snprintf(prior_sha,sizeof(prior_sha),"%s",(const char *)sqlite3_column_text(st,1));
            sqlite3_finalize(st);st=NULL;
            if(strcmp(prior,"default")&&strcmp(prior,"access"))goto done; /* could not be restored */
            if(strlen(prior_sha)!=64)goto done;
            bind_prior=true;*why="BLACK-10";
        }
    }
    if(sqlite3_prepare_v2(p->db,"INSERT INTO policy_attempts(uid,device_id,operation,resource,command,policy_hash,state,created,port_mode,port_config_sha256) VALUES(?,?,?,?,?,?,'pending',?,?,?)",-1,&st,NULL)!=SQLITE_OK)goto done;
    sqlite3_bind_int64(st,1,a->uid);sqlite3_bind_int64(st,2,(sqlite3_int64)a->device_id);
    sqlite3_bind_text(st,3,a->operation,-1,SQLITE_TRANSIENT);sqlite3_bind_text(st,4,a->resource,-1,SQLITE_TRANSIENT);
    sqlite3_bind_text(st,5,a->command,-1,SQLITE_TRANSIENT);sqlite3_bind_text(st,6,p->digest,-1,SQLITE_TRANSIENT);sqlite3_bind_int64(st,7,now);
    /* Only a forward carries a bound prior state. */
    if(bind_prior){sqlite3_bind_text(st,8,prior,-1,SQLITE_TRANSIENT);sqlite3_bind_text(st,9,prior_sha,-1,SQLITE_TRANSIENT);}
    else {sqlite3_bind_null(st,8);sqlite3_bind_null(st,9);}
    if(sqlite3_step(st)!=SQLITE_DONE)goto done;
    id=sqlite3_last_insert_rowid(p->db);sqlite3_finalize(st);st=NULL;
    if(sqlite3_prepare_v2(p->db,"UPDATE policy_control SET calls=calls+1,disruptive=disruptive+?,last_time=? WHERE id=1",-1,&st,NULL)!=SQLITE_OK){id=-1;goto done;}
    sqlite3_bind_int(st,1,a->effect==2);sqlite3_bind_int64(st,2,now);
    if(sqlite3_step(st)!=SQLITE_DONE){id=-1;goto done;}
    sqlite3_finalize(st);st=NULL;
    if(sqlite3_exec(p->db,"COMMIT",NULL,NULL,NULL)!=SQLITE_OK){id=-1;goto done;}
    txn=false;*why=NULL;
done:sqlite3_finalize(st);if(txn)sqlite3_exec(p->db,"ROLLBACK",NULL,NULL,NULL);pthread_mutex_unlock(&p->lock);return id;
}
static const char *outcome_name(virp_policy_outcome_t o) {
    return o==VIRP_POLICY_ACCEPTED?"accepted":o==VIRP_POLICY_REJECTED?"rejected":o==VIRP_POLICY_NOT_SENT?"not_sent":NULL;
}
static const char *mode_name(virp_port_mode_t m) {
    return m==VIRP_PORT_MODE_DEFAULT?"default":m==VIRP_PORT_MODE_ACCESS?"access":m==VIRP_PORT_MODE_TRUNK?"trunk":m==VIRP_PORT_MODE_OTHER?"other":NULL;
}
/* The port's configured mode and a digest of its stanza, from the body a
 * port.config.read returned. Deliberately narrow: exactly one
 * `interface PORT` header for the port the action names, closed by `end`,
 * at most one mode statement. Anything else (a truncated body, another
 * port, two stanzas) captures nothing.
 *
 * The digest is SHA-256 over the stanza's lines, `interface PORT` through
 * `end` inclusive, each trimmed of surrounding blanks and joined by '\n'.
 * The echo, banner and byte count around the stanza are not part of it,
 * so two reads of an unchanged port digest the same. */
virp_port_mode_t virp_policy_port_config(const virp_policy_action_t *a,const char *output,size_t len,virp_port_config_t *out) {
    if(out)memset(out,0,sizeof(*out));
    if(!a||!output||strcmp(a->operation,"port.config.read")||strncmp(a->resource,"port:",5))return VIRP_PORT_MODE_UNCAPTURED;
    char want[112];snprintf(want,sizeof(want),"interface %s",a->resource+5);
    virp_port_mode_t mode=VIRP_PORT_MODE_DEFAULT;int stanza=0;bool stated=false;
    EVP_MD_CTX *md=EVP_MD_CTX_new();
    if(!md||EVP_DigestInit_ex(md,EVP_sha256(),NULL)!=1){EVP_MD_CTX_free(md);return VIRP_PORT_MODE_UNCAPTURED;}
    for(size_t i=0;i<len;) {
        size_t j=i;while(j<len&&output[j]!='\n')j++;
        size_t b=i,e=j;
        while(b<e&&(output[b]==' '||output[b]=='\t'||output[b]=='\r'))b++;
        while(e>b&&(output[e-1]==' '||output[e-1]=='\t'||output[e-1]=='\r'))e--;
        char line[128];size_t n=e-b;i=j+1;
        if(memchr(output+b,0,n))goto none;
        bool fits=n<sizeof(line);
        if(fits){for(size_t k=0;k<n;k++)line[k]=(char)tolower((unsigned char)output[b+k]);line[n]=0;}
        if(fits&&!strncmp(line,"interface ",10)) {
            if(stanza||strcasecmp(line,want))goto none;
            stanza=1;
        } else if(stanza!=1)continue;
        /* Every line of the stanza is digested, long ones included. */
        if(EVP_DigestUpdate(md,output+b,n)!=1||EVP_DigestUpdate(md,"\n",1)!=1)goto none;
        if(!fits||!strncmp(line,"interface ",10))continue; /* no statement of interest is that long */
        if(!strcmp(line,"end")){stanza=2;continue;}
        virp_port_mode_t m;
        if(!strcmp(line,"switchport mode access"))m=VIRP_PORT_MODE_ACCESS;
        else if(!strcmp(line,"switchport mode trunk"))m=VIRP_PORT_MODE_TRUNK;
        else if(!strncmp(line,"switchport mode ",16)||!strcmp(line,"no switchport"))m=VIRP_PORT_MODE_OTHER;
        else continue;
        if(stated)goto none;
        stated=true;mode=m;
    }
    if(stanza!=2)goto none;
    unsigned char d[32];unsigned dl=0;
    if(EVP_DigestFinal_ex(md,d,&dl)!=1||dl!=32)goto none;
    EVP_MD_CTX_free(md);
    if(out){out->mode=mode;for(unsigned i=0;i<32;i++)snprintf(out->sha256+2*i,3,"%02x",d[i]);}
    return mode;
none:EVP_MD_CTX_free(md);return VIRP_PORT_MODE_UNCAPTURED;
}
int virp_policy_finish(virp_policy_t *p,int64_t id,bool known,virp_policy_outcome_t outcome,const virp_port_config_t *observed) {
    if(!p||id<=0)return -1;
    const char *o=known?outcome_name(outcome):NULL;
    if(known&&!o)return -1;
    bool captured=known&&outcome==VIRP_POLICY_ACCEPTED&&observed&&mode_name(observed->mode)&&strlen(observed->sha256)==64;
    pthread_mutex_lock(&p->lock);sqlite3_stmt *st=NULL;int rc=-1;
    /* port_mode / port_config_sha256 on a port.access row are the PRIOR
     * state bound at reservation; settling never rewrites them. */
    if(sqlite3_prepare_v2(p->db,"UPDATE policy_attempts SET state=?1,outcome=?2,"
        "port_mode=CASE WHEN operation='port.config.read' THEN ?3 ELSE port_mode END,"
        "port_config_sha256=CASE WHEN operation='port.config.read' THEN ?4 ELSE port_config_sha256 END "
        "WHERE id=?5 AND state='pending'",-1,&st,NULL)==SQLITE_OK) {
        sqlite3_bind_text(st,1,known?"done":"unknown",-1,SQLITE_STATIC);
        if(o)sqlite3_bind_text(st,2,o,-1,SQLITE_STATIC);else sqlite3_bind_null(st,2);
        if(captured){sqlite3_bind_text(st,3,mode_name(observed->mode),-1,SQLITE_STATIC);sqlite3_bind_text(st,4,observed->sha256,-1,SQLITE_TRANSIENT);}
        else {sqlite3_bind_null(st,3);sqlite3_bind_null(st,4);}
        sqlite3_bind_int64(st,5,id);
        if(sqlite3_step(st)==SQLITE_DONE&&sqlite3_changes(p->db)==1)rc=0;
    }
    sqlite3_finalize(st);pthread_mutex_unlock(&p->lock);return rc;
}
int virp_policy_apply_check(virp_policy_t *p,int64_t id,const char *output,size_t len) {
    if(!p||id<=0||!output)return -1;
    virp_policy_action_t read;memset(&read,0,sizeof(read));
    char bound_mode[16]="",bound_sha[65]="";
    pthread_mutex_lock(&p->lock);sqlite3_stmt *st=NULL;bool found=false;
    if(sqlite3_prepare_v2(p->db,"SELECT resource,port_mode,port_config_sha256 FROM policy_attempts WHERE id=? AND state='pending' AND operation='port.access' AND port_mode IS NOT NULL AND port_config_sha256 IS NOT NULL",-1,&st,NULL)==SQLITE_OK) {
        sqlite3_bind_int64(st,1,id);
        if(sqlite3_step(st)==SQLITE_ROW) {
            snprintf(read.resource,sizeof(read.resource),"%s",(const char *)sqlite3_column_text(st,0));
            snprintf(bound_mode,sizeof(bound_mode),"%s",(const char *)sqlite3_column_text(st,1));
            snprintf(bound_sha,sizeof(bound_sha),"%s",(const char *)sqlite3_column_text(st,2));
            found=true;
        }
    }
    sqlite3_finalize(st);pthread_mutex_unlock(&p->lock);
    if(!found)return -1;
    snprintf(read.operation,sizeof(read.operation),"port.config.read");
    virp_port_config_t now;
    if(virp_policy_port_config(&read,output,len,&now)==VIRP_PORT_MODE_UNCAPTURED)return -1;
    return !strcmp(mode_name(now.mode),bound_mode)&&!strcmp(now.sha256,bound_sha)?0:-1;
}
