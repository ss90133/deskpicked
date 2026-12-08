/* R50 引擎：修好 #129（256 位标量被截成 128 位）之后的「hash160 集合反查」扫描器
   模式：
     ./fam50 test                                  三道控制（priv=1 / sha256(satoshi) / XRPL masterpassphrase）
     ./fam50 dict  targets.txt words.txt [STEP]    priv = SHA256(行)
     ./fam50 fam   targets.txt words.txt [IDXM] [MAP] [STEP]
            XRPL legacy 派生：ent=f(行) → privateGen=first256(sha512(ent||u32 0)) mod n
                              pubgen=(pg·G)压缩 → priv_i=(first512(pubgen||u32 i||u32 0)+pg) mod n
            MAP: 1=SHA512(w)[:16](rippled seedFromPhrase) 2=SHA256(w)[:16]
                 3=SHA512("seed"||w)[:16]                4=SHA512(w)[16:32]
   编译：gcc -O2 -march=native -o fam50 fam50.c /usr/lib/x86_64-linux-gnu/libcrypto.so.3 -Wl,--unresolved-symbols=ignore-all */
#define main lk44_main
#include "../c43/lockkey44b.c"
#undef main
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
extern unsigned char *SHA512(const unsigned char *d, size_t n, unsigned char *md);

static const uint64_t G4X[4]={0x59F2815B16F81798ULL,0x029BFCDB2DCE28D9ULL,0x55A06295CE870B07ULL,0x79BE667EF9DCBBACULL};
static const uint64_t G4Y[4]={0x9C47D08FFB10D4B8ULL,0xFD17B448A6855419ULL,0x5DA4FBFC0E1108A8ULL,0x483ADA7726A3C465ULL};
static jp gpoint(void){ jp g; memcpy(g.X.v,G4X,32); memcpy(g.Y.v,G4Y,32); fset(&g.Z,1); return g; }
/* 曲线阶 n（v[0]=最低 64 位） */
static const uint64_t CN[4]={0xBFD25E8CD0364141ULL,0xBAAEDCE6AF48A03BULL,0xFFFFFFFFFFFFFFFEULL,0xFFFFFFFFFFFFFFFFULL};
static int ge_n(const uint64_t a[4]){ for(int i=3;i>=0;i--){ if(a[i]>CN[i]) return 1; if(a[i]<CN[i]) return 0; } return 1; }
static void subn(uint64_t a[4]){ unsigned __int128 t=(unsigned __int128)a[0]-CN[0]; a[0]=(uint64_t)t;
  for(int i=1;i<4;i++){ t=(unsigned __int128)a[i]-CN[i]-((t>>127)&1); a[i]=(uint64_t)t; } }
static void add_modn(uint64_t r[4],const uint64_t a[4],const uint64_t b[4]){
  unsigned __int128 c=0; for(int i=0;i<4;i++){ c+=(unsigned __int128)a[i]+b[i]; r[i]=(uint64_t)c; c>>=64; }
  if(c||ge_n(r)) subn(r); }
/* 32 字节大端 → 4×u64（v[0] 最低） */
static void be32_to_limbs(const uint8_t b[32],uint64_t v[4]){
  for(int L=0;L<4;L++){ unsigned long long x=0; const uint8_t*p=b+24-8*L;
    for(int k=0;k<8;k++) x=(x<<8)|p[k]; v[L]=x; } }

static uint8_t *HT; static uint32_t HTMASK, HTCAP, HTN=0; static uint8_t *HTUSED;
static uint32_t hkey(const uint8_t*k){ uint32_t v=((uint32_t)k[0]<<24)|((uint32_t)k[1]<<16)|((uint32_t)k[2]<<8)|k[3];
  v*=2654435761u; return v & HTMASK; }
static void ht_init(uint32_t cap){ uint32_t n=1024; while(n<cap*3u) n<<=1; HTMASK=n-1;
  HT=malloc((size_t)n*20); HTUSED=calloc(n,1); HTCAP=n; }
static void ht_add(const uint8_t*k){ uint32_t i=hkey(k);
  while(HTUSED[i]){ if(!memcmp(HT+(size_t)i*20,k,20)) return; i=(i+1)&HTMASK; }
  HTUSED[i]=1; memcpy(HT+(size_t)i*20,k,20); HTN++; }
static int ht_has(const uint8_t*k){ uint32_t i=hkey(k);
  while(HTUSED[i]){ if(!memcmp(HT+(size_t)i*20,k,20)) return 1; i=(i+1)&HTMASK; } return 0; }
static int load_targets(const char*path){
  FILE*f=fopen(path,"r"); if(!f){fprintf(stderr,"打不开 targets: %s\n",path);return -1;}
  { uint32_t cnt=0; static char ln[256]; while(fgets(ln,sizeof(ln),f)) if(strlen(ln)>=40) cnt++;
    rewind(f); ht_init(cnt?cnt:1024); }
  static char line[256]; uint32_t cnt=0,bad=0;
  while(fgets(line,sizeof(line),f)){ int L=strlen(line); while(L&&(line[L-1]=='\n'||line[L-1]=='\r')) line[--L]=0;
    if(L<40){bad++;continue;} uint8_t k[20]; int ok=1;
    for(int i=0;i<20;i++){ char c1=line[2*i],c2=line[2*i+1];
      int v1=(c1<='9')?c1-'0':((c1|32)-'a'+10), v2=(c2<='9')?c2-'0':((c2|32)-'a'+10);
      if(v1<0||v1>15||v2<0||v2>15){ok=0;break;} k[i]=(uint8_t)((v1<<4)|v2); }
    if(!ok){bad++;continue;} ht_add(k); cnt++; }
  fclose(f); fprintf(stderr,"targets: 读入 %u 去重后 %u 坏行 %u 容量 %u\n",cnt,HTN,bad,HTCAP); return 0; }
static void hex20s(const uint8_t*k,char*out){ for(int i=0;i<20;i++) sprintf(out+2*i,"%02x",k[i]); out[40]=0; }

/* s·G → 压缩公钥（+可选 hash160）。256 位全覆盖（#129 修在此） */
static void mul256_pub(const uint64_t s[4],uint8_t pb[33],uint8_t out[20]){
  jp acc,g=gpoint(); int started=0; jset(&acc,0,0);
  for(int i=255;i>=0;i--){
    if(started) jdbl(&acc,&acc.X,&acc.Y,&acc.Z,0);
    if((s[i>>6]>>(i&63))&1){ if(!started){ acc=g; started=1; } else jadd(&acc,&acc,&g); } }
  if(!started){ pb[0]=0; if(out) memset(out,0,20); return; }
  fe zi,z2,z3,ax,ay; finv(&zi,&acc.Z); fsqr(&z2,&zi); fmul(&z3,&z2,&zi); fmul(&ax,&acc.X,&z2); fmul(&ay,&acc.Y,&z3);
  pb[0]=(ay.v[0]&1)?0x03:0x02;
  for(int j=0;j<4;j++) for(int b=0;b<8;b++) pb[1+(3-j)*8+b]=(uint8_t)(ax.v[j]>>(8*(7-b)));
  if(out) hash160(pb,33,out);
}
/* first256(sha512(buf)) mod n，带 ripple 的 i 递增兜底 */
static void f256_modn(const uint8_t*buf,size_t len,uint64_t out[4]){
  uint8_t d[64]; SHA512(buf,len,d); be32_to_limbs(d,out);
  while(ge_n(out)) subn(out);
  if(!(out[0]|out[1]|out[2]|out[3])) out[0]=1;
}
static void entropy(const char*w,int L,int map,uint8_t ent[16]){
  uint8_t d[64];
  if(map==2){ sha256((const uint8_t*)w,L,d); memcpy(ent,d,16); return; }
  if(map==3){ uint8_t tmp[600]; memcpy(tmp,"seed",4); memcpy(tmp+4,w,L);
    SHA512(tmp,(size_t)L+4,d); memcpy(ent,d,16); return; }
  if(map==4){ SHA512((const uint8_t*)w,(size_t)L,d); memcpy(ent,d+16,16); return; }
  SHA512((const uint8_t*)w,(size_t)L,d); memcpy(ent,d,16);
}

int main(int argc,char**argv){
  if(argc>1 && !strcmp(argv[1],"test")){
    uint64_t s[4]={1,0,0,0}; uint8_t pb[33],h[20]; char t[42];
    mul256_pub(s,pb,h); hex20s(h,t); printf("priv=1        h160=%s  %s\n",t,!strcmp(t,"751e76e8199196d454941c45d1b3a323f1433bd6")?"PASS":"FAIL");
    uint8_t d32[32]; sha256((const uint8_t*)"satoshi",7,d32); be32_to_limbs(d32,s);
    mul256_pub(s,pb,h); hex20s(h,t); printf("sha256(satoshi) h160=%s  %s\n",t,!strcmp(t,"0a8ba9e453383d4561cbcdda36e5789c2870dd41")?"PASS":"FAIL");
    /* XRPL 创世：ent=SHA512('masterpassphrase')[:16] → index 0 */
    uint8_t ent[16]; entropy("masterpassphrase",16,1,ent);
    uint8_t buf[20]; memcpy(buf,ent,16); memset(buf+16,0,4);
    uint64_t pg[4]; f256_modn(buf,20,pg);
    uint8_t pubgen[33]; mul256_pub(pg,pubgen,0);
    uint8_t buf2[41]; memcpy(buf2,pubgen,33); memset(buf2+33,0,8);
    uint64_t kk[4],priv[4]; f256_modn(buf2,41,kk); add_modn(priv,kk,pg);
    mul256_pub(priv,pb,h); hex20s(h,t);
    printf("masterpassphrase#0 h160=%s  %s\n",t,!strcmp(t,"b5f762798a53d543a014caf8b297cff8f2f937e8")?"PASS（=XRPL 创世账户）":"FAIL");
    printf("privateGen=%016llx%016llx%016llx%016llx\n",(unsigned long long)pg[3],(unsigned long long)pg[2],(unsigned long long)pg[1],(unsigned long long)pg[0]);
    printf("priv      =%016llx%016llx%016llx%016llx\n",(unsigned long long)priv[3],(unsigned long long)priv[2],(unsigned long long)priv[1],(unsigned long long)priv[0]);
    return 0;
  }
  if(argc<4){ fprintf(stderr,"用法: %s test | %s dict tgt words [STEP] | %s fam tgt words [IDXM] [MAP] [STEP]\n",argv[0],argv[0],argv[0]); return 2; }
  if(load_targets(argv[2])) return 2;
  FILE*df=fopen(argv[3],"r"); if(!df){fprintf(stderr,"打不开字典 %s\n",argv[3]);return 2;}
  static char line[1024]; time_t t0=time(NULL); unsigned long long nhit=0,n=0,skip=0; long long lineno=0;
  if(!strcmp(argv[1],"dict")){
    long long step=argc>4?atoll(argv[4]):500000;
    while(fgets(line,sizeof(line),df)){ lineno++; int L=strlen(line);
      while(L&&(line[L-1]=='\n'||line[L-1]=='\r')) line[--L]=0; if(L==0){skip++;continue;}
      uint8_t d32[32]; sha256((const uint8_t*)line,L,d32); uint64_t s[4]; be32_to_limbs(d32,s);
      if(!(s[0]|s[1]|s[2]|s[3])){skip++;continue;}
      uint8_t pb[33],h[20]; mul256_pub(s,pb,h);
      if(ht_has(h)){ char t2[42],w[130]; hex20s(h,t2); strncpy(w,line,120); w[120]=0;
        printf("HIT dict %lld \"%s\" %s\n",lineno,w,t2); fflush(stdout); nhit++; }
      n++;
      if(n%(unsigned long long)step==0){ fprintf(stderr,"  %llu 条 %.0fs %.0f w/s hits=%llu\n",n,(double)(time(NULL)-t0),n/(double)(time(NULL)-t0+1),nhit); fflush(stderr); } }
    printf("DONE dict %llu 条 %.0fs %.0f keys/s hits=%llu 跳过=%llu\n",n,(double)(time(NULL)-t0),n/(double)(time(NULL)-t0+1),nhit,skip);
    return 0;
  }
  if(!strcmp(argv[1],"fam")){
    int idxmax=argc>4?atoi(argv[4]):1; int map=argc>5?atoi(argv[5]):1;
    long long step=argc>6?atoll(argv[6]):200000;
    while(fgets(line,sizeof(line),df)){ lineno++; int L=strlen(line);
      while(L&&(line[L-1]=='\n'||line[L-1]=='\r')) line[--L]=0; if(L==0){skip++;continue;}
      uint8_t ent[16]; entropy(line,L,map,ent);
      uint8_t buf[20]; memcpy(buf,ent,16); memset(buf+16,0,4);
      uint64_t pg[4]; f256_modn(buf,20,pg);
      uint8_t pubgen[33]; mul256_pub(pg,pubgen,0);
      for(int idx=0;idx<idxmax;idx++){
        uint8_t b2[41]; memcpy(b2,pubgen,33);
        b2[33]=(uint8_t)(idx>>24); b2[34]=(uint8_t)(idx>>16); b2[35]=(uint8_t)(idx>>8); b2[36]=(uint8_t)idx;
        memset(b2+37,0,4);
        uint64_t kk[4],priv[4]; f256_modn(b2,41,kk); add_modn(priv,kk,pg);
        uint8_t pb[33],h[20]; mul256_pub(priv,pb,h);
        if(ht_has(h)){ char t2[42],w[130]; hex20s(h,t2); strncpy(w,line,120); w[120]=0;
          printf("HIT fam %lld map%d idx%d \"%s\" %s\n",lineno,map,idx,w,t2); fflush(stdout); nhit++; } }
      n++;
      if(n%(unsigned long long)step==0){ fprintf(stderr,"  %llu 条 %.0fs %.0f w/s hits=%llu\n",n,(double)(time(NULL)-t0),n/(double)(time(NULL)-t0+1),nhit); fflush(stderr); } }
    printf("DONE fam %llu 词 idx<%d map%d %.0fs %.0f w/s hits=%llu 跳过=%llu\n",n,idxmax,map,(double)(time(NULL)-t0),n/(double)(time(NULL)-t0+1),nhit,skip);
    return 0;
  }
  fprintf(stderr,"未知模式 %s\n",argv[1]); return 2;
}
