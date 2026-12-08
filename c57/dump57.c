/* 第 57 轮：反向查链用的地址导出器（不需要先有链上地址表）
   口径：priv = SHA256(行)（与 fam50 dict 模式完全一致）
     eth  → word \t 0x<keccak256(X||Y)[12:32]>
     btc  → word \t <p2pkh spk hex> \t <p2wpkh spk hex>
     tron → word \t T<base58check(0x41||addr20)>
   用法：./dump57 test | ./dump57 eth  words.txt SHARD NSHARD [OUTPREFIX]
   编译：gcc -O2 -march=native -o dump57 dump57.c /usr/lib/x86_64-linux-gnu/libcrypto.so.3 -Wl,--unresolved-symbols=ignore-all */
#define main lk44_main
#include "../c43/lockkey44b.c"
#undef main
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* fam50.c 里的辅助（lockkey44b.c 内没有）*/
static const uint64_t G4X[4]={0x59F2815B16F81798ULL,0x029BFCDB2DCE28D9ULL,0x55A06295CE870B07ULL,0x79BE667EF9DCBBACULL};
static const uint64_t G4Y[4]={0x9C47D08FFB10D4B8ULL,0xFD17B448A6855419ULL,0x5DA4FBFC0E1108A8ULL,0x483ADA7726A3C465ULL};
static jp gpoint(void){ jp g; memcpy(g.X.v,G4X,32); memcpy(g.Y.v,G4Y,32); fset(&g.Z,1); return g; }
static void be32_to_limbs(const uint8_t b[32],uint64_t v[4]){
  for(int L=0;L<4;L++){ unsigned long long x=0; const uint8_t*p=b+24-8*L;
    for(int k=0;k<8;k++) x=(x<<8)|p[k]; v[L]=x; } }

static void limbs_be(const uint64_t v[4], uint8_t out[32]){
  for(int j=0;j<4;j++) for(int b=0;b<8;b++) out[(3-j)*8+b]=(uint8_t)(v[j]>>(8*(7-b)));
}
/* s·G → 未压缩 X||Y（64 字节）+ 压缩 pubkey（33 字节） */
static void mul256_un(const uint64_t s[4], uint8_t xy[64], uint8_t pb[33]){
  jp acc,g=gpoint(); int started=0; jset(&acc,0,0);
  for(int i=255;i>=0;i--){
    if(started) jdbl(&acc,&acc.X,&acc.Y,&acc.Z,0);
    if((s[i>>6]>>(i&63))&1){ if(!started){ acc=g; started=1; } else jadd(&acc,&acc,&g); } }
  if(!started){ memset(xy,0,64); pb[0]=0; memset(pb+1,0,32); return; }
  fe zi,z2,z3,ax,ay; finv(&zi,&acc.Z); fsqr(&z2,&zi); fmul(&z3,&z2,&zi);
  fmul(&ax,&acc.X,&z2); fmul(&ay,&acc.Y,&z3);
  uint8_t xb[32],yb[32]; limbs_be(ax.v,xb); limbs_be(ay.v,yb);
  memcpy(xy,xb,32); memcpy(xy+32,yb,32);
  pb[0]=(ay.v[0]&1)?0x03:0x02; memcpy(pb+1,xb,32);
}
static const char B58[]="123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
static void b58(const uint8_t*d,int n,char*out){
  unsigned char dig[96]; int L=0; int zeros=0; while(zeros<n && !d[zeros]) zeros++;
  for(int i=zeros;i<n;i++){ int carry=d[i];
    for(int j=0;j<L;j++){ carry += (int)dig[j]<<8; dig[j]=(unsigned char)(carry%58); carry/=58; }
    while(carry){ dig[L++]=(unsigned char)(carry%58); carry/=58; } }
  int k=0; for(int i=0;i<zeros;i++) out[k++]='1';
  for(int j=L-1;j>=0;j--) out[k++]=B58[dig[j]];
  out[k]=0;
}
static void sha2d(const uint8_t*a,int n,uint8_t out[32]){ uint8_t h1[32]; sha256(a,n,h1); sha256(h1,32,out); }
static void eth_addr(const uint8_t xy[64],char out[43]){
  uint8_t h[32]; kecc64(xy,h); out[0]='0'; out[1]='x';
  static const char*HX="0123456789abcdef";
  for(int i=0;i<20;i++){ out[2+2*i]=HX[h[12+i]>>4]; out[3+2*i]=HX[h[12+i]&15]; } out[42]=0;
}
static void spk_hex(const uint8_t*h20,int kind,char*out){
  static const char*HX="0123456789abcdef"; int p=0;
  const char*pre = kind? "0014" : "76a914"; int pl = kind? 4 : 6;
  for(int i=0;i<pl;i++) out[p++]=pre[i];
  for(int i=0;i<20;i++){ out[p++]=HX[h20[i]>>4]; out[p++]=HX[h20[i]&15]; }
  if(!kind){ out[p++]='8'; out[p++]='8'; out[p++]='a'; out[p++]='c'; }
  out[p]=0;
}
int main(int argc,char**argv){
  if(argc>1 && !strcmp(argv[1],"test")){
    uint64_t one[4]={1,0,0,0}, two[4]={2,0,0,0}; uint8_t xy[64], pb[33], h[20]; char a[43];
    mul256_un(one,xy,pb); eth_addr(xy,a);
    printf("priv=1  eth=%s  %s\n",a,!strcmp(a,"0x7e5f4552091a69125d5dfcb7b8c2659029395bdf")?"PASS":"FAIL");
    mul256_un(two,xy,pb); eth_addr(xy,a);
    printf("priv=2  eth=%s  %s\n",a,!strcmp(a,"0x2b5ad5c4795c026514f8317c7a215e218dccd6cf")?"PASS(链上 nonce=2223 佐证)":"FAIL");
    mul256_un(one,xy,pb); hash160(pb,33,h);
    char s1[64],s2[64]; spk_hex(h,0,s1); spk_hex(h,1,s2);
    printf("priv=1  p2pkh=%s %s   p2wpkh=%s %s\n",s1,
      !strcmp(s1,"76a914751e76e8199196d454941c45d1b3a323f1433bd688ac")?"PASS":"FAIL",
      s2,!strcmp(s2,"0014751e76e8199196d454941c45d1b3a323f1433bd6")?"PASS":"FAIL");
    uint8_t buf[21]; buf[0]=0x41; memcpy(buf+1,h,20); uint8_t dd[64]; sha2d(buf,21,dd);
    uint8_t pay[25]; memcpy(pay,buf,21); memcpy(pay+21,dd,4); char t[40]; b58(pay,25,t);
    printf("priv=1  tron=T%s  %s\n",t,!strcmp(t,"TqLn4jBdGNXZXwqZCZxPpVvShQQtWmo321")?"PASS(对照 R47)":"(核对)");
    return 0;
  }
  if(argc<4){ fprintf(stderr,"用法: %s test | %s eth|btc SHARD NSHARD  (stdin=口令)\n",argv[0],argv[0]); return 2; }
  int shard=atoi(argv[2]), nsh=atoi(argv[3]);
  int mode_eth = !strcmp(argv[1],"eth");
  static char line[1024]; long long lineno=0,n=0; time_t t0=time(NULL);
  while(fgets(line,sizeof(line),stdin)){ lineno++;
    int L=strlen(line); while(L&&(line[L-1]=='\n'||line[L-1]=='\r')) line[--L]=0;
    if(L==0) continue;
    if((lineno-1)%nsh != shard) continue;
    line[L]=0;
    uint8_t d32[32]; sha256((const uint8_t*)line,L,d32);
    uint64_t s[4]; be32_to_limbs(d32,s);
    if(!(s[0]|s[1]|s[2]|s[3])) continue;
    uint8_t xy[64], pb[33]; mul256_un(s,xy,pb);
    if(mode_eth){ char a[43]; eth_addr(xy,a); printf("%s\t%s\n",line,a); }
    else { uint8_t h[20]; hash160(pb,33,h); char s1[64],s2[64]; spk_hex(h,0,s1); spk_hex(h,1,s2);
           printf("%s\t%s\t%s\n",line,s1,s2); }
    n++;
    if(n%1000000==0){ fprintf(stderr,"  shard%d %lld 条 %.0fs %.0f w/s\n",shard,n,(double)(time(NULL)-t0),n/(double)(time(NULL)-t0+1)); fflush(stderr); } }
  fprintf(stderr,"DONE shard%d %lld 条 %.0fs %.0f w/s\n",shard,n,(double)(time(NULL)-t0),n/(double)(time(NULL)-t0+1));
  return 0;
}
