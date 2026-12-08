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

/* BIP173 bech32（只实现 P2WPKH：hrp="bc"，witver 0 + 20 字节 program）R60 加 */
static const char BECH[]="qpzry9x8gf2tvdw0s3jn54khce6mua7l";
static const uint32_t POLY[5]={0x3b6a57b2u,0x26508e6du,0x1ea119fau,0x3d4233ddu,0x2a1462b3u};
static uint32_t polymod(const uint8_t*v,int n){ uint32_t chk=1;
  for(int i=0;i<n;i++){ uint32_t top=chk>>25; chk=((chk&0x1ffffffu)<<5)^v[i];
    for(int j=0;j<5;j++) if((top>>j)&1) chk^=POLY[j]; } return chk; }
static void bech32_p2wpkh(const uint8_t h20[20], char*out){
  uint8_t data[40]; int dn=0; data[dn++]=0;   /* 1 + 32 = 33 ⇒ 数组必须 >= 33（原 32 会越界） */
  uint32_t acc=0; int bits=0;
  for(int i=0;i<20;i++){ acc=(acc<<8)|h20[i]; bits+=8; while(bits>=5){ bits-=5; data[dn++]=(uint8_t)((acc>>bits)&31); } }
  if(bits>0) data[dn++]=(uint8_t)((acc<<(5-bits))&31);
  uint8_t v[64]; int vn=0;   /* bug #149：hrp_expand = 高5位... + 0 + 低5位...，低半部不能丢 */
  v[vn++]='b'>>5; v[vn++]='c'>>5; v[vn++]=0; v[vn++]='b'&31; v[vn++]='c'&31;
  for(int i=0;i<dn;i++) v[vn++]=data[i];
  for(int i=0;i<6;i++) v[vn++]=0;   /* bug #148：bech32 校验码要对 data+6 个 0 求多项式，少补 0 就全错 */
  uint32_t pm=polymod(v,vn)^1u;
  int k=0; out[k++]='b'; out[k++]='c'; out[k++]='1';
  for(int i=0;i<dn;i++) out[k++]=BECH[data[i]];
  for(int i=0;i<6;i++) out[k++]=BECH[(pm>>(5*(5-i)))&31];
  out[k]=0;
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
    { uint64_t one2[4]={1,0,0,0}; uint8_t xy2[64],pb2[33]; mul256_un(one2,xy2,pb2);
      uint8_t pu[65]; pu[0]=0x04; memcpy(pu+1,xy2,64); uint8_t h2[20]; hash160(pu,65,h2);
      uint8_t buf[21]; buf[0]=0; memcpy(buf+1,h2,20); uint8_t dd[64]; sha2d(buf,21,dd);
      uint8_t pay[25]; memcpy(pay,buf,21); memcpy(pay+21,dd,4); char tu[40]; b58(pay,25,tu);
      printf("priv=1  b58u=%s  %s\n",tu,!strcmp(tu,"1EHNa6Q4Jz2uvNExL497mE43ikXhwF6kZm")?"PASS":"FAIL(对照已知非压缩地址)"); }
    { uint8_t h1[20]; uint64_t one3[4]={1,0,0,0}; uint8_t xy3[64],pb3[33],b3[46];
      mul256_un(one3,xy3,pb3); hash160(pb3,33,h1); bech32_p2wpkh(h1,b3);
      printf("priv=1  bech32=%s  %s\n",b3,!strcmp(b3,"bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4")?"PASS(BIP173 对照)":"FAIL(bech32 对照)"); }
    return 0;
  }
  if(argc<4){ fprintf(stderr,"用法: %s test | %s eth|btc|b58u SHARD NSHARD  (stdin=口令)\n",argv[0],argv[0]); return 2; }
  int shard=atoi(argv[2]), nsh=atoi(argv[3]);
  int mode_eth = !strcmp(argv[1],"eth");
  int mode_u58 = !strcmp(argv[1],"b58u");   /* R60：非压缩公钥 P2PKH base58（老 brainwallet 常用） */
  int mode_b58b= !strcmp(argv[1],"b58b");   /* R60：一次遍历同时吐 压缩/非压缩 两个 base58 地址（runner 上省一半 ECDSA） */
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
    else if(mode_u58||mode_b58b){
           uint8_t pu[65]; pu[0]=0x04; memcpy(pu+1,xy,64);
           uint8_t hc[20],hu[20]; hash160(pb,33,hc); hash160(pu,65,hu);
           char tc[40],tu2[40];
           { uint8_t buf[21]; buf[0]=0; memcpy(buf+1,hc,20); uint8_t dd[64]; sha2d(buf,21,dd);
             uint8_t pay[25]; memcpy(pay,buf,21); memcpy(pay+21,dd,4); b58(pay,25,tc); }
           { uint8_t buf[21]; buf[0]=0; memcpy(buf+1,hu,20); uint8_t dd[64]; sha2d(buf,21,dd);
             uint8_t pay[25]; memcpy(pay,buf,21); memcpy(pay+21,dd,4); b58(pay,25,tu2); }
           if(mode_b58b){ char b3[46]; bech32_p2wpkh(hc,b3);
             printf("%s\t%s\t%s\t%s\n",line,tc,tu2,b3); }
           else printf("%s\t%s\n",line,tu2);
    }
    else if(0){ uint8_t pu[65]; pu[0]=0x04; memcpy(pu+1,xy,64);
           uint8_t h2[20]; hash160(pu,65,h2);
           uint8_t buf[21]; buf[0]=0; memcpy(buf+1,h2,20);
           uint8_t dd[64]; sha2d(buf,21,dd);
           uint8_t pay[25]; memcpy(pay,buf,21); memcpy(pay+21,dd,4);
           char t4[40]; b58(pay,25,t4); printf("%s\t%s\n",line,t4); }
    else { uint8_t h[20]; hash160(pb,33,h); char s1[64],s2[64]; spk_hex(h,0,s1); spk_hex(h,1,s2);
           printf("%s\t%s\t%s\n",line,s1,s2); }
    n++;
    if(n%1000000==0){ fprintf(stderr,"  shard%d %lld 条 %.0fs %.0f w/s\n",shard,n,(double)(time(NULL)-t0),n/(double)(time(NULL)-t0+1)); fflush(stderr); } }
  fprintf(stderr,"DONE shard%d %lld 条 %.0fs %.0f w/s\n",shard,n,(double)(time(NULL)-t0),n/(double)(time(NULL)-t0+1));
  return 0;
}
