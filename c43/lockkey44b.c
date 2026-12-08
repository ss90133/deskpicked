/* 第 43 轮：secp256k1 + Keccak-256 多目标整数私钥扫描器（本地 CPU，无网络）
   口径：addr20(k) = Keccak256(x||y of k*G 未压缩)[12:32]   （TRON = base58check(0x41||addr20)）
   编译：gcc -O2 -o lockkey43 lockkey43.c
   用法：./lockkey43 START END targets_hex20.txt [STEP]      ./lockkey43 test 1 2 3 7 1000 12345 999983 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <time.h>
typedef struct { uint64_t v[4]; } fe;
static const fe PF = {{0xFFFFFFFEFFFFFC2FULL,0xFFFFFFFFFFFFFFFFULL,0xFFFFFFFFFFFFFFFFULL,0xFFFFFFFFFFFFFFFFULL}}; /* p = 2^256-2^32-977，小端 limb */
static int fcmp(const fe*a,const fe*b){for(int i=3;i>=0;i--){if(a->v[i]!=b->v[i])return a->v[i]<b->v[i]?-1:1;}return 0;}
static void fset(fe*r,uint64_t x){r->v[0]=x;r->v[1]=r->v[2]=r->v[3]=0;}
static int fzero(const fe*a){return !(a->v[0]|a->v[1]|a->v[2]|a->v[3]);}
static void fcp(fe*r,const fe*a){memcpy(r->v,a->v,sizeof(r->v));}
static void fadd(fe*r,const fe*a,const fe*b){
  __uint128_t c=0; fe t;
  for(int i=0;i<4;i++){c+=(__uint128_t)a->v[i]+b->v[i]; t.v[i]=(uint64_t)c; c>>=64;}
  if(c){ /* 溢出 2^256：t += 0x1000003D1 */
    __uint128_t d=(__uint128_t)t.v[0]+0x1000003D1ULL; t.v[0]=(uint64_t)d; d>>=64;
    for(int i=1;i<4 && d;i++){d+=(__uint128_t)t.v[i]; t.v[i]=(uint64_t)d; d>>=64;}
    if(d) t.v[3]+=d;
  }
  if(fcmp(&t,&PF)>=0){ __uint128_t s=0; for(int i=0;i<4;i++){__uint128_t u=(__uint128_t)t.v[i]-PF.v[i]-s; t.v[i]=(uint64_t)u; s=(u>>64)?1:0;} }
  fcp(r,&t);
}
static void fsub(fe*r,const fe*a,const fe*b){
  __uint128_t s=0; fe t;
  for(int i=0;i<4;i++){__uint128_t u=(__uint128_t)a->v[i]-b->v[i]-s; t.v[i]=(uint64_t)u; s=(u>>64)?1:0;}
  if(s){ __uint128_t c=0; for(int i=0;i<4;i++){c+=(__uint128_t)t.v[i]+PF.v[i]; t.v[i]=(uint64_t)c; c>>=64;} }
  fcp(r,&t);
}
static void fmul(fe*r,const fe*a,const fe*b){
  uint64_t m[12]; memset(m,0,sizeof(m));
  const uint64_t K=0x1000003D1ULL;                    /* 2^256 mod p */
  for(int i=0;i<4;i++){ __uint128_t c=0;
    for(int j=0;j<4;j++){ __uint128_t z=(__uint128_t)a->v[i]*b->v[j]+m[i+j]+c; m[i+j]=(uint64_t)z; c=z>>64; }
    int idx=i+4; while(c){ c+=m[idx]; m[idx]=(uint64_t)c; c>>=64; idx++; } }
  for(int round=0;round<4;round++){                   /* 高位折叠：2^256 ≡ 0x1000003D1 */
    uint64_t hi[6]={m[4],m[5],m[6],m[7],m[8],m[9]};
    if(!(hi[0]|hi[1]|hi[2]|hi[3]|hi[4]|hi[5])) break;
    m[4]=m[5]=m[6]=m[7]=m[8]=m[9]=0;
    __uint128_t c=0;
    for(int i=0;i<6;i++){ c+=(__uint128_t)hi[i]*K+m[i]; m[i]=(uint64_t)c; c>>=64; }
    int idx=6; while(c){ c+=m[idx]; m[idx]=(uint64_t)c; c>>=64; idx++; } }
  fe out; out.v[0]=m[0];out.v[1]=m[1];out.v[2]=m[2];out.v[3]=m[3];
  for(int u=0;u<2;u++){ if(fcmp(&out,&PF)>=0){ __uint128_t s=0;
      for(int i=0;i<4;i++){ __uint128_t tv=(__uint128_t)out.v[i]-PF.v[i]-s; out.v[i]=(uint64_t)tv; s=(tv>>64)?1:0; } } }
  fcp(r,&out);
}
static void fsqr(fe*r,const fe*a){fmul(r,a,a);}
static void finv(fe*r,const fe*a){                  /* r = a^(p-2) mod p，指数从十六进制串逐位读（MSB→LSB） */
  static const char*PM2="fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2d";
  fe acc; fset(&acc,1);
  for(int i=0;i<64;i++){
    char c=PM2[i]; int v=c<='9'?c-'0':(c|32)-'a'+10;
    for(int b=3;b>=0;b--){ fsqr(&acc,&acc); if((v>>b)&1) fmul(&acc,&acc,a); }
  }
  fcp(r,&acc);
}
typedef struct { fe X,Y,Z; } jp;
static void jset(jp*p,uint64_t x,uint64_t y){fset(&p->X,x);fset(&p->Y,y);fset(&p->Z,0);}
static void jdbl(jp*r,const fe*px,const fe*py,const fe*pz,jp*dummy){   /* M=3X^2, S=4XY^2, X3=M^2-2S, Y3=M(S-X3)-8Y^4, Z3=2YZ */
  (void)dummy;
  fe M,S,Y2,Y4,X3,Y3,Z3,t3;
  fsqr(&Y2,py);
  { fe t; fcp(&t,px); fmul(&S,&t,&Y2); fadd(&S,&S,&S); fadd(&S,&S,&S); }   /* S = 4*X*Y^2 */
  fsqr(&M,px); fcp(&t3,&M); fadd(&M,&M,&t3); fadd(&M,&M,&t3);             /* M = 3*X^2 */
  fsqr(&Y4,&Y2);
  fsqr(&X3,&M); fadd(&t3,&S,&S); fsub(&X3,&X3,&t3);
  fsub(&Y3,&S,&X3); fmul(&Y3,&Y3,&M);
  fadd(&t3,&Y4,&Y4); fadd(&t3,&t3,&t3); fadd(&t3,&t3,&t3);                /* 8*Y^4 */
  fsub(&Y3,&Y3,&t3);
  fmul(&Z3,py,pz); fadd(&Z3,&Z3,&Z3);
  r->X=X3;r->Y=Y3;r->Z=Z3;
}
static void jadd(jp*r,const jp*p,const jp*q){
  if(fzero(&p->Z)){fcp(&r->X,&q->X);fcp(&r->Y,&q->Y);fcp(&r->Z,&q->Z);return;}
  if(fzero(&q->Z)){fcp(&r->X,&p->X);fcp(&r->Y,&p->Y);fcp(&r->Z,&p->Z);return;}
  fe Z1Z1,Z2Z2,U1,U2,S1,S2,H,V,rr,S,I,J,X3,Y3,Z3,t;
  fsqr(&Z1Z1,&p->Z); fsqr(&Z2Z2,&q->Z);
  fmul(&U1,&p->X,&Z2Z2); fmul(&U2,&q->X,&Z1Z1);
  fmul(&S1,&p->Y,&Z2Z2); fmul(&S1,&S1,&q->Z);
  fmul(&S2,&q->Y,&Z1Z1); fmul(&S2,&S2,&p->Z);
  fsub(&rr,&U2,&U1); fsub(&S,&S2,&S1);
  if(fzero(&rr)){ if(fzero(&S)){ jdbl(r,&p->X,&p->Y,&p->Z,0); return; } else { fset(&r->X,0);fset(&r->Y,0);fset(&r->Z,0); return; } }
  (void)H; fsqr(&I,&rr); fmul(&J,&rr,&I);              /* I=H^2, J=H^3, V=U1*I（add-2007 无系数版，已在 Python 对 k=1..10 验证） */
  fmul(&V,&U1,&I); fmul(&X3,&S,&S); fsub(&X3,&X3,&J); fadd(&t,&V,&V); fsub(&X3,&X3,&t);   /* X3 = R^2 - J - 2V */
  fsub(&Y3,&V,&X3); fmul(&Y3,&Y3,&S); fmul(&J,&J,&S1); fsub(&Y3,&Y3,&J);                  /* Y3 = R*(V-X3) - S1*J */
  fmul(&Z3,&p->Z,&q->Z); fmul(&Z3,&Z3,&rr);
  r->X=X3;r->Y=Y3;r->Z=Z3;
}
/* Keccak-256 sponge，输入恰为 64 字节（rate=136） */
static const uint64_t RC[24]={0x1ULL,0x8082ULL,0x800000000000808aULL,0x8000000080008000ULL,0x808bULL,0x80000001ULL,
 0x8000000080008081ULL,0x8000000000008009ULL,0x8aULL,0x88ULL,0x80008009ULL,0x8000000aULL,0x8000808bULL,0x800000000000008bULL,
 0x8000000000008089ULL,0x8000000000008003ULL,0x8000000000008002ULL,0x8000000000000080ULL,0x800aULL,0x800000008000000aULL,
 0x8000000080008081ULL,0x8000000000008080ULL,0x80000001ULL,0x8000000080008008ULL};
static const int RHO[24]={1,3,6,10,12,14,15,17,21,27,28,30,32,33,34,37,38,39,41,42,43,44,45,46};
static const int PIL[24]={10,7,11,17,18,3,5,16,8,21,24,4,15,23,19,13,12,2,20,14,22,9,6,1};
static void kecc64(const uint8_t*in,uint8_t*out){
  static const int R[25]={0,1,62,28,27, 36,44,6,55,20, 3,10,43,25,39, 41,45,15,21,8, 18,2,61,56,14}; /* 下标 = x+5y */
  static const uint64_t RC[24]={0x1ULL,0x8082ULL,0x800000000000808aULL,0x8000000080008000ULL,0x808bULL,0x80000001ULL,
    0x8000000080008081ULL,0x8000000000008009ULL,0x8aULL,0x88ULL,0x80008009ULL,0x8000000aULL,0x8000808bULL,
    0x800000000000008bULL,0x8000000000008089ULL,0x8000000000008003ULL,0x8000000000008002ULL,0x8000000000000080ULL,
    0x800aULL,0x800000008000000aULL,0x8000000080008081ULL,0x8000000000008080ULL,0x80000001ULL,0x8000000080008008ULL};
  uint64_t st[25], B[25], C[5], D[5];
  memset(st,0,sizeof(st)); memcpy(st,in,64);
  ((uint8_t*)st)[64]^=0x01; ((uint8_t*)st)[135]^=0x80;   /* rate=136 的 Keccak padding */
  #define S(x,y) st[(x)+5*(y)]
  #define Bb(x,y) B[(x)+5*(y)]
  #define ROTL64(v,n) (((n)==0)?(v):((((v)<<(n))|((v)>>(64-(n))))))
  for(int rnd=0;rnd<24;rnd++){
    for(int x=0;x<5;x++) C[x]=S(x,0)^S(x,1)^S(x,2)^S(x,3)^S(x,4);
    for(int x=0;x<5;x++) D[x]=C[(x+4)%5]^ROTL64(C[(x+1)%5],1);
    for(int x=0;x<5;x++)for(int y=0;y<5;y++) S(x,y)^=D[x];
    for(int x=0;x<5;x++)for(int y=0;y<5;y++){
      int nx=y, ny=(2*x+3*y)%5; B[nx+5*ny]=ROTL64(S(x,y),R[(x)+5*(y)]);
    }
    for(int x=0;x<5;x++)for(int y=0;y<5;y++) S(x,y)=Bb(x,y)^((~Bb((x+1)%5,y))&Bb((x+2)%5,y));
    st[0]^=RC[rnd];
  }
  memcpy(out,st,32);
}

/* ===== 第 44 轮新增：SHA-256 + RIPEMD-160 ⇒ hash160 模式（XRPL/BTC/LTC/DOGE 通用）===== */
static const uint32_t SHA256K[64]={
0x428a2f98u,0x71374491u,0xb5c0fbcfu,0xe9b5dba5u,0x3956c25bu,0x59f111f1u,0x923f82a4u,0xab1c5ed5u,
0xd807aa98u,0x12835b01u,0x243185beu,0x550c7dc3u,0x72be5d74u,0x80deb1feu,0x9bdc06a7u,0xc19bf174u,
0xe49b69c1u,0xefbe4786u,0x0fc19dc6u,0x240ca1ccu,0x2de92c6fu,0x4a7484aau,0x5cb0a9dcu,0x76f988dau,
0x983e5152u,0xa831c66du,0xb00327c8u,0xbf597fc7u,0xc6e00bf3u,0xd5a79147u,0x06ca6351u,0x14292967u,
0x27b70a85u,0x2e1b2138u,0x4d2c6dfcu,0x53380d13u,0x650a7354u,0x766a0abbu,0x81c2c92eu,0x92722c85u,
0xa2bfe8a1u,0xa81a664bu,0xc24b8b70u,0xc76c51a3u,0xd192e819u,0xd6990624u,0xf40e3585u,0x106aa070u,
0x19a4c116u,0x1e376c08u,0x2748774cu,0x34b0bcb5u,0x391c0cb3u,0x4ed8aa4au,0x5b9cca4fu,0x682e6ff3u,
0x748f82eeu,0x78a5636fu,0x84c87814u,0x8cc70208u,0x90befffau,0xa4506cebu,0xbef9a3f7u,0xc67178f2u};
static uint32_t rol32(uint32_t x,int n){return (x<<n)|(x>>(32-n));}
static uint32_t rotr32(uint32_t x,int n){return (x>>n)|(x<<(32-n));}
static void sha256(const uint8_t*msg,size_t len,uint8_t out[32]){
  uint32_t h[8]={0x6a09e667u,0xbb67ae85u,0x3c6ef372u,0xa54ff53au,0x510e527fu,0x9b05688cu,0x1f83d9abu,0x5be0cd19u};
  uint8_t buf[128]; size_t nb=(len+9+63)/64;
  memcpy(buf,msg,len); buf[len]=0x80; memset(buf+len+1,0,nb*64-len-1);
  uint64_t bits=(uint64_t)len*8; for(int i=0;i<8;i++) buf[nb*64-1-i]=(uint8_t)(bits>>(8*i));
  for(size_t b=0;b<nb;b++){
    uint32_t w[64];
    for(int i=0;i<16;i++) w[i]=((uint32_t)buf[b*64+i*4]<<24)|((uint32_t)buf[b*64+i*4+1]<<16)|((uint32_t)buf[b*64+i*4+2]<<8)|buf[b*64+i*4+3];
    for(int i=16;i<64;i++){uint32_t s0=rotr32(w[i-15],7)^rotr32(w[i-15],18)^(w[i-15]>>3);
      uint32_t s1=rotr32(w[i-2],17)^rotr32(w[i-2],19)^(w[i-2]>>10); w[i]=w[i-16]+s0+w[i-7]+s1;}
    uint32_t a=h[0],bb=h[1],c=h[2],d=h[3],e=h[4],f=h[5],g=h[6],hh=h[7];
    for(int i=0;i<64;i++){
      uint32_t S1=rotr32(e,6)^rotr32(e,11)^rotr32(e,25);
      uint32_t ch=(e&f)^((~e)&g);
      uint32_t t1=hh+S1+ch+SHA256K[i]+w[i];
      uint32_t S0=rotr32(a,2)^rotr32(a,13)^rotr32(a,22);
      uint32_t maj=(a&bb)^(a&c)^(bb&c);
      uint32_t t2=S0+maj;
      hh=g;g=f;f=e;e=d+t1;d=c;c=bb;bb=a;a=t1+t2;}
    h[0]+=a;h[1]+=bb;h[2]+=c;h[3]+=d;h[4]+=e;h[5]+=f;h[6]+=g;h[7]+=hh;
  }
  for(int i=0;i<8;i++){out[i*4]=(uint8_t)(h[i]>>24);out[i*4+1]=(uint8_t)(h[i]>>16);out[i*4+2]=(uint8_t)(h[i]>>8);out[i*4+3]=(uint8_t)h[i];}
}
static const int RMD_R[80]={
0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,
7,4,13,1,10,6,15,3,12,0,9,5,2,14,11,8,
3,10,14,4,9,15,8,1,2,7,0,6,13,11,5,12,
1,9,11,10,0,8,12,4,13,3,7,15,14,5,6,2,
4,0,5,9,7,12,2,10,14,1,3,8,11,6,15,13};
static const int RMD_RR[80]={
5,14,7,0,9,2,11,4,13,6,15,8,1,10,3,12,
6,11,3,7,0,13,5,10,14,15,8,12,4,9,1,2,
15,5,1,3,7,14,6,9,11,8,12,2,10,0,4,13,
8,6,4,1,3,11,15,0,5,12,2,13,9,7,14,3,
12,15,10,4,1,5,8,7,6,2,13,14,0,3,9,11};
static const int RMD_S[80]={
11,14,15,12,5,8,7,9,11,13,14,15,6,7,9,8,
7,6,8,13,11,9,7,15,7,12,15,9,11,7,13,12,
11,13,6,7,14,9,13,15,14,8,13,6,5,12,7,5,
11,12,14,15,14,15,9,8,9,14,5,6,8,6,5,12,
9,15,5,11,6,8,13,12,5,12,13,14,11,8,5,6};
static const int RMD_SR[80]={
8,9,9,11,13,15,15,5,7,7,8,11,14,14,12,6,
9,13,15,7,12,8,9,11,7,7,12,7,6,15,13,11,
9,7,15,11,8,6,6,14,12,13,5,14,13,13,7,5,
15,5,8,11,14,14,6,14,6,9,12,9,12,5,15,14,
8,6,5,12,9,12,5,14,6,8,13,6,5,15,13,11,11};
static uint32_t rmdf(int j,uint32_t x,uint32_t y,uint32_t z){
  if(j<16) return x^y^z; if(j<32) return (x&y)|((~x)&z); if(j<48) return (x|(~y))^z;
  if(j<64) return (x&z)|(y&(~z)); return x^(y|(~z));}
static void ripemd160(const uint8_t*msg,size_t len,uint8_t out[20]){
  uint32_t h[5]={0x67452301u,0xefcdab89u,0x98badcfeu,0x10325476u,0xc3d2e1f0u};
  uint8_t buf[128]; size_t nb=(len+9+63)/64;
  memcpy(buf,msg,len); buf[len]=0x80; memset(buf+len+1,0,nb*64-len-1);
  uint64_t bits=(uint64_t)len*8; for(int i=0;i<8;i++) buf[nb*64-8+i]=(uint8_t)(bits>>(8*i));
  for(size_t b=0;b<nb;b++){
    uint32_t w[16];
    for(int i=0;i<16;i++) w[i]=(uint32_t)buf[b*64+i*4]|((uint32_t)buf[b*64+i*4+1]<<8)|((uint32_t)buf[b*64+i*4+2]<<16)|((uint32_t)buf[b*64+i*4+3]<<24);
    uint32_t a=h[0],bb=h[1],c=h[2],d=h[3],e=h[4],A=a,B=bb,C=c,D=d,E=e;
    for(int j=0;j<80;j++){uint32_t t=rol32(a+rmdf(j,bb,c,d)+w[RMD_R[j]]+(uint32_t)(j<16?0u:j<32?0x5a827999u:j<48?0x6ed9eba1u:j<64?0x8f1bbcdcu:0xa953fd4eu),RMD_S[j])+e;
      a=e;e=d;d=rol32(c,10);c=bb;bb=t;}
    for(int j=0;j<80;j++){uint32_t t=rol32(A+rmdf(79-j,B,C,D)+w[RMD_RR[j]]+(uint32_t)(j<16?0x50a28be6u:j<32?0x5c4dd124u:j<48?0x6d703ef3u:j<64?0x7a6d76e9u:0u),RMD_SR[j])+E;
      A=E;E=D;D=rol32(C,10);C=B;B=t;}
    uint32_t tt=h[1]+C+D; h[1]=h[2]+D+E; h[2]=h[3]+E+A; h[3]=h[4]+A+B; h[4]=h[0]+B+C; h[0]=tt;
  }
  for(int i=0;i<5;i++){out[i*4]=(uint8_t)h[i];out[i*4+1]=(uint8_t)(h[i]>>8);out[i*4+2]=(uint8_t)(h[i]>>16);out[i*4+3]=(uint8_t)(h[i]>>24);}
}
extern unsigned char *SHA256(const unsigned char *d, size_t n, unsigned char *md);
extern unsigned char *RIPEMD160(const unsigned char *d, size_t n, unsigned char *md);
static void hash160(const uint8_t*msg,size_t len,uint8_t out[20]){uint8_t s[32];
  SHA256(msg,len,s); RIPEMD160(s,32,out);
#if defined(USE_MYHASH)
  sha256(msg,len,s); ripemd160(s,32,out);
#endif
}

int main(int argc,char**argv){
  static unsigned char TGT[64][20]; int nt=0; static int HMODE=0; /* 0=keccak 1=hash160压缩 2=hash160非压缩 3=两者 */ long long step=20000000;
  unsigned long long A0=0,B0=0,Bend0=10; int testmode=0;
  if(argc>1 && !strcmp(argv[1],"shatest")){
    uint8_t o1[32],o2[20],o3[20],o4[32];
    sha256((const uint8_t*)"abc",3,o1); printf("sha256(abc)="); for(int i=0;i<32;i++)printf("%02x",o1[i]); printf("\n");
    ripemd160((const uint8_t*)"abc",3,o2); printf("rmd160(abc)="); for(int i=0;i<20;i++)printf("%02x",o2[i]); printf("\n");
    ripemd160(o1,32,o4); printf("h160(abc)="); for(int i=0;i<20;i++)printf("%02x",o4[i]); printf("\n");
    sha256((const uint8_t*)"",0,o1); printf("sha256(empty)="); for(int i=0;i<32;i++)printf("%02x",o1[i]); printf("\n");
    (void)o3; return 0; }
  if(argc>1 && !strcmp(argv[1],"gtest")){
    static const uint64_t GXv[4]={0x59F2815B16F81798ULL,0x029BFCDB2DCE28D9ULL,0x55A06295CE870B07ULL,0x79BE667EF9DCBBACULL};
    static const uint64_t GYv[4]={0x9C47D08FFB10D4B8ULL,0xFD17B448A6855419ULL,0x5DA4FBFC0E1108A8ULL,0x483ADA7726A3C465ULL};
    jp G,P,R2; memcpy(P.X.v,GXv,32); memcpy(P.Y.v,GYv,32); fset(&P.Z,1);
    G=P; jdbl(&R2,&P.X,&P.Y,&P.Z,0);
    printf("dbl: Z="); for(int j=3;j>=0;j--)printf("%016llx",(unsigned long long)R2.Z.v[j]);
    { fe z2,z3,ax,ay,zi; finv(&zi,&R2.Z); fsqr(&z2,&zi); fmul(&z3,&z2,&zi); fmul(&ax,&R2.X,&z2); fmul(&ay,&R2.Y,&z3);
      printf(" x="); for(int j=3;j>=0;j--)printf("%016llx",(unsigned long long)ax.v[j]);
      printf(" y="); for(int j=3;j>=0;j--)printf("%016llx",(unsigned long long)ay.v[j]);
      jp T; jadd(&T,&R2,&G);
      finv(&zi,&T.Z); fsqr(&z2,&zi); fmul(&z3,&z2,&zi); fmul(&ax,&T.X,&z2); fmul(&ay,&T.Y,&z3);
      printf("\nadd(2G,G): x="); for(int j=3;j>=0;j--)printf("%016llx",(unsigned long long)ax.v[j]);
      printf(" y="); for(int j=3;j>=0;j--)printf("%016llx",(unsigned long long)ay.v[j]); printf("\n"); }
    return 0; }
  if(argc>1 && !strcmp(argv[1],"ktest")){
    uint8_t buf[64]; uint8_t h[32];
    memset(buf,0,64); kecc64(buf,h); printf("keccak(64*00)="); for(int i=0;i<32;i++)printf("%02x",h[i]); printf("\n");
    for(int i=0;i<64;i++) buf[i]=(uint8_t)i; kecc64(buf,h); printf("keccak(00..3f)="); for(int i=0;i<32;i++)printf("%02x",h[i]); printf("\n");
    return 0; }
  if(argc>1 && !strcmp(argv[1],"ftest2")){
    fe a,b,r; fset(&a,3); fset(&b,5); fmul(&r,&a,&b); printf("3*5=%llu\n",(unsigned long long)r.v[0]);
    fset(&a,0xFFFFFFFFFFFFFFFFULL); fset(&b,0xFFFFFFFFFFFFFFFFULL); fmul(&r,&a,&b);
    printf("(2^64-1)^2="); for(int j=3;j>=0;j--)printf("%016llx",(unsigned long long)r.v[j]); printf("\n");
    fset(&a,1); fset(&b,1); fmul(&r,&a,&b); printf("1*1=%llu\n",(unsigned long long)r.v[0]);
    { static const uint64_t GXv[4]={0x59F2815B16F81798ULL,0x029BFCDB2DCE28D9ULL,0x55A06295CE870B07ULL,0x79BE667EF9DCBBACULL};
      fe gg,oo,rr; memcpy(gg.v,GXv,32); fset(&oo,1); fmul(&rr,&gg,&oo);
      printf("G*1="); for(int j=3;j>=0;j--)printf("%016llx",(unsigned long long)rr.v[j]); printf("\n");
      fe inv; finv(&inv,&gg); fmul(&rr,&gg,&inv);
      printf("G*inv(G)="); for(int j=3;j>=0;j--)printf("%016llx",(unsigned long long)rr.v[j]); printf("\n"); }
    { fe two,inv2,p2; fset(&two,2); finv(&inv2,&two); fmul(&p2,&two,&inv2);
      printf("inv(2)="); for(int j=3;j>=0;j--)printf("%016llx",(unsigned long long)inv2.v[j]); printf("\n2*inv2=");
      for(int j=3;j>=0;j--)printf("%016llx",(unsigned long long)p2.v[j]); printf("\n"); }
    return 0; }
  if(argc>1 && !strcmp(argv[1],"ftest")){
    static const uint64_t GXv[4]={0x59F2815B16F81798ULL,0x029BFCDB2DCE28D9ULL,0x55A06295CE870B07ULL,0x79BE667EF9DCBBACULL};
    fe x,one,r,invp; fe g; memcpy(g.v,GXv,32); fset(&one,1);
    printf("g    ="); for(int j=3;j>=0;j--)printf("%016llx",(unsigned long long)g.v[j]); printf("\n");
    fmul(&r,&g,&one); printf("x*1 ="); for(int j=3;j>=0;j--)printf("%016llx",(unsigned long long)r.v[j]); printf("\n");
    fmul(&r,&g,&g); finv(&invp,&g); fmul(&r,&r,&invp); printf("x^2/x ="); for(int j=3;j>=0;j--)printf("%016llx",(unsigned long long)r.v[j]); printf("\n");
    fset(&x,12345); finv(&invp,&x); fmul(&r,&x,&invp); printf("12345*inv="); for(int j=3;j>=0;j--)printf("%016llx",(unsigned long long)r.v[j]); printf("\n");
    return 0; }
  if(argc>1 && !strcmp(argv[1],"test")){ testmode=1; Bend0=argc>2?(unsigned long long)atoll(argv[2]):10; }
  else { if(argc<4){fprintf(stderr,"用法: %s START END targets.txt [STEP] | %s test k...\n",argv[0],argv[0]);return 2;}
    A0=strtoull(argv[1],0,10); B0=strtoull(argv[2],0,10);
    FILE*tf=fopen(argv[3],"r"); if(!tf){fprintf(stderr,"打不开 %s\n",argv[3]);return 2;}
    char line[128];
    while(nt<64 && fgets(line,sizeof(line),tf)){ int v[20],ok=1;
      for(int i=0;i<20;i++) if(sscanf(line+3*i,"%2x",&v[i])!=1){ok=0;break;}
      if(ok){for(int i=0;i<20;i++)TGT[nt][i]=(unsigned char)v[i]; nt++;} }
    fclose(tf); if(!nt){fprintf(stderr,"没有目标\n");return 2;}
    if(argc>4) step=atoll(argv[4]);
  }
    static const uint64_t GXv[4]={0x59F2815B16F81798ULL,0x029BFCDB2DCE28D9ULL,0x55A06295CE870B07ULL,0x79BE667EF9DCBBACULL};
  static const uint64_t GYv[4]={0x9C47D08FFB10D4B8ULL,0xFD17B448A6855419ULL,0x5DA4FBFC0E1108A8ULL,0x483ADA7726A3C465ULL};
  jp base;
  (void)GXv;(void)GYv;
  memcpy(base.X.v,GXv,32); memcpy(base.Y.v,GYv,32); fset(&base.Z,1);
  { const char*m=getenv("MODE"); if(!m||!*m)m="keccak";
    HMODE = !strcmp(m,"keccak")?0 : !strcmp(m,"h160c")?1 : !strcmp(m,"h160u")?2 : !strcmp(m,"h160b")?3 : 0;
    if(!testmode) fprintf(stderr,"MODE=%s targets=%d\n",m,nt); }
  unsigned long long start = testmode ? 1 : A0;
  unsigned long long Bend_ = testmode ? Bend0 : B0;
  jp cur; /* start*G */
  { jp acc; fset(&acc.X,0);fset(&acc.Y,0);fset(&acc.Z,0); jp b=base; unsigned long long kk=start;
    while(kk){ if(kk&1) jadd(&acc,&acc,&b); jadd(&b,&b,&b); kk>>=1; } cur=acc; }
  long long CH=1<<14; if(getenv("CH1")) CH=1;
  fe *Xs=malloc(sizeof(fe)*CH),*Ys=malloc(sizeof(fe)*CH),*Zs=malloc(sizeof(fe)*CH),*pf=malloc(sizeof(fe)*CH);
  time_t t0=time(NULL); unsigned long long nhit=0;
  unsigned long long Bend = Bend_;
  (void)Bend_;
  for(unsigned long long k=start; k<=(testmode?start:Bend); ){
    long long n=0;
    while(n<CH && (k+n)<=Bend){ fcp(&Xs[n],&cur.X); fcp(&Ys[n],&cur.Y); fcp(&Zs[n],&cur.Z); n++; jadd(&cur,&cur,&base); }
    fcp(&pf[0],&Zs[0]);
    for(long long i=1;i<n;i++) fmul(&pf[i],&pf[i-1],&Zs[i]);
    fe inv; finv(&inv,&pf[n-1]);
    for(long long i=n-1;i>=1;i--){ fe zi; fmul(&zi,&inv,&pf[i-1]); fmul(&inv,&inv,&Zs[i]); fcp(&Zs[i],&zi); }
    fcp(&Zs[0],&inv);
    for(long long i=0;i<n;i++){
      fe z2,z3,ax,ay; fsqr(&z2,&Zs[i]); fmul(&z3,&z2,&Zs[i]); fmul(&ax,&Xs[i],&z2); fmul(&ay,&Ys[i],&z3);
      uint8_t buf[64]; memset(buf,0,64);
      for(int j=0;j<4;j++) for(int b=0;b<8;b++){
          buf[(3-j)*8+b]=(uint8_t)(ax.v[j]>>(8*(7-b)));
          buf[32+(3-j)*8+b]=(uint8_t)(ay.v[j]>>(8*(7-b))); }
      uint8_t h[32]; uint8_t hu[20], hu2[20]; 
      if(HMODE==0){ kecc64(buf,h); }
      else {
        if(HMODE==1||HMODE==3){ uint8_t pb[33]; pb[0]=(ay.v[0]&1)?0x03:0x02; memcpy(pb+1,buf,32); hash160(pb,33,hu); }
        if(HMODE==2||HMODE==3){ uint8_t pu[65]; pu[0]=0x04; memcpy(pu+1,buf,64); hash160(pu,65,hu2); }
      }
      if(testmode){ printf("k=%llu X=", k+(unsigned long long)i);
          for(int j=3;j>=0;j--) printf("%016llx",(unsigned long long)Xs[i].v[j]);
          printf(" Y="); for(int j=3;j>=0;j--) printf("%016llx",(unsigned long long)Ys[i].v[j]);
          printf(" Z="); for(int j=3;j>=0;j--) printf("%016llx",(unsigned long long)Zs[i].v[j]);
          printf(" x="); for(int j=3;j>=0;j--) printf("%016llx",(unsigned long long)ax.v[j]);
          printf(" y="); for(int j=3;j>=0;j--) printf("%016llx",(unsigned long long)ay.v[j]);
          if(HMODE==0){ printf(" addr20="); for(int z=12;z<32;z++) printf("%02x",h[z]); }
          { uint8_t pb[33]; pb[0]=(ay.v[0]&1)?0x03:0x02; memcpy(pb+1,buf,32); uint8_t t1[20]; hash160(pb,33,t1);
            printf(" h160c="); for(int z=0;z<20;z++) printf("%02x",t1[z]);
            uint8_t pu[65]; pu[0]=0x04; memcpy(pu+1,buf,64); uint8_t t2[20]; hash160(pu,65,t2);
            printf(" h160u="); for(int z=0;z<20;z++) printf("%02x",t2[z]); }
          printf("\n"); }
      else if(HMODE==0){ for(int t=0;t<nt;t++){ if(!memcmp(h+12,TGT[t],20)){
          printf("HIT %llu keccak ", k+(unsigned long long)i); for(int z=12;z<32;z++) printf("%02x",h[z]); printf("\n"); nhit++; } } }
      else {
        for(int t=0;t<nt;t++){
          if((HMODE==1||HMODE==3) && !memcmp(hu,TGT[t],20)){ printf("HIT %llu comp ", k+(unsigned long long)i); for(int z=0;z<20;z++) printf("%02x",hu[z]); printf("\n"); nhit++; }
          if((HMODE==2||HMODE==3) && !memcmp(hu2,TGT[t],20)){ printf("HIT %llu uncomp ", k+(unsigned long long)i); for(int z=0;z<20;z++) printf("%02x",hu2[z]); printf("\n"); nhit++; }
        }
      }
    }
    if(!testmode){ k+=n; if((k-start)%step<n) fprintf(stderr,"  %llu/%llu %.0fs %.0f k/s hits=%llu\n",k,Bend,(double)(time(NULL)-t0),(k-start)/(double)(time(NULL)-t0+1),nhit); }
    else break;
  }
  if(!testmode) printf("DONE %llu..%llu %.0fs %.0f keys/s hits=%llu\n",A0,B0,(double)(time(NULL)-t0),(B0>A0?(B0-A0):(1))/(double)(time(NULL)-t0+1),nhit);
  return 0;
}
