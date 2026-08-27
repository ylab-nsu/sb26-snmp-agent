#pragma once
#include <stdint.h>
#include <string.h>

#define BER_INTEGER      0x02
#define BER_OCTET_STRING 0x04
#define BER_NULL         0x05
#define BER_OID          0x06
#define BER_SEQUENCE     0x30
#define BER_TIMETICKS    0x43

#define SNMP_PDU_GET       0xA0
#define SNMP_PDU_GETNEXT   0xA1
#define SNMP_PDU_RESPONSE  0xA2
#define SNMP_PDU_SET       0xA3
#define SNMP_PDU_TRAP_V2C  0xA7

#define SNMP_EXC_NO_SUCH_OBJECT   0x80
#define SNMP_EXC_NO_SUCH_INSTANCE 0x81
#define SNMP_EXC_END_OF_MIB_VIEW  0x82

#define MAX_OID_LEN 32

struct Oid {
    uint32_t c[MAX_OID_LEN];
    uint8_t  len;

    bool operator==(const Oid& o) const {
        if (len != o.len) return false;
        for (int i = 0; i < len; i++) if (c[i] != o.c[i]) return false;
        return true;
    }

    int compare(const Oid& o) const {
        int n = len < o.len ? len : o.len;
        for (int i = 0; i < n; i++) {
            if (c[i] < o.c[i]) return -1;
            if (c[i] > o.c[i]) return 1;
        }
        if (len < o.len) return -1;
        if (len > o.len) return 1;
        return 0;
    }
};

static inline int berWriteLen(uint8_t* b, int cap, uint16_t v) {
    if (v < 128)      { if (cap < 1) return -1; b[0] = (uint8_t)v; return 1; }
    else if (v < 256) { if (cap < 2) return -1; b[0] = 0x81; b[1] = (uint8_t)v; return 2; }
    else              { if (cap < 3) return -1; b[0] = 0x82; b[1] = v >> 8; b[2] = v & 0xFF; return 3; }
}

static inline int berReadLen(const uint8_t* b, int cap, uint16_t* v) {
    if (cap < 1) return -1;
    if (!(b[0] & 0x80))    { *v = b[0]; return 1; }
    if (b[0] == 0x81) { if (cap < 2) return -1; *v = b[1]; return 2; }
    if (b[0] == 0x82) { if (cap < 3) return -1; *v = ((uint16_t)b[1] << 8) | b[2]; return 3; }
    return -1;
}

static int berWriteInt(uint8_t* b, int cap, int32_t v) {
    uint8_t raw[4]; int n;
    if      (v >= -0x80     && v <= 0x7F)     { raw[0] = v & 0xFF; n = 1; }
    else if (v >= -0x8000   && v <= 0x7FFF)   { raw[0] = (v >> 8) & 0xFF; raw[1] = v & 0xFF; n = 2; }
    else if (v >= -0x800000 && v <= 0x7FFFFF) { raw[0] = (v >> 16) & 0xFF; raw[1] = (v >> 8) & 0xFF; raw[2] = v & 0xFF; n = 3; }
    else                                      { raw[0] = (v >> 24) & 0xFF; raw[1] = (v >> 16) & 0xFF; raw[2] = (v >> 8) & 0xFF; raw[3] = v & 0xFF; n = 4; }
    if (cap < 2 + n) return -1;
    b[0] = BER_INTEGER; b[1] = n;
    memcpy(b + 2, raw, n);
    return 2 + n;
}

static int berReadInt(const uint8_t* b, int cap, int32_t* v) {
    if (cap < 2 || b[0] != BER_INTEGER) return -1;
    uint16_t len; int lh = berReadLen(b + 1, cap - 1, &len);
    if (lh < 0 || 1 + lh + (int)len > cap) return -1;
    const uint8_t* p = b + 1 + lh;
    int32_t val = (p[0] & 0x80) ? -1 : 0;
    for (int i = 0; i < (int)len; i++) val = (val << 8) | p[i];
    *v = val;
    return 1 + lh + len;
}

static int berWriteStr(uint8_t* b, int cap, const char* s, int slen) {
    uint8_t lb[3]; int lh = berWriteLen(lb, sizeof(lb), (uint16_t)slen);
    if (lh < 0 || cap < 1 + lh + slen) return -1;
    b[0] = BER_OCTET_STRING;
    memcpy(b + 1, lb, lh);
    memcpy(b + 1 + lh, s, slen);
    return 1 + lh + slen;
}

static int berReadStr(const uint8_t* b, int cap, const uint8_t** s, uint16_t* slen) {
    if (cap < 2 || b[0] != BER_OCTET_STRING) return -1;
    int lh = berReadLen(b + 1, cap - 1, slen);
    if (lh < 0 || 1 + lh + (int)*slen > cap) return -1;
    *s = b + 1 + lh;
    return 1 + lh + *slen;
}

static int berWriteNull(uint8_t* b, int cap) {
    if (cap < 2) return -1;
    b[0] = BER_NULL; b[1] = 0;
    return 2;
}

static int berWriteOid(uint8_t* b, int cap, const Oid& oid) {
    if (oid.len < 2) return -1;
    uint8_t raw[64]; int rlen = 0;

    raw[rlen++] = (uint8_t)(oid.c[0] * 40 + oid.c[1]);

    for (int i = 2; i < oid.len; i++) {
        uint32_t v = oid.c[i];
        if      (v < 0x80)     { raw[rlen++] = (uint8_t)v; }
        else if (v < 0x4000)   { raw[rlen++] = 0x80 | (v >> 7); raw[rlen++] = v & 0x7F; }
        else if (v < 0x200000) { raw[rlen++] = 0x80 | (v >> 14); raw[rlen++] = 0x80 | ((v >> 7) & 0x7F); raw[rlen++] = v & 0x7F; }
        else                   { raw[rlen++] = 0x80 | (v >> 21); raw[rlen++] = 0x80 | ((v >> 14) & 0x7F); raw[rlen++] = 0x80 | ((v >> 7) & 0x7F); raw[rlen++] = v & 0x7F; }
        if (rlen >= 60) return -1;
    }

    uint8_t lb[3]; int lh = berWriteLen(lb, sizeof(lb), (uint16_t)rlen);
    if (lh < 0 || cap < 1 + lh + rlen) return -1;
    b[0] = BER_OID;
    memcpy(b + 1, lb, lh);
    memcpy(b + 1 + lh, raw, rlen);
    return 1 + lh + rlen;
}

static int berReadOid(const uint8_t* b, int cap, Oid* oid) {
    if (cap < 2 || b[0] != BER_OID) return -1;
    uint16_t len; int lh = berReadLen(b + 1, cap - 1, &len);
    if (lh < 0 || 1 + lh + (int)len > cap || len == 0) return -1;
    const uint8_t* p = b + 1 + lh;
    oid->len = 0;
    oid->c[oid->len++] = p[0] / 40;
    oid->c[oid->len++] = p[0] % 40;
    for (int i = 1; i < (int)len && oid->len < MAX_OID_LEN; ) {
        uint32_t val = 0; uint8_t byte;
        do { byte = p[i++]; val = (val << 7) | (byte & 0x7F); } while ((byte & 0x80) && i < (int)len);
        oid->c[oid->len++] = val;
    }
    return 1 + lh + len;
}

static int berWriteTimeTicks(uint8_t* b, int cap, uint32_t v) {
    uint8_t raw[5]; int n;
    if (v & 0x80000000)    { raw[0]=0; raw[1]=(v>>24)&0xFF; raw[2]=(v>>16)&0xFF; raw[3]=(v>>8)&0xFF; raw[4]=v&0xFF; n=5; }
    else if (v > 0xFFFFFF) { raw[0]=(v>>24)&0xFF; raw[1]=(v>>16)&0xFF; raw[2]=(v>>8)&0xFF; raw[3]=v&0xFF; n=4; }
    else if (v > 0xFFFF)   { raw[0]=(v>>16)&0xFF; raw[1]=(v>>8)&0xFF; raw[2]=v&0xFF; n=3; }
    else if (v > 0xFF)     { raw[0]=(v>>8)&0xFF; raw[1]=v&0xFF; n=2; }
    else                   { raw[0]=v&0xFF; n=1; }
    if (cap < 2 + n) return -1;
    b[0] = BER_TIMETICKS; b[1] = (uint8_t)n;
    memcpy(b + 2, raw, n);
    return 2 + n;
}
