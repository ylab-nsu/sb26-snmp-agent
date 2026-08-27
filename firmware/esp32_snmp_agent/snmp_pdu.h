#pragma once
#include "snmp_ber.h"
#include "snmp_mib.h"
#include <string.h>

#define MAX_VARBINDS 16

struct SnmpVarBind {
    Oid     oid;
    uint8_t valType;
    int32_t intVal;
};

struct SnmpMessage {
    int32_t     version;
    char        community[32];
    int         communityLen;
    uint8_t     pduType;
    int32_t     requestId;
    SnmpVarBind varBinds[MAX_VARBINDS];
    int         varBindCount;
};

static int tlvSize(const uint8_t* b, int cap) {
    if (cap < 2) return -1;
    uint16_t len; int lh = berReadLen(b + 1, cap - 1, &len);
    if (lh < 0) return -1;
    int total = 1 + lh + len;
    return (total <= cap) ? total : -1;
}

static int parseContainer(const uint8_t* b, int cap, uint8_t tag,
                           const uint8_t** content, uint16_t* contentLen) {
    if (cap < 2 || b[0] != tag) return -1;
    int lh = berReadLen(b + 1, cap - 1, contentLen);
    if (lh < 0 || 1 + lh + (int)*contentLen > cap) return -1;
    *content = b + 1 + lh;
    return 1 + lh + *contentLen;
}

bool snmpParse(const uint8_t* buf, int len, SnmpMessage* msg) {
    const uint8_t* outer; uint16_t outerLen;
    if (parseContainer(buf, len, BER_SEQUENCE, &outer, &outerLen) < 0) return false;

    const uint8_t* p = outer; int rem = (int)outerLen;
    int n;

    n = berReadInt(p, rem, &msg->version);
    if (n < 0) return false;
    p += n; rem -= n;

    const uint8_t* comm; uint16_t commLen;
    n = berReadStr(p, rem, &comm, &commLen);
    if (n < 0) return false;
    if (commLen >= (uint16_t)sizeof(msg->community)) commLen = sizeof(msg->community) - 1;
    memcpy(msg->community, comm, commLen);
    msg->community[commLen] = '\0';
    msg->communityLen = (int)commLen;
    p += n; rem -= n;

    if (rem < 2) return false;
    msg->pduType = p[0];
    if (msg->pduType != SNMP_PDU_GET &&
        msg->pduType != SNMP_PDU_GETNEXT &&
        msg->pduType != SNMP_PDU_SET) return false;

    const uint8_t* pdu; uint16_t pduLen;
    if (parseContainer(p, rem, msg->pduType, &pdu, &pduLen) < 0) return false;
    p = pdu; rem = (int)pduLen;

    n = berReadInt(p, rem, &msg->requestId);
    if (n < 0) return false;
    p += n; rem -= n;

    int32_t dummy;
    n = berReadInt(p, rem, &dummy); if (n < 0) return false; p += n; rem -= n;
    n = berReadInt(p, rem, &dummy); if (n < 0) return false; p += n; rem -= n;

    const uint8_t* vbl; uint16_t vblLen;
    if (parseContainer(p, rem, BER_SEQUENCE, &vbl, &vblLen) < 0) return false;
    p = vbl; rem = (int)vblLen;

    msg->varBindCount = 0;
    while (rem > 0 && msg->varBindCount < MAX_VARBINDS) {
        const uint8_t* vb; uint16_t vbLen;
        n = parseContainer(p, rem, BER_SEQUENCE, &vb, &vbLen);
        if (n < 0) break;
        p += n; rem -= n;

        SnmpVarBind* bind = &msg->varBinds[msg->varBindCount];
        const uint8_t* vp = vb; int vrem = (int)vbLen;

        int on = berReadOid(vp, vrem, &bind->oid);
        if (on < 0) continue;
        vp += on; vrem -= on;

        bind->valType = (vrem > 0) ? vp[0] : BER_NULL;
        bind->intVal  = 0;
        if (bind->valType == BER_INTEGER)
            berReadInt(vp, vrem, &bind->intVal);

        msg->varBindCount++;
    }

    return msg->varBindCount > 0;
}

static int encodeMibValue(uint8_t* dst, int cap, const MibEntry& e) {
    switch (e.type) {
        case MIB_INTEGER:   return berWriteInt(dst, cap, *e.intPtr);
        case MIB_TIMETICKS: return berWriteTimeTicks(dst, cap, *e.ticksPtr);
        case MIB_STRING:    return berWriteStr(dst, cap, *e.strPtr, strlen(*e.strPtr));
        default:            return berWriteNull(dst, cap);
    }
}

static int encodeVarBind(uint8_t* dst, int cap,
                          const Oid& oid, const MibEntry* entry, uint8_t exceptionTag = 0) {
    uint8_t tmp[256]; int tlen = 0;

    int n = berWriteOid(tmp + tlen, (int)sizeof(tmp) - tlen, oid);
    if (n < 0) return -1; tlen += n;

    if (exceptionTag) {
        if (tlen + 2 > (int)sizeof(tmp)) return -1;
        tmp[tlen++] = exceptionTag;
        tmp[tlen++] = 0x00;
    } else if (entry) {
        n = encodeMibValue(tmp + tlen, (int)sizeof(tmp) - tlen, *entry);
        if (n < 0) return -1; tlen += n;
    } else {
        n = berWriteNull(tmp + tlen, (int)sizeof(tmp) - tlen);
        if (n < 0) return -1; tlen += n;
    }

    uint8_t lb[3]; int lh = berWriteLen(lb, sizeof(lb), (uint16_t)tlen);
    if (lh < 0 || cap < 1 + lh + tlen) return -1;
    dst[0] = BER_SEQUENCE;
    memcpy(dst + 1, lb, lh);
    memcpy(dst + 1 + lh, tmp, tlen);
    return 1 + lh + tlen;
}

static int wrapTlv(uint8_t* dst, int cap, uint8_t tag,
                   const uint8_t* content, int contentLen) {
    uint8_t lb[3]; int lh = berWriteLen(lb, sizeof(lb), (uint16_t)contentLen);
    if (lh < 0 || cap < 1 + lh + contentLen) return -1;
    dst[0] = tag;
    memcpy(dst + 1, lb, lh);
    memcpy(dst + 1 + lh, content, contentLen);
    return 1 + lh + contentLen;
}

int snmpProcess(const SnmpMessage* req, MibTree* mib,
                const char* roComm, const char* rwComm,
                uint8_t* outBuf, int outCap) {
    bool isSet = (req->pduType == SNMP_PDU_SET);

    if (isSet) {
        if (strcmp(req->community, rwComm) != 0) return -1;
    } else {
        if (strcmp(req->community, roComm) != 0 &&
            strcmp(req->community, rwComm) != 0) return -1;
    }

    int32_t errStatus = 0, errIndex = 0;
    if (isSet) {
        for (int i = 0; i < req->varBindCount && errStatus == 0; i++) {
            int idx = mib->findExact(req->varBinds[i].oid);
            if (idx < 0)                     { errStatus = 2; errIndex = i + 1; }
            else if (!mib->entries[idx].writable) { errStatus = 4; errIndex = i + 1; }
        }
        if (errStatus == 0) {
            for (int i = 0; i < req->varBindCount; i++) {
                int idx = mib->findExact(req->varBinds[i].oid);
                if (idx >= 0 && mib->entries[idx].type == MIB_INTEGER)
                    *mib->entries[idx].intPtr = req->varBinds[i].intVal;
            }
        }
    }

    uint8_t vbsBuf[400]; int vbsLen = 0;
    for (int i = 0; i < req->varBindCount; i++) {
        const Oid& reqOid = req->varBinds[i].oid;
        int n;

        if (req->pduType == SNMP_PDU_GETNEXT) {
            int idx = mib->findNext(reqOid);
            if (idx < 0)
                n = encodeVarBind(vbsBuf + vbsLen, sizeof(vbsBuf) - vbsLen,
                                  reqOid, nullptr, SNMP_EXC_END_OF_MIB_VIEW);
            else
                n = encodeVarBind(vbsBuf + vbsLen, sizeof(vbsBuf) - vbsLen,
                                  mib->entries[idx].oid, &mib->entries[idx]);
        } else {
            int idx = mib->findExact(reqOid);
            if (idx < 0)
                n = encodeVarBind(vbsBuf + vbsLen, sizeof(vbsBuf) - vbsLen,
                                  reqOid, nullptr, SNMP_EXC_NO_SUCH_OBJECT);
            else
                n = encodeVarBind(vbsBuf + vbsLen, sizeof(vbsBuf) - vbsLen,
                                  reqOid, &mib->entries[idx]);
        }

        if (n < 0) return -1;
        vbsLen += n;
    }

    uint8_t vblBuf[420]; int vblLen = 0;
    vblLen = wrapTlv(vblBuf, sizeof(vblBuf), BER_SEQUENCE, vbsBuf, vbsLen);
    if (vblLen < 0) return -1;

    uint8_t pduContent[450]; int pduContentLen = 0;
    {
        int n;
        n = berWriteInt(pduContent + pduContentLen, sizeof(pduContent) - pduContentLen, req->requestId);
        if (n < 0) return -1; pduContentLen += n;
        n = berWriteInt(pduContent + pduContentLen, sizeof(pduContent) - pduContentLen, errStatus);
        if (n < 0) return -1; pduContentLen += n;
        n = berWriteInt(pduContent + pduContentLen, sizeof(pduContent) - pduContentLen, errIndex);
        if (n < 0) return -1; pduContentLen += n;
        if (pduContentLen + vblLen > (int)sizeof(pduContent)) return -1;
        memcpy(pduContent + pduContentLen, vblBuf, vblLen);
        pduContentLen += vblLen;
    }

    uint8_t pduBuf[470]; int pduBufLen = 0;
    pduBufLen = wrapTlv(pduBuf, sizeof(pduBuf), SNMP_PDU_RESPONSE, pduContent, pduContentLen);
    if (pduBufLen < 0) return -1;

    uint8_t msgBody[490]; int msgBodyLen = 0;
    {
        int n;
        n = berWriteInt(msgBody + msgBodyLen, sizeof(msgBody) - msgBodyLen, req->version);
        if (n < 0) return -1; msgBodyLen += n;
        n = berWriteStr(msgBody + msgBodyLen, sizeof(msgBody) - msgBodyLen,
                        req->community, req->communityLen);
        if (n < 0) return -1; msgBodyLen += n;
        if (msgBodyLen + pduBufLen > (int)sizeof(msgBody)) return -1;
        memcpy(msgBody + msgBodyLen, pduBuf, pduBufLen);
        msgBodyLen += pduBufLen;
    }

    return wrapTlv(outBuf, outCap, BER_SEQUENCE, msgBody, msgBodyLen);
}

struct TrapVarBind {
    Oid      oid;
    uint8_t  valTag;
    int32_t  intVal;
    uint32_t ticksVal;
    Oid      oidVal;
};

static int encodeTrapVarBind(uint8_t* dst, int cap, const TrapVarBind& tvb) {
    uint8_t tmp[128]; int tlen = 0;
    int n = berWriteOid(tmp + tlen, (int)sizeof(tmp) - tlen, tvb.oid);
    if (n < 0) return -1; tlen += n;
    switch (tvb.valTag) {
        case BER_INTEGER:
            n = berWriteInt(tmp + tlen, (int)sizeof(tmp) - tlen, tvb.intVal);
            break;
        case BER_TIMETICKS:
            n = berWriteTimeTicks(tmp + tlen, (int)sizeof(tmp) - tlen, tvb.ticksVal);
            break;
        case BER_OID:
            n = berWriteOid(tmp + tlen, (int)sizeof(tmp) - tlen, tvb.oidVal);
            break;
        default:
            n = berWriteNull(tmp + tlen, (int)sizeof(tmp) - tlen);
            break;
    }
    if (n < 0) return -1; tlen += n;
    return wrapTlv(dst, cap, BER_SEQUENCE, tmp, tlen);
}

int snmpBuildTrapV2c(const char*        trapOidStr,
                     uint32_t           sysUpTime,
                     const char*        community,
                     const TrapVarBind* vbs,
                     int                vbCount,
                     uint8_t*           outBuf,
                     int                outCap) {
    uint8_t vbsBuf[400]; int vbsLen = 0;
    {
        TrapVarBind tvUptime;
        tvUptime.oid      = MibTree::parseStr(".1.3.6.1.2.1.1.3.0");
        tvUptime.valTag   = BER_TIMETICKS;
        tvUptime.ticksVal = sysUpTime;
        int n = encodeTrapVarBind(vbsBuf + vbsLen, sizeof(vbsBuf) - vbsLen, tvUptime);
        if (n < 0) return -1; vbsLen += n;

        TrapVarBind tvTrapOid;
        tvTrapOid.oid    = MibTree::parseStr(".1.3.6.1.6.3.1.1.4.1.0");
        tvTrapOid.valTag = BER_OID;
        tvTrapOid.oidVal = MibTree::parseStr(trapOidStr);
        n = encodeTrapVarBind(vbsBuf + vbsLen, sizeof(vbsBuf) - vbsLen, tvTrapOid);
        if (n < 0) return -1; vbsLen += n;

        for (int i = 0; i < vbCount; i++) {
            n = encodeTrapVarBind(vbsBuf + vbsLen, sizeof(vbsBuf) - vbsLen, vbs[i]);
            if (n < 0) return -1; vbsLen += n;
        }
    }

    uint8_t vblBuf[420]; int vblLen;
    vblLen = wrapTlv(vblBuf, sizeof(vblBuf), BER_SEQUENCE, vbsBuf, vbsLen);
    if (vblLen < 0) return -1;

    uint8_t pduContent[450]; int pduContentLen = 0;
    {
        int n;
        n = berWriteInt(pduContent + pduContentLen, sizeof(pduContent) - pduContentLen, 0);
        if (n < 0) return -1; pduContentLen += n;
        n = berWriteInt(pduContent + pduContentLen, sizeof(pduContent) - pduContentLen, 0);
        if (n < 0) return -1; pduContentLen += n;
        n = berWriteInt(pduContent + pduContentLen, sizeof(pduContent) - pduContentLen, 0);
        if (n < 0) return -1; pduContentLen += n;
        if (pduContentLen + vblLen > (int)sizeof(pduContent)) return -1;
        memcpy(pduContent + pduContentLen, vblBuf, vblLen);
        pduContentLen += vblLen;
    }

    uint8_t pduBuf[470]; int pduBufLen;
    pduBufLen = wrapTlv(pduBuf, sizeof(pduBuf), SNMP_PDU_TRAP_V2C, pduContent, pduContentLen);
    if (pduBufLen < 0) return -1;

    uint8_t msgBody[490]; int msgBodyLen = 0;
    {
        int n;
        n = berWriteInt(msgBody + msgBodyLen, sizeof(msgBody) - msgBodyLen, 1);
        if (n < 0) return -1; msgBodyLen += n;
        n = berWriteStr(msgBody + msgBodyLen, sizeof(msgBody) - msgBodyLen,
                        community, (int)strlen(community));
        if (n < 0) return -1; msgBodyLen += n;
        if (msgBodyLen + pduBufLen > (int)sizeof(msgBody)) return -1;
        memcpy(msgBody + msgBodyLen, pduBuf, pduBufLen);
        msgBodyLen += pduBufLen;
    }

    return wrapTlv(outBuf, outCap, BER_SEQUENCE, msgBody, msgBodyLen);
}
