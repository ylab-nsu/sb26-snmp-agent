#pragma once
#include "snmp_ber.h"

enum MibType { MIB_INTEGER, MIB_STRING, MIB_TIMETICKS };

struct MibEntry {
    Oid      oid;
    MibType  type;
    bool     writable;
    union {
        int32_t*     intPtr;
        uint32_t*    ticksPtr;
        const char** strPtr;
    };
};

#define MAX_MIB_ENTRIES 16

class MibTree {
public:
    MibEntry entries[MAX_MIB_ENTRIES];
    int      count = 0;

    static Oid parseStr(const char* s) {
        Oid oid; oid.len = 0;
        if (*s == '.') s++;
        while (*s && oid.len < MAX_OID_LEN) {
            uint32_t v = 0;
            while (*s >= '0' && *s <= '9') { v = v * 10 + (*s - '0'); s++; }
            oid.c[oid.len++] = v;
            if (*s == '.') s++;
        }
        return oid;
    }

    void addInteger(const char* oidStr, int32_t* ptr, bool writable = false) {
        if (count >= MAX_MIB_ENTRIES) return;
        entries[count] = { parseStr(oidStr), MIB_INTEGER, writable, {.intPtr = ptr} };
        count++;
    }

    void addString(const char* oidStr, const char** ptr) {
        if (count >= MAX_MIB_ENTRIES) return;
        entries[count].oid = parseStr(oidStr);
        entries[count].type = MIB_STRING;
        entries[count].writable = false;
        entries[count].strPtr = ptr;
        count++;
    }

    void addTimeTicks(const char* oidStr, uint32_t* ptr) {
        if (count >= MAX_MIB_ENTRIES) return;
        entries[count].oid = parseStr(oidStr);
        entries[count].type = MIB_TIMETICKS;
        entries[count].writable = false;
        entries[count].ticksPtr = ptr;
        count++;
    }

    void sort() {
        for (int i = 1; i < count; i++) {
            MibEntry key = entries[i];
            int j = i - 1;
            while (j >= 0 && entries[j].oid.compare(key.oid) > 0) {
                entries[j + 1] = entries[j];
                j--;
            }
            entries[j + 1] = key;
        }
    }

    int findExact(const Oid& oid) const {
        for (int i = 0; i < count; i++)
            if (entries[i].oid == oid) return i;
        return -1;
    }

    int findNext(const Oid& oid) const {
        for (int i = 0; i < count; i++)
            if (entries[i].oid.compare(oid) > 0) return i;
        return -1;
    }
};
