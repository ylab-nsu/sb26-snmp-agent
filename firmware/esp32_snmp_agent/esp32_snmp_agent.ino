#include <WiFi.h>
#include <WiFiUdp.h>
#include <OneWire.h>
#include <DallasTemperature.h>
#include <Wire.h>
#include <INA3221.h>

#include "snmp_mib.h"
#include "snmp_pdu.h"

const char* WIFI_SSID = "TP-Link_A472";
const char* WIFI_PASS = "64456355";

#define ONE_WIRE_PIN 4
OneWire           oneWire(ONE_WIRE_PIN);
DallasTemperature dsSensors(&oneWire);

bool          dsInProgress = false;
unsigned long dsConvStart  = 0;
unsigned long dsLastReq    = 0;
const unsigned long DS_CONV_MS = 750;
const unsigned long DS_POLL_MS = 2000;

INA3221       ina3221(INA3221_ADDR41_VCC);
unsigned long inaLastRead   = 0;
const unsigned long INA_POLL_MS = 500;

int32_t  tempCentiDeg  = 0;
int32_t  voltageMv[3]  = {0, 0, 0};
int32_t  currentMa[3]  = {0, 0, 0};
uint32_t sysUpTicks    = 0;

const char* sysDescr = "ESP32 telemetry agent (DS18B20 + INA3221)";
const char* sysName  = "esp32-telemetry-01";

#define LED_PIN 2
int32_t ledState = 0;

WiFiUDP udp;
MibTree mib;

uint8_t rxBuf[512];
uint8_t txBuf[512];

const char*    TRAP_HOST = "192.168.0.109";
const uint16_t TRAP_PORT = 162;

uint8_t  trapBuf[512];
int32_t  prevLedState  = -1;
bool     tempAlertSent = false;

const int32_t TEMP_ALERT_CDEG = 5000;

void sendTrap(const char* trapOidStr, const TrapVarBind* vbs = nullptr, int vbCount = 0) {
    int len = snmpBuildTrapV2c(trapOidStr, sysUpTicks, "public",
                                vbs, vbCount, trapBuf, sizeof(trapBuf));
    if (len < 0) { Serial.println("[TRAP] ошибка сборки PDU"); return; }
    udp.beginPacket(TRAP_HOST, TRAP_PORT);
    udp.write(trapBuf, len);
    udp.endPacket();
    Serial.printf("[TRAP] %s → %s:%d (%d байт)\n", trapOidStr, TRAP_HOST, TRAP_PORT, len);
}

void setupMib() {
    mib.addString   (".1.3.6.1.2.1.1.1.0",        &sysDescr);
    mib.addTimeTicks(".1.3.6.1.2.1.1.3.0",        &sysUpTicks);
    mib.addString   (".1.3.6.1.2.1.1.5.0",        &sysName);

    mib.addInteger  (".1.3.6.1.4.1.99999.1.1.0",  &tempCentiDeg);

    mib.addInteger  (".1.3.6.1.4.1.99999.1.2.1",  &voltageMv[0]);
    mib.addInteger  (".1.3.6.1.4.1.99999.1.2.2",  &currentMa[0]);

    mib.addInteger  (".1.3.6.1.4.1.99999.1.3.1",  &voltageMv[1]);
    mib.addInteger  (".1.3.6.1.4.1.99999.1.3.2",  &currentMa[1]);

    mib.addInteger  (".1.3.6.1.4.1.99999.1.4.1",  &voltageMv[2]);
    mib.addInteger  (".1.3.6.1.4.1.99999.1.4.2",  &currentMa[2]);

    mib.addInteger  (".1.3.6.1.4.1.99999.2.1.0",  &ledState, true);

    mib.sort();
}

void setup() {
    Serial.begin(115200);
    delay(500);
    Serial.println("\n=== SNMP-агент телеметрии (custom BER) ===");

    WiFi.begin(WIFI_SSID, WIFI_PASS);
    Serial.print("Подключаюсь к Wi-Fi");
    while (WiFi.status() != WL_CONNECTED) { delay(500); Serial.print("."); }
    Serial.println();
    Serial.print("IP: "); Serial.println(WiFi.localIP());

    pinMode(LED_PIN, OUTPUT);
    digitalWrite(LED_PIN, LOW);

    pinMode(ONE_WIRE_PIN, INPUT_PULLUP);
    dsSensors.begin();
    dsSensors.setWaitForConversion(false);
    Serial.printf("DS18B20: найдено %d устройств\n", dsSensors.getDeviceCount());

    Wire.begin(21, 22);
    ina3221.begin(&Wire);
    ina3221.reset();
    ina3221.setShuntRes(100, 100, 100);
    ina3221.setFilterRes(0, 0, 0);
    Serial.printf("INA3221 Manufacturer ID: 0x%04X (ожидается 0x5449)\n",
                  ina3221.getManufID());

    setupMib();
    udp.begin(161);
    Serial.println("SNMP-агент слушает UDP:161 (community: public / private)");

    sysUpTicks = 0;
    sendTrap(".1.3.6.1.6.3.1.1.5.1");
}

void updateTemperature() {
    unsigned long now = millis();
    if (!dsInProgress && (now - dsLastReq >= DS_POLL_MS)) {
        dsSensors.requestTemperatures();
        dsInProgress = true;
        dsConvStart  = now;
        dsLastReq    = now;
    }
    if (dsInProgress && (now - dsConvStart >= DS_CONV_MS)) {
        float t = dsSensors.getTempCByIndex(0);
        if (t != DEVICE_DISCONNECTED_C)
            tempCentiDeg = (int32_t)(t * 100.0f);
        dsInProgress = false;
    }
}

void updateCurrentSensors() {
    unsigned long now = millis();
    if (now - inaLastRead < INA_POLL_MS) return;
    inaLastRead = now;
    for (int ch = 0; ch < 3; ch++) {
        voltageMv[ch] = (int32_t)(ina3221.getVoltage((ina3221_ch_t)ch) * 1000.0f);
        currentMa[ch] = (int32_t)(ina3221.getCurrent((ina3221_ch_t)ch) * 1000.0f);
    }
}

void handleSnmp() {
    int pktLen = udp.parsePacket();
    if (pktLen <= 0) return;

    int rxLen = udp.read(rxBuf, sizeof(rxBuf));
    if (rxLen <= 0) return;

    SnmpMessage msg;
    if (!snmpParse(rxBuf, rxLen, &msg)) {
        Serial.println("[SNMP] parse error");
        return;
    }

    const char* pduName =
        msg.pduType == SNMP_PDU_GET     ? "GET" :
        msg.pduType == SNMP_PDU_GETNEXT ? "GETNEXT" : "SET";
    Serial.printf("[SNMP] %s id=%ld varbinds=%d community=%s\n",
                  pduName, (long)msg.requestId, msg.varBindCount, msg.community);

    int txLen = snmpProcess(&msg, &mib, "public", "private", txBuf, sizeof(txBuf));
    if (txLen > 0) {
        udp.beginPacket(udp.remoteIP(), udp.remotePort());
        udp.write(txBuf, txLen);
        udp.endPacket();
        Serial.printf("[SNMP] ответ %d байт → %s:%d\n",
                      txLen, udp.remoteIP().toString().c_str(), udp.remotePort());
    }
}

void loop() {
    sysUpTicks = millis() / 10;

    updateTemperature();
    updateCurrentSensors();
    handleSnmp();

    if (!tempAlertSent && tempCentiDeg > TEMP_ALERT_CDEG) {
        TrapVarBind tvb;
        tvb.oid    = MibTree::parseStr(".1.3.6.1.4.1.99999.1.1.0");
        tvb.valTag = BER_INTEGER;
        tvb.intVal = tempCentiDeg;
        sendTrap(".1.3.6.1.4.1.99999.0.1", &tvb, 1);
        tempAlertSent = true;
    } else if (tempCentiDeg <= TEMP_ALERT_CDEG) {
        tempAlertSent = false;
    }

    if (ledState != prevLedState) {
        TrapVarBind tvb;
        tvb.oid    = MibTree::parseStr(".1.3.6.1.4.1.99999.2.1.0");
        tvb.valTag = BER_INTEGER;
        tvb.intVal = ledState;
        sendTrap(".1.3.6.1.4.1.99999.0.2", &tvb, 1);
        prevLedState = ledState;
    }

    digitalWrite(LED_PIN, ledState ? HIGH : LOW);
}
