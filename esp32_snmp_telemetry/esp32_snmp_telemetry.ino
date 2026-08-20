// SNMP-агент телеметрии: отдаёт реальные показания DS18B20 (температура)
// и INA3221 (напряжение/ток по трём каналам) через стандартный протокол
// SNMPv2c поверх UDP.
//
// Архитектура: чтение датчиков и обработка SNMP-запросов идут независимо
// друг от друга в одном loop(). Датчики обновляют глобальные переменные
// по своим таймерам (температура — раз в ~2 сек, неблокирующе; ток/
// напряжение — раз в 500 мс). SNMP-обработчики хранят указатели на эти
// же переменные и всегда отдают то значение, что лежит там на момент
// запроса — без какой-либо явной синхронизации.

#include <WiFi.h>
#include <WiFiUdp.h>
#include <SNMP_Agent.h>
#include <OneWire.h>
#include <DallasTemperature.h>
#include <Wire.h>
#include <INA3221.h>

const char* WIFI_SSID = "TP-Link_A472";
const char* WIFI_PASS = "64456355";


// ---- DS18B20 ----
#define ONE_WIRE_PIN 4
OneWire oneWire(ONE_WIRE_PIN);
DallasTemperature dsSensors(&oneWire);

bool dsConversionInProgress = false;
unsigned long dsConversionStartedAt = 0;
unsigned long dsLastRequestAt = 0;
const unsigned long DS_CONVERSION_TIME_MS = 750;  
const unsigned long DS_POLL_INTERVAL_MS = 2000;  

INA3221 ina3221(INA3221_ADDR41_VCC);
unsigned long inaLastReadAt = 0;
const unsigned long INA_POLL_INTERVAL_MS = 500;

int tempCentiDegrees = 0;

int voltageMv[3] = {0, 0, 0};
int currentMa[3] = {0, 0, 0};

// ---- SNMP ----
WiFiUDP udp;
SNMPAgent snmp = SNMPAgent("public", "private");
std::string sysDescrValue = "ESP32 telemetry agent (DS18B20 + INA3221)";
std::string sysNameValue  = "esp32-telemetry-01";
uint32_t uptimeTicks = 0;

void setup() {
  Serial.begin(115200);
  delay(500);
  Serial.println();
  Serial.println("=== SNMP-агент телеметрии: реальные датчики ===");

  // --- Wi-Fi ---
  WiFi.begin(WIFI_SSID, WIFI_PASS);
  Serial.print("Подключаюсь к Wi-Fi");
  while (WiFi.status() != WL_CONNECTED) {
    delay(500);
    Serial.print(".");
  }
  Serial.println();
  Serial.print("IP адрес ESP32: ");
  Serial.println(WiFi.localIP());

  pinMode(ONE_WIRE_PIN, INPUT_PULLUP);
  dsSensors.begin();
  dsSensors.setWaitForConversion(false);  // не блокируем поток
  Serial.print("DS18B20: найдено устройств: ");
  Serial.println(dsSensors.getDeviceCount());

  Wire.begin(21, 22);  // SDA=21, SCL=22

  Serial.println("Сканирую I2C шину...");
  byte found = 0;
  for (byte addr = 1; addr < 127; addr++) {
    Wire.beginTransmission(addr);
    if (Wire.endTransmission() == 0) {
      Serial.print("  Найдено устройство на адресе 0x");
      if (addr < 16) Serial.print("0");
      Serial.println(addr, HEX);
      found++;
    }
  }
  if (found == 0) {
    Serial.println("  I2C ничего не нашёл — проблема в питании/проводке, не в адресе.");
  }

  ina3221.begin(&Wire);
  ina3221.reset();
  ina3221.setShuntRes(100, 100, 100);  
  ina3221.setFilterRes(0, 0, 0);      
  Serial.print("INA3221: Manufacturer ID (ожидается 0x5449): 0x");
  Serial.println(ina3221.getManufID(), HEX);

  // --- SNMP-агент ---
  snmp.setUDP(&udp);
  snmp.begin();

  snmp.addReadOnlyStaticStringHandler(".1.3.6.1.2.1.1.1.0", sysDescrValue);
  snmp.addReadOnlyStaticStringHandler(".1.3.6.1.2.1.1.5.0", sysNameValue);
  snmp.addTimestampHandler(".1.3.6.1.2.1.1.3.0", &uptimeTicks);

  // Собственная ветка с показаниями датчиков (приватная зона OID)
  // .1.1.0        — температура, сотые доли градуса
  // .1.2.1 / .1.2.2 — канал 1: напряжение (мВ) / ток (мА)
  // .1.3.1 / .1.3.2 — канал 2: напряжение (мВ) / ток (мА)
  // .1.4.1 / .1.4.2 — канал 3: напряжение (мВ) / ток (мА)
  snmp.addIntegerHandler(".1.3.6.1.4.1.99999.1.1.0", &tempCentiDegrees);

  snmp.addIntegerHandler(".1.3.6.1.4.1.99999.1.2.1", &voltageMv[0]);
  snmp.addIntegerHandler(".1.3.6.1.4.1.99999.1.2.2", &currentMa[0]);

  snmp.addIntegerHandler(".1.3.6.1.4.1.99999.1.3.1", &voltageMv[1]);
  snmp.addIntegerHandler(".1.3.6.1.4.1.99999.1.3.2", &currentMa[1]);

  snmp.addIntegerHandler(".1.3.6.1.4.1.99999.1.4.1", &voltageMv[2]);
  snmp.addIntegerHandler(".1.3.6.1.4.1.99999.1.4.2", &currentMa[2]);

  snmp.sortHandlers();

  Serial.println("SNMP-агент запущен, слушает UDP порт 161");
  Serial.println();
}

void updateTemperature() {
  unsigned long now = millis();

  if (!dsConversionInProgress && (now - dsLastRequestAt >= DS_POLL_INTERVAL_MS)) {
    dsSensors.requestTemperatures();  
    dsConversionInProgress = true;
    dsConversionStartedAt = now;
    dsLastRequestAt = now;
  }

  if (dsConversionInProgress && (now - dsConversionStartedAt >= DS_CONVERSION_TIME_MS)) {
    float tempC = dsSensors.getTempCByIndex(0);
    if (tempC != DEVICE_DISCONNECTED_C) {
      tempCentiDegrees = (int)(tempC * 100);
    }
    dsConversionInProgress = false;
  }
}

void updateCurrentSensors() {
  unsigned long now = millis();
  if (now - inaLastReadAt < INA_POLL_INTERVAL_MS) return;
  inaLastReadAt = now;

  for (int ch = 0; ch < 3; ch++) {
    ina3221_ch_t channel = (ina3221_ch_t)ch;
    float v = ina3221.getVoltage(channel);
    float i = ina3221.getCurrent(channel);
    voltageMv[ch] = (int)(v * 1000);
    currentMa[ch] = (int)(i * 1000);
  }
}

void loop() {
  snmp.loop();

  updateTemperature();
  updateCurrentSensors();

  static unsigned long lastTick = 0;
  if (millis() - lastTick >= 10) {
    lastTick = millis();
    uptimeTicks = millis() / 10;
  }
}
