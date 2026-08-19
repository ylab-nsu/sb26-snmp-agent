// Тест UDP-связи: ESP32 подключается к Wi-Fi, каждую секунду шлёт пакет
// на ноутбук и слушает ответ.
// ВАЖНО: ESP32 поддерживает только Wi-Fi 2.4 ГГц, диапазон 5 ГГц ему физически недоступен.

#include <WiFi.h>
#include <WiFiUdp.h>

const char* WIFI_SSID = "TP-Link_A472";
const char* WIFI_PASS = "64456355";
IPAddress LAPTOP_IP(192, 168, 0, 109);  
const int LAPTOP_PORT = 5005;           // порт, который будет слушать скрипт на ноутбуке
const int ESP32_LISTEN_PORT = 5006;     // порт, на котором ESP32 слушает ответы

WiFiUDP udp;
unsigned long lastSend = 0;

void setup() {
  Serial.begin(115200);
  delay(500);
  Serial.println();
  Serial.println("=== Тест UDP связи ===");

  WiFi.begin(WIFI_SSID, WIFI_PASS);
  Serial.print("Подключаюсь к Wi-Fi");
  while (WiFi.status() != WL_CONNECTED) {
    delay(500);
    Serial.print(".");
  }
  Serial.println();
  Serial.print("Подключено! IP адрес ESP32: ");
  Serial.println(WiFi.localIP());

  udp.begin(ESP32_LISTEN_PORT);
  Serial.print("Слушаю UDP на порту ");
  Serial.println(ESP32_LISTEN_PORT);
  Serial.println();
}

void loop() {
  if (millis() - lastSend > 1000) {
    lastSend = millis();
    String msg = "ping от ESP32, uptime=" + String(millis() / 1000) + "s";
    udp.beginPacket(LAPTOP_IP, LAPTOP_PORT);
    udp.print(msg);
    udp.endPacket();
    Serial.println("Отправлено: " + msg);
  }

  int packetSize = udp.parsePacket();
  if (packetSize) {
    char buf[256];
    int len = udp.read(buf, sizeof(buf) - 1);
    buf[len] = '\0';
    Serial.print("Получен ответ от ");
    Serial.print(udp.remoteIP());
    Serial.print(": ");
    Serial.println(buf);
  }
}
