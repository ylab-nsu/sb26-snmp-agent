#!/usr/bin/env python3
"""
Простой UDP-слушатель для теста связи с ESP32.
Принимает пакеты от ESP32 и отправляет ответ обратно.

Запуск: python3 udp_listener.py
Останов: Ctrl+C
"""

import socket

LISTEN_PORT = 5005      # должен совпадать с LAPTOP_PORT в скетче ESP32
ESP32_REPLY_PORT = 5006  # должен совпадать с ESP32_LISTEN_PORT в скетче ESP32

sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
sock.bind(("0.0.0.0", LISTEN_PORT))

print(f"Слушаю UDP на порту {LISTEN_PORT}... (Ctrl+C для остановки)")

try:
    while True:
        data, addr = sock.recvfrom(1024)
        print(f"Получено от {addr[0]}:{addr[1]}: {data.decode(errors='replace')}")

        reply = f"pong от ноутбука, получил: {data.decode(errors='replace')}"
        sock.sendto(reply.encode(), (addr[0], ESP32_REPLY_PORT))
        print(f"Отправлен ответ на {addr[0]}:{ESP32_REPLY_PORT}")

except KeyboardInterrupt:
    print("\nОстановлено.")
finally:
    sock.close()
