# orchestrator

Один запуск: определить модель очков и включить нужный путь. Вся техническая часть (для Goggles 3 — временный ADB-рут) спрятана.

## Файлы
- `duml.py` — протокол DUML (CRC из полиномов, кадры, план включения ADB). Порт из toolya core. Самопроверка: `python duml.py`.
- `goggles_usb.py` — USB-доступ через pyusb на DJI-форке libusb0 (без смены драйвера). `detect()` — только опрос модели; `enable()` — включение ADB (временный рут).

## Опрос модели (без изменений состояния)
```
python goggles_usb.py
```
2026-11-28 вживую: DJI Goggles 3, прошивка 01.00.1400, iface 4, рукопожатие OK.

## Требования
- pyusb 1.3.1.
- Windows: драйвер на управляющем интерфейсе очков (MI_04) может быть любым из четырёх: старый DJI (`libusb0_dji`), новый DJI (`libusb0_device`, Assistant с августа 2023), обычный libusb-win32 или WinUSB. Если драйвера нет, `winpnp.bind_winusb` привязывает встроенный WinUSB (нужны права администратора, один раз).

## Дальше
- ADB enable → platform-tools adb → сборка модов Eyepiece (aarch64) → `adb forward tcp:42420` → запуск `../eyepiece-pc`.
