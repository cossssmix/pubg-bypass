# PUBG Flash emulator-analysis workspace

Актуальный результат: popup эмулятора в `com.tencent.igfit` 4.7.0 (21728) устранён и проверен на 150-секундном и продолжительном запусках.

- **Полный анализ, адреса, доказательства и подробный план динамических сигнатур:** [`FLASH_REVERSE.md`](FLASH_REVERSE.md)
- **Рабочий data-only spoof:** `flash_native_verdict_spoof.js`
- **Runner:** `run_frida16.py`
- **Доказательства:** `evidence/`
- **Материалы для следующего reversing этапа:** `reference/`

## Быстрый запуск

После перезапуска эмулятора поднять Frida 16.7.19:

```powershell
adb forward tcp:38117 tcp:38117
adb shell "su -c '/data/local/tmp/.dconfd16 -l 127.0.0.1:38117 >/data/local/tmp/dconfd16.log 2>&1 &'"
```

Запустить игру и через 15 секунд подключить spoof:

```powershell
adb shell am force-stop com.tencent.igfit
adb shell am start -n com.tencent.igfit/com.epicgames.ue4.SplashActivity
Start-Sleep -Seconds 15
$gamePid = (adb shell pidof com.tencent.igfit).Trim()
& ".venv-frida16\Scripts\python.exe" run_frida16.py flash_native_verdict_spoof.js --pid $gamePid
```

Ожидается `before.enabled=1`, затем `after.enabled=0`, `cachedDeviceType=-1` и `SCRIPT_LOADED`.

## Важно

Текущий spoof использует offsets конкретной Flash 21728 `libUE4.so` и проверяет expected prologue перед записью. Не применять его молча к другой сборке. Следующий этап — динамические сигнатуры и декодирование ADRP/LDR GOT по разделу 10 `FLASH_REVERSE.md`.

Не возвращать старые Java/Houdini/code-patch эксперименты: они не нужны рабочему обходу. Read-only tracer в `reference/` сохранён только как пример сигнатур.
