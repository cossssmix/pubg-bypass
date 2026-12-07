# Flash `com.tencent.igfit` 4.7.0 (21728): emulator verdict и рабочий bypass

Дата анализа: 2026-12-05 — 2026-12-08.  
Статус: **решено и подтверждено runtime-тестами**. Следующий этап — заменить версионные offsets в spoof на динамические ARM64-сигнатуры; текущий рабочий вариант до завершения этого этапа не удалять и не ломать.

## 1. Итог

Русский UE4 popup:

> Обнаружено использование эмулятора. Будет произведена группировка с игроками также использующими эмулятор

устранён одной обоснованной data-only подменой в Flash `libUE4.so`:

- общий emulator detector: `libUE4.so + 0x07f52780`;
- GOT entry его enable-switch: `libUE4.so + 0x0f4b0358`;
- GOT содержит указатель на writable byte;
- запись `0` в этот byte направляет detector по штатному `return false`;
- не изменяются ARM64 instructions, Java, Houdini, `libanogs.so` или остальные AnoSDK commands.

Финальный скрипт: **`flash_native_verdict_spoof.js`**.

Доказательства:

- `evidence/native-data-verdict-150.png` — через 150+ секунд игровой экран без popup;
- `evidence/native-data-verdict-log.txt` — PID 4170, `SURVIVED 135 seconds` после attach на 15-й секунде, штатный detach без crash;
- `evidence/native-data-script-only-log.txt` — повторный продолжительный запуск PID 6994, 54 периодических состояния `enabled=0`, `cachedDeviceType=-1` (около 13,5 минут наблюдений), завершение `process-terminated crash=None`;
- пользователь отдельно подтвердил стабильную работу последнего запуска.

## 2. Идентификация и рабочая среда

### Текущий образец

- APK: `game-test-flash.apk`;
- package: `com.tencent.igfit`;
- versionName: `4.7.0`;
- versionCode: `21728`;
- launcher: `com.epicgames.ue4.SplashActivity`;
- APK SHA-256: `169f054c1c4bb0a6d16896f117b6c8ee65dc751eb4e2213e0783480b5ff387c3`;
- основной native payload: ARM64 `libUE4.so`.

Сохранённые библиотеки:

| Файл | SHA-256 |
|---|---|
| `reference/native/libUE4.so` | `1ADABB160F3EC8541EF4AC9529DD0F0E476B6385980596CA67E39756C4B7BECC` |
| `reference/native/libanogs.so` | `993F3AB17226E44D360B625B8DE2CC58CBDFB86CE62852B315F64A4BBE45C948` |
| `reference/native/libcubehawk.so` | `F845F96AED23EB060FD181B787E89B3ADFA4D27554530CC46CD65BE1E2A0809E` |

Все перечисленные ниже Flash offsets относятся именно к этому `libUE4.so`, а не к старому `com.tencent.ig` 21718.

### Устройство и Frida

- Тестовая среда: LDPlayer/Houdini, Android x86_64, ARM64 через native bridge.
- Использован только Frida **16.7.19**.
- Server в устройстве: `/data/local/tmp/.dconfd16`.
- Listen/forward: `127.0.0.1:38117`.
- Host Python environment: `.venv-frida16`.
- Runner: `run_frida16.py`.

После перезапуска эмулятора:

```powershell
adb forward tcp:38117 tcp:38117
adb shell "su -c '/data/local/tmp/.dconfd16 -l 127.0.0.1:38117 >/data/local/tmp/dconfd16.log 2>&1 &'"
```

Запуск рабочего spoof:

```powershell
adb shell am force-stop com.tencent.igfit
adb shell am start -n com.tencent.igfit/com.epicgames.ue4.SplashActivity
Start-Sleep -Seconds 15
$gamePid = (adb shell pidof com.tencent.igfit).Trim()
& ".venv-frida16\Scripts\python.exe" run_frida16.py flash_native_verdict_spoof.js --pid $gamePid
```

Ожидаемый начальный лог:

```text
before={"enabled":1,"cachedDeviceType":-1}
after={"enabled":0,"cachedDeviceType":-1}
SCRIPT_LOADED
```

## 3. Почему старые Java spoof не решали задачу

Baseline без изменений показывал popup примерно на 90-й секунде (`evidence/unmodified-warning-90.png`). Старый набор Java/Hawk hooks устанавливался успешно, но popup повторялся на 120-й секунде (`evidence/late-spoof-verdict-120.png`). Это доказало, что актуальный lobby verdict находится в другом пути.

Поздний attach на 15-й секунде стабилен. Ранний Frida spawn падал внутри Houdini; это отдельная проблема инъекции, **не доказанный Frida detector**. Полный bypass функции Houdini повреждал инициализацию и не используется.

## 4. Runtime recovery Flash `libUE4.so`

File-backed `.text` у выбранных candidates трансформирован и не даёт корректный ARM64 disassembly. После обычного запуска те же VA содержат валидный ARM64. Поэтому анализ выполнен по runtime dumps через r2:

```powershell
r2 -2 -n -q -a arm -b 64 -m 0x07f52780 -c "e scr.color=0; pd 160" reference\runtime\MainEmulatorDetector.bin
```

Особенности Houdini resolver:

- `Process.findModuleByName('libUE4.so')` возвращает `null`;
- mapping находится через `Process.enumerateRanges('r--')`, `range.file.path`, `range.file.offset === 0`;
- при загрузке может временно существовать x86 ELF mapping того же пути;
- необходимо проверять ELF magic `0x464c457f` и `e_machine == 0xb7` (AArch64);
- transient mapping может исчезнуть между enumerate и read: такие read errors нужно переживать и повторять resolver;
- runtime base в тестах был `0x400023600000`, но это **наблюдение, а не константа**;
- VA функции вычисляются как `base + offset`.

## 5. UE4 reflection wrappers и реальные функции

| UE4 name / string | Reflection thunk | Реальная функция |
|---|---:|---:|
| `IsEmulatorWhenInit` (`0x0419ae30`) | `0x07ebb2ac` | `0x07f8c124` |
| `GetEmulatorName` (`0x0422783a`) | `0x07ebb35c` | `0x07f8bdd0` |
| `IsEmulator` (`0x04371144`) | `0x07ebb57c`, `0x080fa7f4` | `0x07f8bdb8` |
| `BPGetIsAndroidSimulator` (`0x04224dd6`) | `0x079da34c` | `0x06acdb48` |

### `CoreIsEmulator`, `0x07f8bdb8`

Делает tail-call общего detector с `(NULL, 0)` и возвращает его boolean. Первые байты:

```text
e0031faa e1031faa 701aff17 400000b4 65c7fd17 c0035fd6
```

### `CoreGetEmulatorName`, `0x07f8bdd0`

Вызывает `0x07f52780(buffer, 100)`. Сразу после вызова `tbz w0,0,...`: при `false` output buffer не читается и формируется fallback-строка. Поэтому штатный `false` общего detector безопасен для этого consumer.

### `CoreIsEmulatorWhenInit`, `0x07f8c124`

- Читает signed global через GOT `0x0f4acbd0`.
- Если global != `-1`, возвращает `1` без общего detector.
- Если global == `-1`, вызывает `0x07f52780(buffer,100)`.
- При `false` общего detector возвращает `0`.

### `BPGetIsAndroidSimulator`, `0x06acdb48`

Это не простой alias detector:

```asm
adrp x8, cacheGotPage
ldr  x8, [x8, cacheGotOffset]
ldr  w8, [x8]
cmn  w8, 1
cset w0, ne
ret
```

То есть `BPGetIsAndroidSimulator()` возвращает `global != -1`. Во всех успешных тестах фактический global оставался `-1`; spoof не подменял этот cache и не скрывал его значение.

## 6. Общий detector `0x07f52780`

### 6.1 Общий enable-switch — используемый bypass

```asm
0x07f527a8  adrp x8, 0x0f4b0000
0x07f527ac  ldr  x8, [x8, 0x358]    ; GOT VA 0x0f4b0358
0x07f527b0  ldrb w8, [x8]
0x07f527b4  cbz  w8, 0x07f529a4     ; return 0
...
0x07f529a4  mov  w0, wzr
```

GOT entry после relocation содержит runtime pointer на writable global byte. В проверенном запуске:

```text
GOT entry address = base + 0x0f4b0358
switch pointer    = 0x400032ac170d
initial value     = 1
spoofed value     = 0
```

Script проверяет expected prologue detector, AArch64 ELF, writable mapping и read-back. Далее раз в 15 секунд проверяет switch/cache и при необходимости повторно обнуляет только switch.

### 6.2 Ветка `vendor.client.device.type`

Если helper `0x07dbfd40` возвращает `>=1000`:

- читается wide-string `vendor.client.device.type` (file VA `0x039a0c30`);
- выполняется case-insensitive сравнение с `1` (`0x04370f89`);
- при совпадении формируется emulator name и по `0x07f52a7c` возвращается `1`;
- при несовпадении возвращается `0`, AnoSDK на этой ветке не вызывается.

### 6.3 Ветка AnoSDK command 10

На другой ветке формируется request и выполняется:

```asm
0x07f529e0  mov  w0, 10
0x07f529e4  mov  x2, originalOutBuffer
0x07f529e8  mov  x3, originalOutSize
0x07f529f0  bl   0x0d9fe430          ; imported AnoSDKIoctlOld
0x07f529f4  cmp  w0, 1
0x07f529f8  cset w0, eq
```

Здесь boolean равен `AnoSDKIoctlOld(10, ...) == 1`. Импорт подтверждён `rabin2 -i`; `libanogs.so` export `AnoSDKIoctlOld` имеет VA `0x001da180`, size 2320. Тело control-flow обфусцировано, но подменять его не требуется: общий switch отключает обе ветки до request construction.

Важное следствие для будущих версий: patch только `bl AnoSDKIoctlOld` неполон, поскольку существует отдельная property-ветка.

## 7. Подтверждённый runtime-результат

Успешный тест:

1. Чистый запуск после `force-stop`.
2. Late attach на 15-й секунде, PID 4170.
3. До записи: `enabled=1`, `cachedDeviceType=-1`.
4. Записан один byte `enabled=0`; read-back успешен.
5. Восемь периодических проверок во время 135-секундного удержания session показали `enabled=0`, `cachedDeviceType=-1`.
6. Runner: `SURVIVED 135 seconds`, затем `DETACHED reason=application-requested crash=None`.
7. На 150+ секунде PID 4170 жив, screenshot без popup.
8. Повторный script-only запуск PID 6994 дал 54 стабильных состояния и завершился с `crash=None`; пользователь подтвердил, что всё работает.

Differential evidence: без spoof popup есть, Java-only spoof popup не устраняет, однобайтовый UE4 switch popup устраняет. Поэтому актуальный источник lobby verdict локализован и причинно подтверждён. Точный localization asset русского текста после успешного bypass не потребовался.

SHA-256 успешных доказательств:

- `flash_native_verdict_spoof.js`: `62ED11324613BC482A38BC855D8F595F3941CA81C527F3AC0631C8EE94E2CAC2`;
- `evidence/native-data-verdict-log.txt`: `93C8A20419057684DE8686D4D562C619887E858B1536C54C86066F63ACCAA24E`;
- `evidence/native-data-verdict-150.png`: `C0F37545BA5CB9409C1035DCF367757446A826F6258D600ECF90AB504191CD22`.

## 8. Отклонённые подходы

Эти варианты не использовать:

- расширять старый Java spoof как решение UE4 popup;
- глобально пропускать `libhoudini.so+0x3aa360`;
- считать `libanogs.so+0x443aac` emulator-проверкой — это ARM-context `dlopen`;
- делать `Memory.patchCode` ARM64 guest code под Houdini: signature находилась, но read-back не подтверждал patch; один такой тест завершился crash в Houdini;
- считать отсутствие строк `frida` доказательством отсутствия скрытой проверки или, наоборот, любой crash доказательством anti-Frida;
- повторно перебирать версии Frida: рабочая конфигурация уже зафиксирована на 16.7.19.

`frida_flash_emulator_trace.js` сохранён только как read-only signature reference в `reference/`; он не участвует в успешном spoof.

## 9. Остальные подтверждённые detector-пути

Они не управляют актуальным popup и не нужны финальному spoof, но классификация сохранена для полного контекста.

### Java/DEX

| Detector | Суть | Граница вывода |
|---|---|---|
| TGPA `DeviceUtil.isRunningOnEmulator` | `Build.*`: generic/sdk/goldfish/Genymotion/vbox | SDK/quality/telemetry, не lobby popup |
| TGPA `DeviceInfoUtil.isRunningOnEmulator` | те же Build checks + 15 hardware names + model/manufacturer/board | `mobile_type`/`mobiletype`, не lobby popup |
| IM SDK `FileLogger.isEmulator` | fingerprint/model/brand/device/product | влияет на upload logs вне Wi-Fi |
| CrashSight `e.r()` | 8 QEMU/VBox paths, 11 `/proc` keyword pairs, properties | формирует bitmasks/map |
| CrashSight `e.t()` | BlueStacks, GameLoop/TencentGameAssist, Genymotion, LDPlayer, MEmu, MuMu, Nox | возвращает имя семейства |
| Sentry `n0.f()` | стандартные Android emulator Build checks | сериализуется как `device_is_emulator` |
| GCloudVoice `CheckDeviceInfo` | Build checks, включая Tencent hex | voice SDK cache `bEmulate` |
| Google Ads/Consent/FIDO | generic/emulator/ranchu/robolectric/eng helpers | самостоятельные SDK helpers |
| `DevPacket.isEmulator(Context)` | всегда `false` | stub, не detector |

Полные старые DEX offsets удалены вместе с черновым отчётом как ненужные для native next stage; class/method semantics выше сохранены. Для будущего Java tracing использовать сигнатуры `class + method + descriptor`, а не DEX offsets.

### `libcubehawk.so`

- JNI `Java_com_tencent_hawk_bridge_HawkNative_checkEmulator`: `0x00056a48`;
- `Hawk::checkEmulator`: `0x0005f19c` → `isEmulator`;
- `isEmulator(vendor,renderer)`: `0x0005a4bc`;
- Java wrapper считает emulator только native result `>1`;
- GPU substring result codes 31–41: google, netease, intel, bluestacks, samsung, tencent, yiwangames; renderer intel/geforce/hd graphics/bluestacks;
- filesystem/property codes 10–21: qemu/androVM/microvirt/droid4x/windroye/nox/ttVM paths, `init.svc.vbox86-setup`, Tencent hardware-info path;
- это отдельный perf/device-class path. Его spoof не устранял UE4 popup.

### Anti-debug классификация

- `ptrace`/`prctl` в `libanogs.so`, `libanort.so`, `libCrashSight.so` относятся к process control/crash/thread dumping в разобранных call sites;
- `|emulator_name=` в `libanogs.so` — diagnostic string-building, само по себе не boolean verdict;
- сенсоры, батарея, ABI, SIM operator в разобранных Java helpers не связаны с emulator verdict;
- скрытые проверки невозможно исключить абсолютно, но они не требуются для подтверждённого устранения текущего popup.

## 10. Следующий этап: динамические сигнатуры вместо fixed offsets

### 10.1 Что должно остаться неизменным

- Менять только switch byte, не instructions.
- Не добавлять Java/Houdini/AnoSDK hooks.
- Сохранить late attach, AArch64 ELF filtering, transient retry, writable/read-back checks.
- При нуле или нескольких signature matches — отказаться от записи, а не выбирать первый попавшийся адрес.
- Не использовать текущие offsets как silent fallback для другой версии.

### 10.2 Primary anchor: вход общего detector

Первые 40 bytes не содержат PC-relative адресов и подходят как exact signature для текущего runtime кода:

```text
ff0304d1 fd7b0ba9 fa670ca9 f85f0da9 f6570ea9
f44f0fa9 fdc30291 56d03bd5 c81640f9 a8831ff8
```

Соответствующий prologue: stack frame, saved registers, TLS stack-canary setup. Найденный адрес обозначить `detector`.

После match обязательно проверить следующие instruction classes у `detector + 0x28`:

```text
+0x28  ADRP  X8, switchGotPage
+0x2c  LDR   X8, [X8, switchGotOffset]
+0x30  LDRB  W8, [X8]
+0x34  CBZ   W8, falsePath
```

Текущие raw bytes, только для проверки decoder:

```text
e8aa03d0 08ad41f9 08014039 880f0034
```

ADRP immediate и LDR offset в будущей версии должны декодироваться, а не входить в exact pattern.

### 10.3 Декодирование GOT без fixed offset

Для `ADRP`:

```text
immlo = (instruction >>> 29) & 3
immhi = (instruction >>> 5) & 0x7ffff
imm   = (immhi << 2) | immlo
если установлен sign bit 0x100000 — выполнить sign extension 21-bit
targetPage = (instructionAddress & ~0xfff) + imm * 0x1000
```

Для 64-bit `LDR Xt,[Xn,#imm]`:

```text
offset = ((instruction >>> 10) & 0xfff) * 8
```

Проверки:

- ADRP/LDR используют один и тот же ожидаемый register;
- LDR base register совпадает с ADRP destination;
- LDRB читает тот же register;
- вычисленный `gotAddress = targetPage + offset` readable;
- `switchAddress = gotAddress.readPointer()` находится в `rw-` mapping;
- начальное switch value допустимо (`0` или `1`);
- только после всех проверок разрешена запись `0`.

Для CBZ дополнительно декодировать signed `imm19 * 4` и проверить, что false path содержит эквивалент `mov w0,wzr` перед epilogue. Это защитит от ложного anchor с похожим prologue.

### 10.4 Независимый anchor cache

Текущий `BPGetIsAndroidSimulator` начинается с:

```text
e84e04f0 08e945f9 080140b9 1f050031 e0079f1a c0035fd6
```

Для сигнатуры нельзя жёстко фиксировать ADRP immediate и LDR offset. Проверить классы:

```asm
ADRP X8, ...
LDR  X8, [X8, ...]
LDR  W8, [X8]
CMN  W8, 1
CSET W0, NE
RET
```

Тем же decoder получить `cacheGotAddress`, затем `cacheAddress` и signed value. Cache только логировать; не обнулять. В текущей версии ожидаемое наблюдение `-1`.

### 10.5 Runtime scan под Houdini

1. Найти base mapping по `range.file.path.endsWith('/libUE4.so')`, `file.offset===0`, ELF AArch64.
2. Для scan использовать все подходящие file-backed ranges `libUE4.so`, включая range с кодом, а не предполагать, что весь ELF представлен одним `r--` range.
3. Все reads делать в `try/catch`: transient x86 mapping может исчезнуть.
4. Искать primary anchor только в ARM64 mapping/runtime bytes. Не сканировать transformed file-backed `.text` как будто это валидный код.
5. Требовать ровно один primary match; secondary anchors использовать для cross-validation.
6. Если code range не виден через `Memory.scan`, сделать bounded runtime read/dump по file-backed ranges и сканировать локально, сохраняя RVA относительно ELF base.
7. После обнаружения ещё раз прочитать anchor и decoded instructions непосредственно перед записью, чтобы исключить stale/unmapped race.

### 10.6 Валидация динамической версии

Для каждой новой сборки:

- записать APK/libUE4 hashes и найденные RVA;
- логировать detector address, decoded GOT address, switch/cache pointers и initial values;
- доказать uniqueness anchors;
- не менять cache;
- чистый запуск, attach на 15-й секунде, удержание минимум 135 секунд;
- screenshot не ранее 150-й секунды, живой PID, `crash=None`;
- отдельный продолжительный script-only запуск;
- при любой ambiguity/error оставить игру нетронутой и завершить script с понятным логом.

## 11. Состав очищенного workspace

```text
README.md                         — короткий вход и запуск
FLASH_REVERSE.md                  — весь актуальный анализ и next-stage ТЗ
flash_native_verdict_spoof.js     — единственный рабочий spoof
run_frida16.py                    — runner Frida 16
game-test-flash.apk               — исходный текущий образец
.venv-frida16/                    — Python Frida 16.7.19
tools/frida-server-16.7.19...     — резервный server для устройства
evidence/                         — baseline, старый failed Java proof, успешные proof/logs
reference/native/                 — три нужные библиотеки
reference/runtime/                — пять подтверждённых ARM64 runtime dumps
reference/disasm/                 — компактные r2 disassembly/imports/keywords
reference/aarch64_string_xrefs.py — static ARM64 helper
reference/frida_flash_emulator_trace.js — старый read-only signature reference
```
