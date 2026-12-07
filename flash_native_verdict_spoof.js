/*
 * Minimal data-only UE4 emulator-detector spoof for Flash 21728.
 * Late attach only. Does not touch Java, Houdini, executable code, or AnoSDK.
 *
 * libUE4.so+0x7f52780 starts with:
 *   ldr x8, [GOT 0x0f4b0358]
 *   ldrb w8, [x8]
 *   cbz w8, +0x1f0              ; return false
 * Clearing that confirmed switch disables both detector implementations:
 * vendor.client.device.type == "1" and AnoSDKIoctlOld(10, ...) == 1.
 */
'use strict';

const DETECTOR_OFFSET = 0x7f52780;
const EXPECTED_PROLOGUE = [0xd10403ff, 0xa90b7bfd];
const SWITCH_GOT_OFFSET = 0x0f4b0358;
const CACHE_GOT_OFFSET = 0x0f4acbd0;
let installed = false;
let switchAddress = null;
let cacheAddress = null;

function readState() {
    return {
        enabled: switchAddress.readU8(),
        cachedDeviceType: cacheAddress.readS32()
    };
}

function install() {
    if (installed) return;
    const mappings = Process.enumerateRanges('r--').filter(function (range) {
        return range.file && range.file.path.endsWith('/libUE4.so') && range.file.offset === 0;
    });

    for (let i = 0; i < mappings.length; i++) {
        const base = mappings[i].base;
        try {
            /* Reject the transient x86 ELF mapping used while Houdini loads. */
            if (base.readU32() !== 0x464c457f || base.add(0x12).readU16() !== 0xb7) continue;

            const detector = base.add(DETECTOR_OFFSET);
            const actual = [detector.readU32(), detector.add(4).readU32()];
            if (actual[0] !== EXPECTED_PROLOGUE[0] || actual[1] !== EXPECTED_PROLOGUE[1]) {
                throw new Error('unexpected detector instruction; refusing to patch');
            }

            switchAddress = base.add(SWITCH_GOT_OFFSET).readPointer();
            cacheAddress = base.add(CACHE_GOT_OFFSET).readPointer();
            const writable = Process.enumerateRanges('rw-').some(function (range) {
                return switchAddress.compare(range.base) >= 0 &&
                    switchAddress.compare(range.base.add(range.size)) < 0;
            });
            if (!writable) throw new Error('detector switch is not in a writable mapping');

            const before = readState();
            console.log('[native-spoof] ARM64 libUE4 base=' + base +
                ' switch=' + switchAddress + ' cache=' + cacheAddress +
                ' before=' + JSON.stringify(before));
            switchAddress.writeU8(0);
            const after = readState();
            if (after.enabled !== 0) throw new Error('switch verification failed');
            installed = true;
            console.log('[native-spoof] common UE4 detector disabled; after=' + JSON.stringify(after));
            return;
        } catch (e) {
            if (e.message.indexOf('unexpected detector instruction') !== -1 ||
                e.message.indexOf('verification failed') !== -1 ||
                e.message.indexOf('not in a writable mapping') !== -1) throw e;
            console.log('[native-spoof] transient mapping ignored: ' + e.message);
        }
    }
}

install();
const timer = setInterval(function () {
    try {
        install();
        if (installed) clearInterval(timer);
    } catch (e) {
        clearInterval(timer);
        console.log('[native-spoof] ERROR ' + e + '\n' + e.stack);
    }
}, 100);

/* Keep the confirmed disable switch at zero and record the cached verdict. */
setInterval(function () {
    if (!installed) return;
    try {
        const state = readState();
        if (state.enabled !== 0) {
            switchAddress.writeU8(0);
            console.log('[native-spoof] switch was re-enabled; cleared again');
        }
        console.log('[native-spoof] state=' + JSON.stringify(readState()));
    } catch (e) {
        console.log('[native-spoof] state ERROR ' + e);
    }
}, 15000);
