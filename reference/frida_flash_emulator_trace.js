/*
 * Read-only, signature-based emulator/device-check tracer for:
 *   com.tencent.igfit 4.7.0 (21728), game-test-flash.apk
 *
 * No DEX offsets or absolute native addresses are used.
 * Java: class name + method name + exact JVM argument descriptor.
 * Native: exported/mangled symbol first, masked AArch64 signature fallback.
 * Return values are never replaced and application files are never modified.
 *
 * Run:
 *   frida -H <device-ip>:38117 -f com.tencent.igfit -l frida_flash_emulator_trace.js
 */

'use strict';

const PROP_RE = /(qemu|genymotion|bluestacks|microvirt|memu|nox|dnplayer|nemud|mumu|tencent|gamematrix|cloudgame|gsm\.version\.baseband|ro\.build\.flavor|ro\.product\.(brand|board)|ro\.board\.platform)/i;
const PATH_RE = /(qemu|qemud|vbox|vhost|virtio|goldfish|bluestack|microvirt|nox|droid4x|androvm|windroye|ttvm|hardware_info|\/proc\/(iomem|ioports|misc|kallsyms)|\/proc\/\d+\/maps)/i;

function safeString(value) {
    try {
        return value === null || value === undefined ? String(value) : String(value);
    } catch (e) {
        return '<toString failed: ' + e + '>';
    }
}

function javaStack() {
    try {
        const Log = Java.use('android.util.Log');
        const Throwable = Java.use('java.lang.Throwable');
        return Log.getStackTraceString(Throwable.$new());
    } catch (e) {
        return '<Java stack unavailable: ' + e + '>';
    }
}

function nativeStack(context) {
    try {
        return Thread.backtrace(context, Backtracer.ACCURATE)
            .map(DebugSymbol.fromAddress).join('\n');
    } catch (e) {
        return '<native stack unavailable: ' + e + '>';
    }
}

function emit(kind, detail, withStack) {
    const event = {
        kind: kind,
        detail: detail,
        stack: withStack ? javaStack() : undefined
    };
    console.log('[flash-trace] ' + kind + ' ' + detail + (event.stack ? '\n' + event.stack : ''));
    send(event);
}

function emitNative(kind, detail, context) {
    const event = {
        kind: kind,
        detail: detail,
        nativeStack: nativeStack(context)
    };
    console.log('[flash-trace] ' + kind + ' ' + detail + '\n' + event.nativeStack);
    send(event);
}

/*
 * Exact argument lists are part of each signature. This avoids accidentally
 * hooking a different overload after an update.
 */
const JAVA_TARGETS = [
    {
        id: 'TGPA DeviceUtil',
        className: 'com.ihoc.mgpa.toolkit.util.DeviceUtil',
        methodName: 'isRunningOnEmulator',
        args: [],
        returns: 'boolean'
    },
    {
        id: 'TGPA transceiver DeviceInfoUtil',
        className: 'com.ihoc.tgpatask.transceivertool.util.DeviceInfoUtil',
        methodName: 'isRunningOnEmulator',
        args: [],
        returns: 'boolean'
    },
    {
        id: 'IM SDK FileLogger',
        className: 'com.tencent.imsdk.android.tools.log.FileLogger',
        methodName: 'isEmulator',
        args: [],
        returns: 'boolean'
    },
    {
        id: 'CrashSight feature map',
        className: 'com.uqm.crashsight.crashreport.common.info.e',
        methodName: 'r',
        args: [],
        returns: 'java.util.Map'
    },
    {
        id: 'CrashSight emulator family',
        className: 'com.uqm.crashsight.crashreport.common.info.e',
        methodName: 't',
        args: [],
        returns: 'java.lang.String'
    },
    {
        id: 'Hawk Java wrapper',
        className: 'com.tencent.hawk.bridge.QccConfig',
        methodName: 'isEmulator',
        args: ['java.lang.String', 'java.lang.String'],
        returns: 'boolean'
    },
    {
        id: 'Hawk JNI detector',
        className: 'com.tencent.hawk.bridge.HawkNative',
        methodName: 'checkEmulator',
        args: ['java.lang.String', 'java.lang.String'],
        returns: 'int'
    },
    {
        id: 'Hawk Tencent info suppression',
        className: 'com.tencent.hawk.bridge.HawkNative',
        methodName: 'setTencentQemuBlocked',
        args: [],
        returns: 'void'
    },
    {
        id: 'Sentry BuildInfo',
        className: 'io.sentry.android.core.n0',
        methodName: 'f',
        args: [],
        returns: 'java.lang.Boolean'
    },
    {
        id: 'GCloudVoice detector',
        className: 'com.gcloudsdk.apollo.ApolloVoiceDeviceMgr',
        methodName: 'CheckDeviceInfo',
        args: [],
        returns: 'boolean'
    },
    {
        id: 'GCloudVoice cached verdict',
        className: 'com.gcloudsdk.apollo.ApolloVoiceDeviceMgr',
        methodName: 'IsDeviceEmu',
        args: [],
        returns: 'boolean'
    },
    {
        id: 'Google Ads device check',
        className: 'com.google.android.gms.ads.internal.util.client.zzf',
        methodName: 'zzy',
        args: [],
        returns: 'boolean'
    },
    {
        id: 'Google Consent device check',
        className: 'com.google.android.gms.internal.consent_sdk.zzdb',
        methodName: 'zza',
        args: ['boolean'],
        returns: 'boolean'
    },
    {
        id: 'GameActivity ABI helper',
        className: 'com.epicgames.ue4.GameActivity',
        methodName: 'AndroidThunkJava_GetABIInfo',
        args: [],
        returns: 'java.lang.String'
    },
    {
        id: 'GameActivity battery charging helper',
        className: 'com.epicgames.ue4.GameActivity',
        methodName: 'AndroidThunkJava_GetBatteryCharging',
        args: [],
        returns: 'int'
    },
    {
        id: 'GameActivity battery level helper',
        className: 'com.epicgames.ue4.GameActivity',
        methodName: 'AndroidThunkJava_GetBatteryLevel',
        args: [],
        returns: 'int'
    },
    {
        id: 'GameActivity SIM operator helper',
        className: 'com.epicgames.ue4.GameActivity',
        methodName: 'AndroidThunkJava_GetOperator',
        args: [],
        returns: 'java.lang.String'
    },
    {
        id: 'GameActivity sensor availability',
        className: 'com.epicgames.ue4.GameActivity',
        methodName: 'nativeSetSensorAvailability',
        args: ['boolean', 'boolean', 'boolean'],
        returns: 'void'
    },
    {
        id: 'Hawk DevPacket stub',
        className: 'com.tencent.hawk.bridge.DevPacket',
        methodName: 'isEmulator',
        args: ['android.content.Context'],
        returns: 'boolean'
    },
    {
        id: 'TGPA local game-info update',
        className: 'com.tencent.hawk.bridge.VmpHelper',
        methodName: 'tgpaUpdateGameInfo',
        args: ['int', 'java.lang.String'],
        returns: 'void'
    }
];

const javaHooked = new Set();
const javaWarnings = new Set();
let fidoHooked = false;
const javaFacilities = new Set();

function javaSignature(target) {
    return target.className + '.' + target.methodName + '(' + target.args.join(',') + ')' + target.returns;
}

function hookJavaTarget(target) {
    const key = javaSignature(target);
    if (javaHooked.has(key)) return true;

    try {
        const cls = Java.use(target.className);
        const method = cls[target.methodName];
        if (!method) throw new Error('method not found');
        const overload = method.overload.apply(method, target.args);
        const actualReturn = overload.returnType.className;
        if (actualReturn !== target.returns) {
            throw new Error('return signature changed: expected ' + target.returns + ', got ' + actualReturn);
        }

        overload.implementation = function () {
            const args = Array.prototype.slice.call(arguments).map(safeString);
            let result;
            try {
                result = overload.apply(this, arguments);
            } catch (e) {
                emit('java-exception', target.id + ' ' + key + '(' + args.join(', ') + ') threw ' + e, true);
                throw e;
            }
            emit('java-result', target.id + ' ' + key + '(' + args.join(', ') + ') -> ' + safeString(result), true);
            return result;
        };

        javaHooked.add(key);
        console.log('[flash-trace] Java signature hooked: ' + key);
        return true;
    } catch (e) {
        if (!javaWarnings.has(key)) {
            javaWarnings.add(key);
            console.log('[flash-trace] Java target pending: ' + key + ': ' + e);
        }
        return false;
    }
}

function hookFidoBuildFlags() {
    if (fidoHooked) return true;
    const className = 'com.google.android.gms.internal.fido.b0';
    const signature = className + '.a(java.lang.String)com.google.android.gms.internal.fido.zzdp';
    try {
        const cls = Java.use(className);
        const overload = cls.a.overload('java.lang.String');
        if (overload.returnType.className !== 'com.google.android.gms.internal.fido.zzdp') {
            throw new Error('unexpected return type ' + overload.returnType.className);
        }
        overload.implementation = function (name) {
            let result;
            try {
                result = overload.call(this, name);
            } catch (e) {
                emit('java-exception', signature + ' threw ' + e, true);
                throw e;
            }
            emit(
                'fido-build-flags',
                signature + '(' + safeString(name) + '): robolectricOrNull=' + cls.c.value +
                    ' goldfishOrRanchu=' + cls.d.value + ' engOrUserdebug=' + cls.e.value,
                true
            );
            return result;
        };
        fidoHooked = true;
        console.log('[flash-trace] Java signature hooked: ' + signature);
        return true;
    } catch (e) {
        if (!javaWarnings.has(signature)) {
            javaWarnings.add(signature);
            console.log('[flash-trace] Java target pending: ' + signature + ': ' + e);
        }
        return false;
    }
}

function hookSystemProperties() {
    if (javaFacilities.has('properties')) return true;
    try {
        const SystemProperties = Java.use('android.os.SystemProperties');
        ['get', 'getBoolean', 'getInt', 'getLong'].forEach(function (name) {
            const method = SystemProperties[name];
            if (!method) return;
            method.overloads.forEach(function (overload) {
                overload.implementation = function () {
                    const key = safeString(arguments[0]);
                    const result = overload.apply(this, arguments);
                    if (PROP_RE.test(key)) {
                        emit('system-property', name + '(' + key + ') -> ' + safeString(result), true);
                    }
                    return result;
                };
            });
        });
        javaFacilities.add('properties');
        console.log('[flash-trace] SystemProperties hooks installed');
        return true;
    } catch (e) {
        console.log('[flash-trace] SystemProperties hook pending: ' + e);
        return false;
    }
}

function hookNativeBridge() {
    if (javaFacilities.has('nativeBridge')) return true;
    try {
        const NativeBridge = Java.use('com.uqm.crashsight.crashreport.crash.jni.NativeBridge');
        NativeBridge.getSystemProperty.overloads.forEach(function (overload) {
            overload.implementation = function () {
                const key = safeString(arguments[0]);
                const result = overload.apply(this, arguments);
                if (PROP_RE.test(key)) {
                    emit('native-bridge-property', key + ' -> ' + safeString(result), true);
                }
                return result;
            };
        });
        javaFacilities.add('nativeBridge');
        console.log('[flash-trace] CrashSight NativeBridge hooks installed');
        return true;
    } catch (e) {
        if (!javaWarnings.has('NativeBridge')) {
            javaWarnings.add('NativeBridge');
            console.log('[flash-trace] NativeBridge hook pending: ' + e);
        }
        return false;
    }
}

function hookFiles() {
    if (javaFacilities.has('files')) return true;
    try {
        const File = Java.use('java.io.File');
        const exists = File.exists.overload();
        exists.implementation = function () {
            const result = exists.call(this);
            const path = safeString(this.getAbsolutePath());
            if (PATH_RE.test(path)) {
                emit('file-exists', path + ' -> ' + result, true);
            }
            return result;
        };

        ['java.io.FileInputStream', 'java.io.FileReader'].forEach(function (className) {
            const cls = Java.use(className);
            const constructor = cls.$init.overload('java.lang.String');
            constructor.implementation = function (path) {
                if (PATH_RE.test(safeString(path))) {
                    emit('file-open', className + '(' + path + ')', true);
                }
                return constructor.call(this, path);
            };
        });
        javaFacilities.add('files');
        console.log('[flash-trace] Filtered file hooks installed');
        return true;
    } catch (e) {
        console.log('[flash-trace] File hooks pending: ' + e);
        return false;
    }
}

function installJavaHooks() {
    Java.perform(function () {
        JAVA_TARGETS.forEach(hookJavaTarget);
        hookFidoBuildFlags();
        hookSystemProperties();
        hookNativeBridge();
        hookFiles();

        // High-frequency onSensorChanged/nativeHandleSensorEvents is deliberately
        // not hooked. nativeSetSensorAvailability is normally called only once.
    });
}

installJavaHooks();
const javaTimer = setInterval(function () {
    const facilityCount = 3;
    if (javaHooked.size === JAVA_TARGETS.length && fidoHooked && javaFacilities.size === facilityCount) {
        clearInterval(javaTimer);
        console.log('[flash-trace] All configured Java hooks are active');
        return;
    }
    try {
        installJavaHooks();
    } catch (e) {
        console.log('[flash-trace] Java hook installer error: ' + e);
    }
}, 2000);

/* Native resolution: names first, position-independent byte patterns second. */
const AARCH64_SIGNATURES = {
    // isEmulator(char const *, char const *): prologue + first "google" test.
    isEmulator:
        'ff 83 06 d1 fc 57 17 a9 f4 4f 18 a9 fd 7b 19 a9 ' +
        'fd 43 06 91 48 d0 3b d5 08 15 40 f9 f3 03 01 aa ' +
        'f4 03 00 aa f5 03 00 91 a8 02 00 f9 54 ?? ?? b4 ' +
        '01 ?? ?? b0 21 ?? ?? 91 e0 03 14 aa ?? ?? ?? 97 ' +
        '60 ?? ?? b4 e0 13 00 32 ?? ?? ?? 14',

    // TAPM::anti(char const *): prologue + stat(path, sp + 8) call.
    tapmAnti:
        'ff c3 02 d1 f4 4f 09 a9 fd 7b 0a a9 fd 83 02 91 ' +
        '48 d0 3b d5 08 15 40 f9 e1 23 00 91 f3 03 00 aa ' +
        'a8 83 1e f8 ?? ?? ?? 97'
};

const nativeState = {
    emulator: false,
    stat: false,
    property: false,
    ptrace: false,
    prctl: false
};

const DEBUG_CALLER_MODULES = new Set([
    'libUE4.so',
    'libanogs.so',
    'libanort.so',
    'libCrashSight.so',
    'libsentry.so',
    'libcubehawk.so',
    'libtgpa.so',
    'libGCloudVoice.so'
]);

function nativeExport(moduleName, exportName) {
    try {
        return Module.findExportByName(moduleName, exportName);
    } catch (e) {
        return null;
    }
}

function safeCString(pointer) {
    try {
        return pointer.isNull() ? '<null>' : pointer.readCString();
    } catch (e) {
        return '<invalid string: ' + e + '>';
    }
}

function scanUniqueSignature(module, pattern) {
    const hits = [];
    const ranges = module.enumerateRanges('r-x');
    for (const range of ranges) {
        try {
            Memory.scan(range.base, range.size, pattern, {
                onMatch(address) {
                    hits.push(address);
                    return hits.length >= 2 ? 'stop' : 'continue';
                },
                onError(reason) {
                    console.log('[flash-trace] Memory.scan error: ' + reason);
                },
                onComplete() {}
            });
        } catch (e) {
            console.log('[flash-trace] Memory.scan exception in ' + module.name + ': ' + e);
        }
        if (hits.length >= 2) break;
    }
    if (hits.length === 1) return hits[0];
    if (hits.length > 1) {
        console.log('[flash-trace] Ambiguous native signature in ' + module.name + '; refusing to hook');
    }
    return null;
}

function resolveNative(module, exportName, pattern) {
    const exported = nativeExport(module.name, exportName);
    if (exported) return { address: exported, source: 'export:' + exportName };
    if (pattern) {
        const address = scanUniqueSignature(module, pattern);
        if (address) return { address: address, source: 'masked-aarch64-signature' };
    }
    return null;
}

function attachEmulator(address, source, isJni) {
    Interceptor.attach(address, {
        onEnter(args) {
            const vendorIndex = isJni ? 2 : 0;
            const rendererIndex = isJni ? 3 : 1;
            this.vendor = safeCString(args[vendorIndex]);
            this.renderer = safeCString(args[rendererIndex]);
            this.callContext = this.context;
        },
        onLeave(retval) {
            const code = retval.toInt32();
            emitNative(
                'native-isEmulator',
                source + ' vendor=' + this.vendor + ' renderer=' + this.renderer + ' -> ' + code,
                this.callContext
            );
        }
    });
    console.log('[flash-trace] Native emulator detector hooked via ' + source);
}

function debugCallSite(context) {
    try {
        let returnAddress;
        if (Process.arch === 'arm64') {
            returnAddress = context.lr;
        } else if (Process.arch === 'x64') {
            // On entry to an x86-64 function the caller return address is [rsp].
            returnAddress = context.rsp.readPointer();
        } else if (Process.arch === 'ia32') {
            returnAddress = context.esp.readPointer();
        } else {
            return null;
        }
        if (returnAddress.isNull()) return null;
        const callerModule = Process.findModuleByAddress(returnAddress);
        if (!callerModule || !DEBUG_CALLER_MODULES.has(callerModule.name)) return null;
        return {
            context: context,
            description: callerModule.name + '!' + returnAddress.sub(callerModule.base)
        };
    } catch (e) {
        return null;
    }
}

function ptraceRequestName(request) {
    const names = {
        0: 'PTRACE_TRACEME',
        7: 'PTRACE_CONT',
        16: 'PTRACE_ATTACH',
        17: 'PTRACE_DETACH',
        24: 'PTRACE_SYSCALL',
        16896: 'PTRACE_SETOPTIONS',
        16900: 'PTRACE_GETREGSET',
        16901: 'PTRACE_SETREGSET'
    };
    return names[request] || 'UNKNOWN';
}

function prctlOptionName(option) {
    const names = {
        4: 'PR_SET_DUMPABLE',
        15: 'PR_SET_NAME',
        16: 'PR_GET_NAME',
        1398164801: 'PR_SET_VMA'
    };
    return names[option] || 'UNKNOWN';
}

function attachDebugSyscallHooks() {
    if (!nativeState.ptrace) {
        const address = nativeExport('libc.so', 'ptrace');
        if (address) {
            Interceptor.attach(address, {
                onEnter(args) {
                    this.site = debugCallSite(this.context);
                    if (!this.site) return;
                    const request = args[0].toInt32();
                    this.detail = this.site.description +
                        ' request=' + request + ' (' + ptraceRequestName(request) + ')' +
                        ' pid=' + args[1].toInt32() + ' addr=' + args[2] + ' data=' + args[3];
                },
                onLeave(retval) {
                    if (this.site) {
                        emitNative('native-ptrace', this.detail + ' -> ' + retval, this.site.context);
                    }
                }
            });
            nativeState.ptrace = true;
            console.log('[flash-trace] libc ptrace hooked with caller-module filter');
        }
    }

    if (!nativeState.prctl) {
        const address = nativeExport('libc.so', 'prctl');
        if (address) {
            Interceptor.attach(address, {
                onEnter(args) {
                    this.site = debugCallSite(this.context);
                    if (!this.site) return;
                    const option = args[0].toInt32();
                    this.detail = this.site.description +
                        ' option=' + option + '/0x' + (option >>> 0).toString(16) +
                        ' (' + prctlOptionName(option) + ')' +
                        ' arg2=' + args[1] + ' arg3=' + args[2] +
                        ' arg4=' + args[3] + ' arg5=' + args[4];
                },
                onLeave(retval) {
                    if (this.site) {
                        emitNative('native-prctl', this.detail + ' -> ' + retval.toInt32(), this.site.context);
                    }
                }
            });
            nativeState.prctl = true;
            console.log('[flash-trace] libc prctl hooked with caller-module filter');
        }
    }
}

function installNativeHooks() {
    const hawk = Process.findModuleByName('libcubehawk.so');
    if (hawk) {
        if (!nativeState.emulator) {
            let resolved = resolveNative(hawk, '_Z10isEmulatorPKcS0_', AARCH64_SIGNATURES.isEmulator);
            let isJni = false;
            if (!resolved) {
                resolved = resolveNative(hawk, 'Java_com_tencent_hawk_bridge_HawkNative_checkEmulator', null);
                isJni = true;
            }
            if (resolved) {
                attachEmulator(resolved.address, resolved.source, isJni);
                nativeState.emulator = true;
            }
        }

        if (!nativeState.stat) {
            const resolved = resolveNative(hawk, '_ZN4TAPM4antiEPKc', AARCH64_SIGNATURES.tapmAnti);
            if (resolved) {
                Interceptor.attach(resolved.address, {
                    onEnter(args) {
                        this.path = safeCString(args[0]);
                        this.callContext = this.context;
                    },
                    onLeave(retval) {
                        if (PATH_RE.test(this.path)) {
                            emitNative(
                                'native-stat',
                                resolved.source + ' ' + this.path + ' -> ' + retval.toInt32(),
                                this.callContext
                            );
                        }
                    }
                });
                nativeState.stat = true;
                console.log('[flash-trace] Native stat helper hooked via ' + resolved.source);
            }
        }
    }

    if (!nativeState.property) {
        const address = nativeExport('libc.so', '__system_property_get');
        if (address) {
            Interceptor.attach(address, {
                onEnter(args) {
                    this.key = safeCString(args[0]);
                    this.value = args[1];
                    this.callContext = this.context;
                    this.interesting = PROP_RE.test(this.key);
                },
                onLeave(retval) {
                    if (this.interesting) {
                        // Never enter the Java VM from a native-only callback.
                        emitNative(
                            'native-property',
                            this.key + ' -> ' + safeCString(this.value) + ' (length=' + retval.toInt32() + ')',
                            this.callContext
                        );
                    }
                }
            });
            nativeState.property = true;
            console.log('[flash-trace] libc __system_property_get hooked');
        }
    }

    attachDebugSyscallHooks();
    return Object.keys(nativeState).every(function (key) { return nativeState[key]; });
}

installNativeHooks();
const nativeTimer = setInterval(function () {
    try {
        if (installNativeHooks()) {
            clearInterval(nativeTimer);
            console.log('[flash-trace] All configured native hooks are active');
        }
    } catch (e) {
        console.log('[flash-trace] Native hook installer error: ' + e);
    }
}, 1000);
