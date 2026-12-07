from __future__ import annotations

import argparse
import threading
from pathlib import Path

import frida


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("script", type=Path)
    parser.add_argument("--package", default="com.tencent.igfit")
    parser.add_argument("--host", default="127.0.0.1:38117")
    parser.add_argument("--attach", action="store_true")
    parser.add_argument("--pid", type=int, default=0)
    parser.add_argument("--timeout", type=float, default=0)
    args = parser.parse_args()

    done = threading.Event()
    detached = []

    def on_message(message, data):
        print(f"MESSAGE {message}", flush=True)
        if data:
            print(f"DATA {data!r}", flush=True)

    def on_detached(reason, crash=None):
        detached.append((reason, crash))
        print(f"DETACHED reason={reason} crash={crash}", flush=True)
        done.set()

    device = frida.get_device_manager().add_remote_device(args.host)
    spawned = False
    if args.pid:
        pid = args.pid
    elif args.attach:
        pid = device.get_process(args.package).pid
    else:
        pid = device.spawn([args.package])
        spawned = True
    print(f"TARGET_PID {pid}", flush=True)

    session = device.attach(pid)
    session.on("detached", on_detached)
    script = session.create_script(args.script.read_text(encoding="utf-8"))
    script.on("message", on_message)
    script.load()
    print("SCRIPT_LOADED", flush=True)
    if spawned:
        device.resume(pid)
        print("RESUMED", flush=True)

    if args.timeout > 0:
        if done.wait(args.timeout):
            return 1
        print(f"SURVIVED {args.timeout:g} seconds", flush=True)
        session.detach()
        return 0

    done.wait()
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
