#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later

# Install an unencrypted .ipa from the host PC into iDroid's inbox on a connected Android device.
# Usage: scripts/install-ipa.sh [--serial SERIAL] <path/to/app.ipa>
set -euo pipefail

usage() {
  cat <<'EOF'
Usage: scripts/install-ipa.sh [--serial SERIAL] <path/to/app.ipa>

Unpacks Payload/ from an unencrypted .ipa on the PC and installs it into
iDroid's inbox on the connected Android device (requires root `su` or debuggable `run-as`).
The app icon appears on the iOS Home Screen automatically once idroid-installd processes it.

Before touching the device the .ipa is checked: the bundle must contain its
CFBundleExecutable, the binary must have an arm64 slice, and that slice must not
be FairPlay-encrypted (App Store builds are, and can never run here).

Environment:
  ANDROID_SERIAL   Target adb device serial (default: auto-detect USB device)
EOF
}

SERIAL="${ANDROID_SERIAL:-}"
IPA=""

while [ "$#" -gt 0 ]; do
  case "$1" in
    -h|--help)
      usage
      exit 0
      ;;
    -s|--serial)
      [ "$#" -ge 2 ] || { echo "error: --serial requires an argument" >&2; exit 2; }
      SERIAL="$2"
      shift 2
      ;;
    -*)
      echo "error: unknown option: $1" >&2
      usage >&2
      exit 2
      ;;
    *)
      [ -z "$IPA" ] || { echo "error: unexpected extra argument: $1" >&2; exit 2; }
      IPA="$1"
      shift
      ;;
  esac
done

[ -n "$IPA" ] || { usage >&2; exit 2; }
[ -f "$IPA" ] || { echo "error: file not found: $IPA" >&2; exit 1; }

# Pre-flight: reject packages iDroid cannot run before we touch the device.
# Without this the only feedback is a late "Executable is missing when installing ipa"
# logged inside the guest, which points at the installer instead of at the package.
preflight_rc=0
python3 - "$IPA" <<'PY' || preflight_rc=$?
import plistlib, struct, sys, zipfile

IPA = sys.argv[1]

MH_MAGIC_64, MH_CIGAM_64 = 0xFEEDFACF, 0xCFFAEDFE
FAT_MAGIC, FAT_MAGIC_64 = 0xCAFEBABE, 0xCAFEBABF
LC_ENCRYPTION_INFO, LC_ENCRYPTION_INFO_64 = 0x21, 0x2C
ARM64 = 0x0100000C

EXIT_BAD_IPA, EXIT_ENCRYPTED, EXIT_NO_EXEC, EXIT_NO_ARM64 = 1, 2, 3, 4


def arch_name(cputype, cpusubtype):
    if cputype == ARM64:
        return "arm64e" if (cpusubtype & 0xFF) == 2 else "arm64"
    return {0x01000007: "x86_64", 12: "arm", 0x0200000C: "arm64_32"}.get(
        cputype, "cpu0x%x" % cputype
    )


def parse_thin(buf, base):
    """Return (arch, cryptid, signed) for the Mach-O at buf[base:], or None."""
    if base + 32 > len(buf):
        return None
    magic = struct.unpack_from("<I", buf, base)[0]
    if magic == MH_MAGIC_64:
        endian = "<"
    elif magic == MH_CIGAM_64:
        endian = ">"
    else:
        return None
    cputype, cpusubtype, _ft, ncmds, _size = struct.unpack_from(endian + "iiIII", buf, base + 4)
    cryptid, signed = 0, False
    off = base + 32
    for _ in range(ncmds):
        if off + 8 > len(buf):
            break                      # load commands truncated: report what we saw
        cmd, cmdsize = struct.unpack_from(endian + "II", buf, off)
        if cmdsize < 8:
            break
        if cmd in (LC_ENCRYPTION_INFO, LC_ENCRYPTION_INFO_64) and off + 20 <= len(buf):
            cryptid = struct.unpack_from(endian + "I", buf, off + 16)[0]
        elif cmd == 0x1D:              # LC_CODE_SIGNATURE
            signed = True
        off += cmdsize
    return (arch_name(cputype, cpusubtype), cryptid, signed)


def read_at(fh, off, size):
    try:
        fh.seek(off)
        return fh.read(size)
    except Exception:                  # noqa: BLE001 - seek past EOF on a stream
        return b""


def parse_image(fh, size):
    head = read_at(fh, 0, min(size, 4096))
    if len(head) < 8:
        return []
    be = struct.unpack_from(">I", head, 0)[0]
    if be not in (FAT_MAGIC, FAT_MAGIC_64):
        one = parse_thin(head, 0)
        if one:
            return [one]
        cmd_size = struct.unpack_from("<I", head, 20)[0] if len(head) >= 24 else 0
        return [parse_thin(read_at(fh, 0, 32 + cmd_size), 0)] if cmd_size else []

    nfat = struct.unpack_from(">I", head, 4)[0]
    found = []
    ent = 8
    for _ in range(min(nfat, 32)):
        if ent + (32 if be == FAT_MAGIC_64 else 20) > len(head):
            break
        if be == FAT_MAGIC_64:
            cputype, cpusubtype, off, sz = struct.unpack_from(">iiQQ", head, ent)
            ent += 32
        else:
            cputype, cpusubtype, off, sz, _al = struct.unpack_from(">iiIII", head, ent)
            ent += 20
        hdr = read_at(fh, off, 32)
        if len(hdr) < 32:
            continue
        cmd_size = struct.unpack_from("<I" if hdr[:4] == b"\xcf\xfa\xed\xfe" else ">I", hdr, 20)[0]
        one = parse_thin(read_at(fh, off, 32 + cmd_size), 0)
        if one:
            found.append(one)
        else:
            found.append((arch_name(cputype, cpusubtype), 0, False))
    return found


if not zipfile.is_zipfile(IPA):
    sys.stderr.write("error: not a valid ZIP/IPA archive: %s\n" % IPA)
    sys.exit(EXIT_BAD_IPA)

with zipfile.ZipFile(IPA) as zf:
    names = zf.namelist()
    apps = sorted({
        n.split("/")[1] for n in names
        if n.startswith("Payload/") and n.count("/") >= 1 and n.split("/")[1].endswith(".app")
    })
    if not apps:
        sys.stderr.write("error: no Payload/*.app in %s\n" % IPA)
        sys.exit(EXIT_BAD_IPA)

    bundle = apps[0]
    plist_path = "Payload/%s/Info.plist" % bundle
    try:
        with zf.open(plist_path) as fh:
            plist = plistlib.load(fh)
    except Exception as exc:           # noqa: BLE001
        sys.stderr.write("error: cannot read %s: %s\n" % (plist_path, exc))
        sys.exit(EXIT_BAD_IPA)

    exe = plist.get("CFBundleExecutable")
    exe_path = "Payload/%s/%s" % (bundle, exe) if exe else None
    if not exe or exe_path not in set(names):
        sys.stderr.write(
            "error: CFBundleExecutable %r is missing from %s\n" % (exe, bundle)
        )
        sys.stderr.write(
            "       the bundle looks repacked or half-decrypted; installing it only\n"
            "       produces 'Executable is missing when installing ipa' on the device\n"
        )
        sys.exit(EXIT_NO_EXEC)

    info = zf.getinfo(exe_path)
    with zf.open(exe_path) as fh:
        slices = parse_image(fh, info.file_size)

arm64 = [s for s in slices if s[0] in ("arm64", "arm64e")]
if not slices:
    sys.stderr.write("error: %s is not a Mach-O binary\n" % exe)
    sys.exit(EXIT_BAD_IPA)
if not arm64:
    sys.stderr.write(
        "error: no arm64 slice in %s/%s (found: %s)\n"
        % (bundle, exe, ", ".join(s[0] for s in slices) or "none")
    )
    sys.exit(EXIT_NO_ARM64)
if all(s[1] for s in arm64):
    sys.stderr.write(
        "error: %s/%s is FairPlay-encrypted (cryptid != 0)\n" % (bundle, exe)
    )
    sys.stderr.write(
        "       App Store downloads are encrypted; iDroid only runs unencrypted\n"
        "       binaries (Xcode / ad-hoc builds, or already-decrypted packages)\n"
    )
    sys.exit(EXIT_ENCRYPTED)

print(
    "preflight: %s %s [%s] minos=%s cryptid=%s"
    % (
        plist.get("CFBundleIdentifier", "?"),
        plist.get("CFBundleShortVersionString") or plist.get("CFBundleVersion") or "?",
        ", ".join(s[0] for s in slices),
        plist.get("MinimumOSVersion", "?"),
        ",".join(str(s[1]) for s in slices),
    )
)
PY
if [ "$preflight_rc" -ne 0 ]; then
  echo "error: $IPA cannot run in iDroid (pre-flight exit $preflight_rc)" >&2
  exit "$preflight_rc"
fi

command -v adb >/dev/null 2>&1 || {
  echo "error: adb is not on PATH: install Android platform-tools" >&2
  echo "       (or, with the .ipa already on the phone, share it to iDroid instead)" >&2
  exit 1
}

if [ -z "$SERIAL" ]; then
  # Prefer USB-connected device, falling back to first ready device.
  SERIAL="$(adb devices -l | awk 'NR>1 && $2=="device" && /usb:/ {print $1; exit}')"
  if [ -z "$SERIAL" ]; then
    SERIAL="$(adb devices -l | awk 'NR>1 && $2=="device" {print $1; exit}')"
  fi
fi
[ -n "$SERIAL" ] || { echo "error: no connected adb device found" >&2; exit 1; }

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

APP_NAME="$(python3 - "$IPA" "$TMP" <<'PY'
import os, sys, zipfile

ipa_path, out_dir = sys.argv[1], sys.argv[2]
if not zipfile.is_zipfile(ipa_path):
    sys.stderr.write(f"error: not a valid ZIP/IPA archive: {ipa_path}\n")
    sys.exit(1)

found_payload = False
app_bundle = ""
out_real = os.path.realpath(out_dir)

with zipfile.ZipFile(ipa_path) as zf:
    for info in zf.infolist():
        name = info.filename
        if not name.startswith("Payload/"):
            continue
        found_payload = True
        parts = name.split("/")
        if len(parts) >= 2 and parts[1].endswith(".app") and not app_bundle:
            app_bundle = parts[1]
        dest = os.path.realpath(os.path.join(out_dir, name))
        if dest != out_real and not dest.startswith(out_real + os.sep):
            continue
        if info.is_dir():
            os.makedirs(dest, exist_ok=True)
            continue
        os.makedirs(os.path.dirname(dest), exist_ok=True)
        # Keep symlinks only when they resolve inside their .app bundle.
        mode = (info.external_attr >> 16) & 0o170000
        if mode == 0o120000:
            target = zf.read(info).decode("utf-8", errors="surrogateescape")
            if os.path.isabs(target):
                continue
            bundle_root = (
                os.path.realpath(os.path.join(out_real, "Payload", parts[1]))
                if len(parts) >= 2 and parts[1].endswith(".app")
                else out_real
            )
            resolved = os.path.realpath(os.path.join(os.path.dirname(dest), target))
            if resolved != bundle_root and not resolved.startswith(bundle_root + os.sep):
                continue
            if os.path.lexists(dest):
                os.unlink(dest)
            os.symlink(target, dest)
        else:
            with zf.open(info) as src, open(dest, "wb") as dst:
                while True:
                    chunk = src.read(65536)
                    if not chunk:
                        break
                    dst.write(chunk)
            perm = (info.external_attr >> 16) & 0o777
            if perm:
                os.chmod(dest, perm)

if not found_payload:
    sys.stderr.write(f"error: no Payload/ directory in {ipa_path}\n")
    sys.exit(1)

print(app_bundle or "unknown.app")
PY
)"

ENTRY="$(date +%Y%m%d-%H%M%S)-$$"

echo "Installing $APP_NAME to $SERIAL (inbox entry $ENTRY)..."

# Stream Payload/ into the selected guest's inbox under <entry>.part,
# fix ownership when running as root, rename atomically, and wake idroid-installd.
run_remote() {
  local mode="$1" files="$2"
  local chown_inbox="" chown_part=""
  if [ "$mode" = su ]; then
    chown_inbox='OWNER=$(stat -c %u:%g "$FILES"); chown "$OWNER" "$INBOX"; '
    chown_part='chown -R "$OWNER" "$PART"; '
  fi

  local script b64
  script="set -e; FILES=$files; HOME_DIR=\"\$FILES\"; if [ -f \"\$FILES/device\" ] && [ \"\$(tr -d '\\r\\n ' < \"\$FILES/device\")\" = iPad14,1 ]; then HOME_DIR=\"\$FILES/pad\"; fi; [ -d \"\$HOME_DIR/root\" ] || { echo error: iDroid root is not initialized yet >&2; exit 1; }; INBOX=\"\$HOME_DIR/root/private/var/mobile/Media/iDroidInbox\"; mkdir -p \"\$INBOX\"; ${chown_inbox}PART=\"\$INBOX/$ENTRY.part\"; trap 'rm -rf \"\$PART\"' EXIT; mkdir -p \"\$PART\"; tar -C \"\$PART\" -xf -; ${chown_part}mv \"\$PART\" \"\$INBOX/$ENTRY\"; trap - EXIT; if [ -p \"\$INBOX/.wake\" ]; then timeout 1 sh -c 'printf x > \"\$1\"' _ \"\$INBOX/.wake\" 2>/dev/null || true; fi"
  b64="$(printf '%s' "$script" | base64 | tr -d '\r\n')"

  if [ "$mode" = su ]; then
    tar -C "$TMP" -cf - Payload | adb -s "$SERIAL" shell "su -c \"eval \\\"\\\$(echo $b64 | base64 -d)\\\"\""
  else
    tar -C "$TMP" -cf - Payload | adb -s "$SERIAL" shell "run-as dev.idroid.panel sh -c 'eval \"\$(echo $b64 | base64 -d)\"'"
  fi
}

if adb -s "$SERIAL" shell "su -c true" >/dev/null 2>&1; then
  run_remote su /data/data/dev.idroid.panel/files
elif adb -s "$SERIAL" shell "run-as dev.idroid.panel true" >/dev/null 2>&1; then
  run_remote run-as files
else
  echo "error: neither root (su) nor debuggable app (run-as dev.idroid.panel) is available on $SERIAL" >&2
  exit 1
fi

echo "Done! $APP_NAME queued in iDroidInbox ($ENTRY)."
echo "If iOS is running, it will appear on the Home Screen shortly; otherwise on next boot."
