"""Build the unsigned BT 0.9.45 API 19–22 variant. Sign with apksigner (v1 enabled).

Usage: python3 watch_later.py BT-v0.9.45-universal-api19-22.apk unsigned.apk
Offsets and method references below are specific to the pinned upstream release.
"""
import argparse
import hashlib
import io
import struct
import zipfile
import zlib
from pathlib import Path

SHA256 = "f1af501c2e5217484c6b1058088429cdc092cb40759efcbdfffe180b642cb20f"


def patch_dex(original):
    dex = bytearray(original)
    # Move the repurposed "live" key directly below Home in the default
    # sidebar. Rotate only the string operands, keeping page IDs stable.
    dynamic, following, history, watch_later = 0xBFB0E, 0xBFB16, 0xBFB22, 0xBFB2E
    for target, source in (
        (dynamic, watch_later),
        (following, dynamic),
        (history, following),
        (watch_later, history),
    ):
        dex[target + 2:target + 4] = original[source + 2:source + 4]

    # Page 4 gets its own instance of the existing collection view (page 2).
    for table in (
        0x3926F8,  # page factory
        0x392748,  # page refresh
        0x391748,  # reload
        0x38F310,  # focus
        0x38FD50,  # dispatch to the active page's existing tab/grid handler
    ):
        targets = table + 8
        dex[targets + 16:targets + 20] = original[targets + 8:targets + 12]

    # NativeMainActivity.X: replace only the live activation case. pl.E(5)
    # selects watch_later by stable tab ID and loads it. If already selected,
    # use the normal pl.a() activation path instead of requesting it twice.
    start, end = 0x39230C, 0x392420
    code = bytearray(original[0x39244A:0x39244E])  # v1 = pages[v3]
    code += original[0x392456:0x39245A]  # check-cast v1, pl
    code += original[0x392464:0x39246A]  # pl.C() rebuild tabs if needed
    code += bytes.fromhex("52 12 f1 2f")  # iget v2, v1, pl.m
    code += bytes.fromhex("12 54")  # const/4 v4, 5
    code += struct.pack("<Hh", 0x4232, (0x39246A - start - len(code)) // 2)
    code += bytes.fromhex("6e 20 93 35 41 00")  # invoke-virtual {v1,v4}, pl.E
    code += struct.pack("<Hh", 0x29, (0x3925A0 - start - len(code)) // 2)
    dex[start:end] = code.ljust(end - start, b'\0')

    # Hide only the watch_later category bar (lO.I). Page 4 reuses page 2's
    # collection-view path; after W0(), branch over the later handler dispatch
    # to the existing return sequence, set I to GONE, then jump back past the
    # handler to the original x0 finalization. Other pages keep normal flow.
    dex[0x3922BA:0x3922BE] = bytes.fromhex("2900 6101")  # goto/16 0312
    dex[0x3926D6:0x3926F6] = bytes.fromhex(
        "1303 0400"      # const/16 v3, 4
        "3335 0800"      # if-ne v5, v3, +8 (skip hiding for other pages)
        "54a3 eb2a"      # iget-object v3, v10, lO.I
        "1334 0800"      # const/16 v4, 8 (View.GONE)
        "6e20 fa4a 4300"  # invoke-virtual {v3, v4}, View.setVisibility
        "28c1"           # goto -0x3f to 03a7 (return path)
        "0000 0000 0000 0000"  # keep the fixed-width method body
    )
    dex[0x3922B0:0x3922B4] = bytes.fromhex("00 00 00 00")  # nop padding after lO.w0
    dex[0x3925A8:0x3925AC] = bytes.fromhex("00 00 00 00")  # nop padding after packed-switch

    # Use the app's own localized title and watch-later outline in both the
    # sidebar and the sidebar editor. Suppress the live-stream badge here.
    struct.pack_into("<I", dex, 0x300FF6, 2131689815)
    for offset in (0x38EC4C, 0x1A3A84):
        struct.pack_into("<I", dex, offset, 0x7F0700C6)
    dex[0x391A64:0x391A68] = bytes.fromhex("12 00 00 00")  # badge count = 0

    # 播放时默认隐藏右上角的时钟和电量，保留用户已保存的开关值。
    # H9.g 读取 hide_clock_during_playback 时用 v2 (true)，v4 仍需保持为 0。
    dex[0x12BD72] = 0x21  # W1.t(v1, v2)

    # 设置页用空闲的 v6 保存 true，供相邻的电量和播放时隐藏时钟开关共用。
    dex[0x2FAEE5] = 0x16  # const/4 v6, 1
    dex[0x2FAEEA] = 0x63  # W1.t(v3, v6): show_battery_level
    dex[0x2FAF26] = 0x63  # W1.t(v3, v6): hide_clock_during_playback

    dex[12:32] = hashlib.sha1(dex[32:]).digest()
    struct.pack_into("<I", dex, 8, zlib.adler32(dex[12:]))
    return dex


def patch_manifest(data):
    # Equal-length binary XML string pool edits keep all resource offsets
    # intact. Component class names must continue to point at the original code.
    # The launcher constructs its alias names from Context.getPackageName().
    for suffix in ("", ".fileprovider", ".androidx-startup", ".LauncherPink",
                   ".LauncherWhite", ".LauncherClassic", ".LauncherWhiteFireTv",
                   ".LauncherClassicFireTv", ".DYNAMIC_RECEIVER_NOT_EXPORTED_PERMISSION"):
        old = ("com.chinasoul.bt" + suffix + "\0").encode("utf-16le")
        new = ("com.chinasoul.wl" + suffix + "\0").encode("utf-16le")
        if data.count(old) != 1:
            raise ValueError(f"Unexpected manifest string for {suffix!r}")
        data = data.replace(old, new)
    return data.replace("\x02BT\0".encode("utf-16le"), "\x02稍后\0".encode("utf-16le"))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    package = args.source.read_bytes()
    if hashlib.sha256(package).hexdigest() != SHA256:
        parser.error("Expected the original BT v0.9.45 universal-api19-22 APK")
    with zipfile.ZipFile(io.BytesIO(package)) as source, zipfile.ZipFile(args.output, "x") as out:
        for entry in source.infolist():
            if entry.filename in {"META-INF/CERT.SF", "META-INF/CERT.RSA", "META-INF/MANIFEST.MF"}:
                continue
            data = source.read(entry)
            if entry.filename == "classes.dex":
                data = patch_dex(data)
            elif entry.filename == "AndroidManifest.xml":
                data = patch_manifest(data)
            out.writestr(entry, data)


if __name__ == "__main__":
    main()
