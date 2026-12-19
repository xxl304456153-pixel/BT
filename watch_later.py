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
    # 仅隐藏页面 4 独立实例的横栏容器 pl.L，保留内部标签及加载逻辑。
    # v8 在后续流程中不再使用；v13 已在 X 的入口设为 View.GONE。
    code += bytes.fromhex("54 18 e5 2f")  # iget-object v8, v1, pl.L
    code += bytes.fromhex("6e 20 fa 4a d8 00")  # View.setVisibility(v8, v13)
    code += original[0x392464:0x39246A]  # pl.C() rebuild tabs if needed
    code += bytes.fromhex("52 12 f1 2f")  # iget v2, v1, pl.m
    code += bytes.fromhex("12 54")  # const/4 v4, 5
    code += struct.pack("<Hh", 0x4232, (0x39246A - start - len(code)) // 2)
    code += bytes.fromhex("6e 20 93 35 41 00")  # invoke-virtual {v1,v4}, pl.E
    code += struct.pack("<Hh", 0x29, (0x3925A0 - start - len(code)) // 2)
    dex[start:end] = code.ljust(end - start, b'\0')

    # Use the app's own localized title and watch-later outline in both the
    # sidebar and the sidebar editor. Suppress the live-stream badge here.
    struct.pack_into("<I", dex, 0x300FF6, 2131689815)
    for offset in (0x38EC4C, 0x1A3A84):
        struct.pack_into("<I", dex, offset, 0x7F0700C6)
    dex[0x391A64:0x391A68] = bytes.fromhex("12 00 00 00")  # badge count = 0

    # 历史页 to.<init>：不挂载顶部标签栏，也不监听其高度。
    # 复用原有的 4dp 间距计算，只把这点间距留给两个历史列表。
    start, end = 0x1DB108, 0x1DB152
    code = original[0x1DB11C:0x1DB124]  # v14 = 4dp
    code += bytes.fromhex("6e 20 a1 24 e8 00")  # v8.setContentTopPadding(v14)
    code += bytes.fromhex("6e 20 a1 24 e0 00")  # v0.setContentTopPadding(v14)
    dex[start:end] = code.ljust(end - start, b'\0')

    # to.n 重建标签时固定选中视频历史（ID 0），不采用保存的菜单顺序。
    start, end = 0x1DB33E, 0x1DB3A0
    code = bytes.fromhex("1206 5906 bb34 0e00")  # r = 0; return
    dex[start:end] = code.ljust(end - start, b'\0')
    # to.v 也可能由遥控器快捷操作调用；统一选择视频历史，避免跳入隐藏子页。
    code = bytes.fromhex("1207 5260 bb34")  # v7 = 0; v0 = r
    code += struct.pack("<Hh", 0x0732, (0x1DBA54 - 0x1DB8F0 - len(code)) // 2)
    dex[0x1DB8F0:0x1DB8FC] = code.ljust(12, b'\0')  # 已在视频历史时直接返回

    # co 也用于个人页：仅屏蔽历史页专用回调 ro 和原本不显示筛选的直播历史。
    start, end = 0x1D3794, 0x1D37BC
    code = original[0x1D3794:0x1D379C]  # v0 = this.R()，即直播历史
    code += bytes.fromhex("5421 0521 2011 840a b610")  # v0 |= this.k instanceof ro
    code += bytes.fromhex("1a01 af3e 1212 7120 f31c 2100 0a01")  # v1 = 筛选栏设置
    code += bytes.fromhex("df00 0001 b510 0f00")  # return v1 & (v0 ^ 1)
    assert len(code) == end - start
    dex[start:end] = code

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
