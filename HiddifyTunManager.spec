# -*- mode: python ; coding: utf-8 -*-

from pathlib import Path


ROOT = Path(SPECPATH)


a = Analysis(
    [str(ROOT / "hiddify_tun_manager_qt.py")],
    pathex=[str(ROOT)],
    binaries=[],
    datas=[
        (str(ROOT / "assets" / "app_icon.ico"), "assets"),
        (str(ROOT / "assets" / "app_icon_1024.png"), "assets"),
        (str(ROOT / "hiddify_tun_manager_original.pyc"), "."),
    ],
    hiddenimports=[
        "argparse",
        "base64",
        "ctypes",
        "dataclasses",
        "elevation",
        "enum",
        "json",
        "os",
        "pathlib",
        "re",
        "shutil",
        "socket",
        "subprocess",
        "sys",
        "tempfile",
        "threading",
        "time",
        "typing",
        "urllib.error",
        "urllib.request",
        "sticky_selector",
        "tray_patch",
        "validator_sm",
        "vpn_lifecycle",
        "webbrowser",
        "winreg",
        "PyQt6.QtCore",
        "PyQt6.QtGui",
        "PyQt6.QtWidgets",
    ],
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=[],
    noarchive=False,
    optimize=0,
)
pyz = PYZ(a.pure)

exe = EXE(
    pyz,
    a.scripts,
    [],
    exclude_binaries=True,
    name="HiddifyTunManager",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    console=False,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
    icon=[str(ROOT / "assets" / "app_icon.ico")],
)

coll = COLLECT(
    exe,
    a.binaries,
    a.datas,
    strip=False,
    upx=False,
    upx_exclude=[],
    name="HiddifyTunManager",
)
