# -*- mode: python ; coding: utf-8 -*-
"""PyInstaller spec для TeleGate (Windows, onefile, без консоли)."""

from pathlib import Path

ROOT = Path(SPECPATH)

a = Analysis(
    ['run.py'],
    pathex=[str(ROOT)],
    binaries=[],
    datas=[(str(ROOT / 'assets'), 'assets')],
    hiddenimports=[
        'Crypto.Cipher.AES',
        'Crypto.Util._raw_api',
        'Crypto.Util.strxor',
        'PyQt6.QtNetwork',
    ],
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=['tkinter', 'unittest', 'pytest'],
    noarchive=False,
    optimize=0,
)

pyz = PYZ(a.pure)

exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.datas,
    [],
    name='TeleGate',
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    upx_exclude=[],
    runtime_tmpdir=None,
    console=False,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
    icon=str(ROOT / 'assets' / 'icon.ico'),
    version=str(ROOT / 'assets' / 'version_info.txt'),
)
