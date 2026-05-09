# Hiddify TUN Manager

Portable Windows PyQt6 wrapper for launching HiddifyCli / sing-box in TUN mode.

## What is tracked

- Python wrapper sources
- PyInstaller spec
- UI assets
- PowerShell core runner scripts in `manager_data/scripts`
- Original bundled bytecode required by the wrapper

## What is intentionally not tracked

- `manager_data/settings.json`
- subscription URLs
- generated VPN profiles
- logs/cache/rule sets
- bundled Hiddify runtime binaries
- `build` / `dist` output archives

Those files are local machine state and may contain secrets.

## Build

```powershell
py -3.11 -m PyInstaller --noconfirm --clean HiddifyTunManager.spec
```

After build, copy local `manager_data/scripts` and a valid local `manager_data/HiddifyRuntime` into the dist folder before packaging.
