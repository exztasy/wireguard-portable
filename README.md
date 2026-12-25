# WireGuard Portable (Windows + Moonlight)

A zero-install, single-executable **portable WireGuard desktop client for Windows** written in pure Go (`CGO_ENABLED=0`), built specifically for connecting **Moonlight** to a remote gaming desktop from any Windows PC (including USB drives and locked-down machines).

## Key Features

- **Truly Portable, Zero Installation**: Runs straight from any folder or USB drive. No MSI installer, no permanent Windows Services, no registry clutter. All profiles (`.conf` + metadata) and settings live in `./data/` alongside the executable.
- **Dual-Mode Moonlight Compatibility**:
  - **Wintun VPN Mode (Full / Split Tunnel)** — Uses official `wireguard-go` + signed `wintun.dll` + Windows IP Helper API (`winipcfg`) to create an ephemeral Layer-3 network adapter. Lowest possible latency for Moonlight; connects directly to your remote gaming PC's WireGuard/LAN IP and cleanly tears down the virtual adapter and temporary routes on disconnect/exit. Includes automatic `/32` endpoint bypass routing to prevent `0.0.0.0/0` routing loops and 1-click UAC relaunch.
  - **Moonlight Relay Mode (No-Admin Required)** — Runs `wireguard-go` + `gVisor` netstack 100% in userspace with **zero Administrator rights or kernel drivers**. Automatically forwards all Moonlight/Sunshine TCP & UDP ports (`47984`, `47989`, `47990`, `48010` TCP; `47998`, `47999`, `48000`, `48002`, `48010` UDP — with configurable port offset) from `127.0.0.1` (or `127.0.0.2`) directly to your remote gaming PC over WireGuard, plus an optional local SOCKS5 proxy.
- **Native Windows Desktop GUI & System Tray**:
  - Hardware-accelerated Microsoft Edge **WebView2** desktop window with immersive Windows 10/11 dark title bar and Per-Monitor DPI awareness (automatically falls back to the default browser if WebView2 Runtime is missing).
  - Native **Win32 System Tray** icon with live color status (Emerald connected / Amber connecting / Slate idle), right-click quick-connect profile menu, 1-click **Copy Moonlight Host**, and minimize-to-tray so your tunnel stays alive while gaming.
- **Built-in Moonlight Host Latency Probe**: Tests TCP connectivity, measures live RTT latency (ms), and queries Sunshine/GameStream `/serverinfo` over the active tunnel.
- **Live Telemetry & Profile Manager**: Real-time Rx/Tx throughput graph, handshake timer, transfer totals, drag-and-drop `.conf` import, drop-in `./data/profiles/*.conf` USB auto-discovery, Curve25519 keypair generator, live `.conf` validator/editor, and streaming diagnostics log.

## Quick Start for Moonlight

### Option A: Full / Split-Tunnel (Wintun VPN — Recommended when you have Admin)
1. Run `wireguard-portable-windows-amd64.exe` from any folder or USB drive.
2. Drag-and-drop your WireGuard `.conf` file onto the window (or click **Import .conf**).
3. Enter your **Remote Gaming PC IP** (e.g., `10.0.0.1` or `192.168.1.50`) and select **Wintun VPN**.
4. Click **Connect** (if not elevated, click **Relaunch as Admin (UAC)**).
5. Open **Moonlight**, click **Add PC**, and enter your remote gaming PC's IP.

### Option B: Locked-Down PC (Moonlight Relay — Zero Admin Rights!)
1. Run `wireguard-portable-windows-amd64.exe` as a normal Windows user — no UAC prompt needed.
2. Import your `.conf` file, set **Remote Gaming PC IP** to your gaming desktop's VPN/LAN IP, and switch the mode toggle to **Moonlight Relay**.
3. Click **Connect** — all 9 Moonlight/Sunshine TCP & UDP ports are forwarded locally on `127.0.0.1`.
4. Click **Test Latency** to verify Sunshine responds over WireGuard.
5. Open **Moonlight**, click **Add PC Manually**, and enter `127.0.0.1` (use `127.0.0.2` if Sunshine is already installed locally on the client PC).

> **Tip for LTE / Hotel Wi-Fi**: Setting `MTU = 1380` and `PersistentKeepalive = 25` in your `.conf` helps avoid UDP video packet fragmentation and aggressive NAT timeouts during Moonlight sessions.

## Building from Source

Requires Go 1.26+ (zero CGO / no MinGW required).

### Cross-compile for Windows from Linux / macOS
```bash
# Downloads & SHA-256 verifies official signed wintun.dll (0.14.1) and embeds it into a single portable .exe
make windows          # dist/wireguard-portable-windows-amd64.exe
make windows-arm64    # dist/wireguard-portable-windows-arm64.exe
```

### Build natively on Windows (PowerShell)
```powershell
.\scripts\build-windows.ps1 -Arch amd64
```

### Run Tests
```bash
make test
```

## CLI Flags

| Flag | Description |
| --- | --- |
| `--portable-dir <path>` | Override portable data directory (defaults to `./data` next to the `.exe`) |
| `--connect <profile-id>` | Automatically connect the specified profile on launch |
| `--mode <wintun\|relay>` | Override tunnel mode for `--connect` |
| `--minimized` | Start hidden in the Windows System Tray |
| `--headless` | Run without a GUI window (serves authenticated local web UI only) |
| `--listen <addr>` | Local HTTP/SSE API listen address (default `127.0.0.1:0`) |
| `--debug` | Enable WebView2 developer tools |
