<p align="center">
  <img src="nordbuds.png" width="96" alt="Nord Buds Widget icon">
</p>

<h1 align="center">Nord Buds Widget</h1>

<p align="center">
  A Windows desktop widget for <b>OnePlus Nord Buds 4</b>. Change noise control, EQ and other
  earbud settings from your PC, without the HeyMelody phone app.
</p>

<p align="center">
  <img src="docs/widget-expanded.png" width="340" alt="Expanded widget: battery, noise control and audio effects">
  &nbsp;&nbsp;
  <img src="docs/widget-compact.png" width="226" alt="Compact desktop card">
</p>
<p align="center"><sub>The expanded panel and the compact card that sits on the desktop</sub></p>
<p align="center">
  <img src="docs/flyout.png" width="230" alt="Native quick panel above the tray icon">
  &nbsp;&nbsp;
  <img src="docs/toast.png" width="300" alt="Connect toast with the battery levels">
</p>
<p align="center"><sub>The quick panel that opens above the tray icon, and the connect toast</sub></p>
<p align="center">
  <img src="docs/widget-this-pc.png" width="360" alt="In-ear detection in the earbuds and the PC-only switch">
</p>
<p align="center"><sub>In-ear detection in the earbuds, and the PC-only switch that leaves the phone alone</sub></p>

---

## Features

- **Battery**: left, right and case.
- **Connect toast**: a **Nord Buds Widget** notification with the battery levels of both earbuds and the case when the earbuds connect. Levels that aren't available (a closed case, for example) are left out, and the notification is shown anyway. Turn it off with `"notify_connect": false` in `%APPDATA%\NordBudsWidget\settings.json`.
- **Noise control**: Noise cancelling, Transparency or Off.
- **Audio effects**: EQ presets (Balanced, Serenade, Bass), a 10-band custom EQ, and the BassWave bass level.
- **Devices**: see which devices are connected. **Disconnect this PC** so your phone can take the earbuds, or **Connect to this PC** to get them back.
- **Find my earbuds**: play a sound on the buds. A warning toast appears first and the alert starts a few seconds later, so the volume can be turned down in time; it stops on its own after 30 s.
- **Settings**: game mode, in-ear detection (stored in the earbuds, so it applies to your phone too), dual connection.
- **Desktop widget**: a small card sits on the desktop behind your apps and expands when clicked. It starts when you sign in.
- **Smooth unfold**: the card widens into a bar, the bar drops into the full panel, and closing walks the same path back. **Esc** or a click away folds it, and a click away mid-open turns the flight around instead of finishing it.
- **Taskbar icon**: the widget's icon lives in the notification area. **Left click** opens a native quick panel (EarTrumpet-style) right above the icon: battery, noise control, EQ presets, find-my-earbuds and connect/disconnect this PC. **Right click** opens a menu with the same controls, **Show desktop card** and a **Close the app (force)** item that always works, even if the card is stuck. This is the only way to exit the app completely.
- **In-ear detection on this PC**: taking an earbud out makes the firmware re-register its media link, which sometimes presses play on a paused session. This PC-only switch follows the buds' wear events without changing the earbuds' own setting: on, it pauses the rogue play (and pauses when a bud comes out); off, it keeps playback exactly as you left it, undoing the firmware's pause/resume on this PC. Your phone keeps its own in-ear behaviour either way. Change it with the switch in the panel's **This PC** card, the tray menu, or `"pause_on_remove": false` in `%APPDATA%\NordBudsWidget\settings.json`.

Other OnePlus, OPPO and realme earbuds that use HeyMelody may work too, but only Nord Buds 4 has been tested.

## Requirements

- Windows 10 or 11
- [Python 3.9+](https://www.python.org/downloads/windows/). It uses the standard library only, so there's nothing to `pip install`.
- Microsoft Edge (preinstalled on Windows) or Google Chrome
- The earbuds paired with the PC in **Settings → Bluetooth**

## Install

1. Download **NordBudsWidget-v2.0.zip** from the [latest release](https://github.com/akashlr92/NordBudsWidget/releases/latest), unzip it and open the `NordBudsWidget` folder. Or clone the repo:

   ```powershell
   git clone https://github.com/akashlr92/NordBudsWidget.git
   cd NordBudsWidget
   ```

2. Run the installer. It installs for the current user only and needs no admin rights:

   ```powershell
   powershell -NoProfile -ExecutionPolicy Bypass -File .\install.ps1
   ```

   Every line should show `[ok]`. Optional switches:
   - `-NoStartup`: don't start at sign-in
   - `-NoLaunch`: don't start the widget after installing

The installer copies the app to `%USERPROFILE%\NordBudsWidget` and creates **Nord Buds Widget** shortcuts on the Desktop, in the Start menu and in Startup.

> Using Claude Code? Open it in this folder and ask it to *"install the widget following INSTALL_WITH_CLAUDE_CODE.md"*.

### Pairing tips

1. Put the buds in the case with the lid open.
2. Hold the case button until the light flashes.
3. Choose **Add device** on the PC.
4. Turn off Bluetooth on your phone first, or the buds reconnect to the phone.

## Use

- The **card** sits at the **top right of the desktop, behind open apps**. Press **Win + D** to see it. **Click** it to expand: the card widens into a bar, then drops into the full panel. **Click elsewhere** or press **Esc** to shrink it. **Drag** it to move it. Its **X** closes just the card; the widget keeps running in the tray, and **Show desktop card** brings it back.
- The **Nord Buds Widget** shortcut starts the widget. If it is already running, the shortcut stays quiet: the card and the tray icon are already there.
- The **taskbar icon** (next to the clock) opens the **quick panel** right above the icon on a left click - a native dark flyout, like EarTrumpet's: the battery levels, noise control, EQ presets, the find-my-earbuds switch and a connect/disconnect button. Click anywhere else, press **Esc** or click the icon again to close it. On a right click the icon offers **Show desktop card** (brings the card back after you closed it), the battery status, noise control, EQ, find-my-earbuds, in-ear detection (this PC) and **Close the app (force)** - that last item always works, even if the card is frozen. This is the only way to exit the app completely.

## Uninstall

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File "$env:USERPROFILE\NordBudsWidget\uninstall.ps1"
```

Add `-KeepSettings` to keep `%APPDATA%\NordBudsWidget`, which holds the widget's position, its log and its browser profile.

## Troubleshooting

| Symptom | Fix |
|---|---|
| "Not connected to this PC" | The buds are in the closed case, asleep or connected elsewhere. Take them out, or press **Connect to this PC**. |
| "Earbuds are not answering" | Turn Bluetooth off and on on the PC. Close HeyMelody or the widget on any other device connected to the buds. **Refresh** retries at once. |
| `WSA 10048` in the log | Another program holds the buds' control channel, such as a second copy of the widget. Close it. |
| Widget is off-screen | Delete `%APPDATA%\NordBudsWidget\settings.json` and start it again. |
| A stray "Nord Buds 4" window in the taskbar | A crashed or half-started run left its Edge window behind. Restart the widget — the startup now closes leftover windows itself. |
| Shortcut has a blank icon | Run `install.ps1` again, then press **F5** on the desktop. |
| Connect toast doesn't appear | Check Windows notifications: Focus Assist / Do Not Disturb and **Settings → System → Notifications → Nord Buds Widget** can hide it. The reason for a failed toast is in the log. |

The log is at `%APPDATA%\NordBudsWidget\widget.log`.

## How it works

| File | Role |
|---|---|
| `nordbuds_widget.pyw` | Opens the earbuds' RFCOMM control service `0000079A-D102-11E1-9B23-00025B00A5A5`, the same one HeyMelody uses, and speaks the OPPO/OnePlus frame protocol. It serves the UI on `127.0.0.1` with a random port and token, shows it as a desktop-layer card (Edge app mode), animates the card into the full panel by moving the window region, keeps a taskbar tray icon whose left click opens a native GDI quick panel above the icon (EarTrumpet-style flyout) whose right click opens a menu with the same controls plus a force close, and keeps the PC's media in step with the buds' in-ear events, with a PC-only switch to ignore them entirely. |
| `nordbuds_ui.html` | The widget's interface: compact card and expanded view. |
| `bt_audio.py` | Connects or disconnects the PC's Bluetooth audio through the Windows audio stack. No admin needed. |
| `desk_colors.py` | Samples the screen behind the card's corners so the rounded corners blend in. |
| `make_icon.py` | Redraws `nordbuds.ico` and `nordbuds.png`. |
| `install.ps1` / `uninstall.ps1` | Per-user install and removal. |

### Limitations

- The Nord Buds 4 firmware ignores the "switch to device" command, so the widget can't move the buds straight to your phone. It can disconnect **this PC** instead and keep it off for 2 minutes, which lets the other device take over.
- Only one copy of the widget can talk to the buds at a time.

## Credits

The protocol is based on community reverse engineering of OPPO/OnePlus earbuds, including the
[Gadgetbridge](https://codeberg.org/Freeyourgadget/Gadgetbridge) and
[BudsLink](https://github.com/maniacx/BudsLink) projects.

## License

[MIT](LICENSE) © 2026 Akash L R

## Disclaimer

This is an unofficial hobby project. It isn't affiliated with or endorsed by OnePlus or OPPO.
"OnePlus", "Nord Buds" and "HeyMelody" are trademarks of their owners. Use at your own risk.
