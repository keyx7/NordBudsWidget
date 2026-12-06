"""
Nord Buds Widget - control OnePlus Nord Buds 4 from Windows.

Backend: talks to the buds over the Bluetooth RFCOMM service HeyMelody uses
("oppointeraction", UUID 0000079A-D102-11E1-9B23-00025B00A5A5) with the community
reverse-engineered OPPO/OnePlus frame format (see Gadgetbridge and BudsLink):

    AA <len> 00 00 <cmd lo> <cmd hi> <seq> <payload len lo> <payload len hi> <payload...>

Frontend: nordbuds_ui.html, served on 127.0.0.1 (random port + secret token) and shown
in a Microsoft Edge "app" window. A left click on the tray icon opens a native quick
panel (Win32/GDI, EarTrumpet-style) right above the icon. Standard library only.
Run:  pythonw nordbuds_widget.pyw
"""
import collections
import ctypes
import collections
import ctypes.wintypes as wt
import json
import os
import secrets
import socket
import subprocess
import sys
import threading
import time
import urllib.parse
import urllib.request
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HERE = os.path.dirname(os.path.abspath(__file__))
APP_DIR = os.path.join(os.environ.get("APPDATA", os.path.expanduser("~")), "NordBudsWidget")
INSTANCE_FILE = os.path.join(APP_DIR, "instance.json")
CFG_PATH = os.path.join(APP_DIR, "settings.json")
LOG_PATH = os.path.join(APP_DIR, "widget.log")


def log(msg):
    """Append a line to widget.log (kept small); pythonw has no console, so this is our trace."""
    try:
        os.makedirs(APP_DIR, exist_ok=True)
        if os.path.exists(LOG_PATH) and os.path.getsize(LOG_PATH) > 200_000:
            os.replace(LOG_PATH, LOG_PATH + ".old")
        with open(LOG_PATH, "a", encoding="utf-8") as f:
            f.write(time.strftime("%Y-%m-%d %H:%M:%S ") + f"[{os.getpid()}] {msg}" + "\n")
    except Exception:
        pass


_frame_log_seen = {}


def log_unknown_frame(cmd, p):
    """Log a frame the widget does not understand, at most once a minute per kind, so new
    firmware events can be identified from widget.log without flooding it."""
    key = (cmd, p[0] if p else -1)
    now = time.time()
    if now - _frame_log_seen.get(key, 0) < 60:
        return
    _frame_log_seen[key] = now
    log(f"unhandled frame cmd={cmd:#06x} payload={bytes(p).hex() if p else ''}")


WINDOW_TITLE = "Nord Buds 4"

# ============================================================================= protocol

SERVICE_UUID = uuid.UUID("0000079A-D102-11E1-9B23-00025B00A5A5")


class C:
    HELLO = 0x0100
    PRODUCT = 0x0103
    FIRMWARE = 0x0105
    BATTERY = 0x0106
    GET_ANC = 0x010C
    GET_FEATURES = 0x010D
    GET_EQ = 0x010F
    GET_DEVICES = 0x0112
    GET_CUSTOM_EQ = 0x0122
    GET_BASS = 0x0124
    REPORT = 0x0204
    FIND_BUDS = 0x0400
    SET_FEATURE = 0x0403
    SET_ANC = 0x0404
    SET_EQ = 0x0406
    DEVICE_ACTION = 0x040B
    SET_CUSTOM_EQ = 0x0418
    SET_BASS = 0x041B
    FEATURE_EVENT = 0x0503
    EQ_EVENT = 0x0504
    CUSTOM_EQ_EVENT = 0x0506
    BASS_EVENT = 0x0508
    DEVICES_EVENT = 0x0512


MODE_OFF, MODE_ANC, MODE_TRANSPARENCY = "off", "anc", "transparency"
SET_MODE_BYTES = {MODE_OFF: 0x01, MODE_ANC: 0x02, MODE_TRANSPARENCY: 0x04}

EQ_PRESETS = {0: "Balanced", 1: "Serenade", 2: "Bass"}       # Nord Buds 4 "Sound Master EQ"

FEATURES = {0x06: "game_mode", 0x04: "in_ear", 0x11: "dual_connection", 0x1D: "dynamic_bass"}
FEATURE_IDS = {v: k for k, v in FEATURES.items()}

ACK_NAMES = {0x8400: "Find earbuds", 0x8403: "Setting", 0x8404: "Noise control", 0x8406: "Equalizer",
             0x840B: "Device", 0x8418: "Custom EQ", 0x841B: "BassWave"}


def s8(v):
    return v - 256 if v > 127 else v


def u8(v):
    return v & 0xFF


def decode_mode(v, hi=0):
    if v in (0x02, 0x10, 0x20, 0x40, 0x80):
        return MODE_ANC
    if v == 0x04 or (v == 0x00 and hi == 0x01):
        return MODE_TRANSPARENCY
    if v in (0x01, 0x08):
        return MODE_OFF
    return None


def make_frame(cmd, seq, payload=b""):
    n = len(payload)
    return bytes([0xAA, (n + 7) & 0xFF, 0, 0, cmd & 0xFF, (cmd >> 8) & 0xFF,
                  seq & 0xFF, n & 0xFF, (n >> 8) & 0xFF]) + bytes(payload)


def split_frames(buf):
    """Pop complete frames from a bytearray; returns list of (cmd, payload)."""
    out = []
    while True:
        start = buf.find(0xAA)
        if start < 0:
            buf.clear()
            return out
        if start:
            del buf[:start]
        if len(buf) < 9:
            return out
        plen = buf[7] | (buf[8] << 8)
        if len(buf) < 9 + plen:
            return out
        out.append((buf[4] | (buf[5] << 8), bytes(buf[9:9 + plen])))
        del buf[:9 + plen]


# ============================================================================= winsock (connect by UUID)

class _GUID(ctypes.Structure):
    _fields_ = [("d1", wt.DWORD), ("d2", wt.WORD), ("d3", wt.WORD), ("d4", ctypes.c_ubyte * 8)]


class _SOCKADDR_BTH(ctypes.Structure):
    _pack_ = 1
    _fields_ = [("family", wt.USHORT), ("btAddr", ctypes.c_ulonglong),
                ("serviceClassId", _GUID), ("port", wt.ULONG)]


_ws2 = ctypes.WinDLL("ws2_32")
_ws2.connect.argtypes = [ctypes.c_size_t, ctypes.c_void_p, ctypes.c_int]


def rfcomm_connect(mac_int):
    """Open an RFCOMM socket to the OPPO service; Windows resolves the channel via SDP."""
    s = socket.socket(socket.AF_BLUETOOTH, socket.SOCK_STREAM, socket.BTPROTO_RFCOMM)
    g = _GUID()
    ctypes.memmove(ctypes.byref(g), SERVICE_UUID.bytes_le, 16)
    addr = _SOCKADDR_BTH(32, mac_int, g, 0)
    if _ws2.connect(s.fileno(), ctypes.byref(addr), ctypes.sizeof(addr)) != 0:
        err = _ws2.WSAGetLastError()
        s.close()
        raise OSError(f"Bluetooth connect failed (WSA {err})")
    return s


class _SYSTEMTIME(ctypes.Structure):
    _fields_ = [(n, wt.WORD) for n in ("y", "m", "dow", "d", "h", "mi", "s", "ms")]


class _BT_DEVICE_INFO(ctypes.Structure):
    _fields_ = [("dwSize", wt.DWORD), ("Address", ctypes.c_ulonglong), ("ulClassofDevice", wt.ULONG),
                ("fConnected", wt.BOOL), ("fRemembered", wt.BOOL), ("fAuthenticated", wt.BOOL),
                ("stLastSeen", _SYSTEMTIME), ("stLastUsed", _SYSTEMTIME), ("szName", wt.WCHAR * 248)]


try:
    _bthprops = ctypes.WinDLL("bthprops.cpl")
except OSError:
    _bthprops = None


def pc_connected(mac_int):
    """True/False if Windows reports the buds connected to this PC; None if unknown."""
    if not _bthprops:
        return None
    info = _BT_DEVICE_INFO()
    info.dwSize = ctypes.sizeof(info)
    info.Address = mac_int
    if _bthprops.BluetoothGetDeviceInfo(None, ctypes.byref(info)) != 0:
        return None
    return bool(info.fConnected)


def bluetooth_on():
    """False when this PC has no Bluetooth radio switched on, None when that is unknown."""
    if not _bthprops:
        return None
    try:
        size, radio = wt.DWORD(ctypes.sizeof(wt.DWORD)), wt.HANDLE()
        _bthprops.BluetoothFindFirstRadio.restype = wt.HANDLE
        find = _bthprops.BluetoothFindFirstRadio(ctypes.byref(size), ctypes.byref(radio))
        if not find:
            return False
        _bthprops.BluetoothFindRadioClose(wt.HANDLE(find))
        ctypes.WinDLL("kernel32").CloseHandle(radio)
        return True
    except Exception:
        return None


def find_buds():
    """Return the MAC (int) of the first paired device exposing the OPPO service, else None."""
    ps = ("Get-PnpDevice | Where-Object { $_.InstanceId -like "
          "'BTHENUM\\{0000079A-D102-11E1-9B23-00025B00A5A5}*' } | "
          "ForEach-Object { $_.InstanceId }")
    try:
        out = subprocess.run(["powershell", "-NoProfile", "-Command", ps], capture_output=True,
                             text=True, encoding="utf-8", errors="replace", timeout=25,
                             creationflags=0x08000000).stdout
    except Exception:
        return None
    for line in out.splitlines():
        mac = line.strip().rsplit("&", 1)[-1].split("_")[0]        # ...&AABBCCDDEEFF_C00000000
        if len(mac) == 12:
            try:
                return int(mac, 16)
            except ValueError:
                pass
    return None


# ============================================================================= windows toast

TOAST_AUMID = "NordBuds.Widget"                              # our own app id: the toast is signed
POWERSHELL_AUMID = r"{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}\WindowsPowerShell\v1.0\powershell.exe"
_toast_app = [None]                                         # None: not tried, True: custom id, False: fallback


def _toast_app_id():
    """Register the toast sender in HKCU so Windows shows "Nord Buds Widget" (with its icon)
    instead of Windows PowerShell. This is what Chrome does; no shortcut needed."""
    if _toast_app[0] is not None:
        return TOAST_AUMID if _toast_app[0] else POWERSHELL_AUMID
    try:
        import winreg
        key = winreg.CreateKeyEx(winreg.HKEY_CURRENT_USER,
                                 "SOFTWARE\\Classes\\AppUserModelId\\" + TOAST_AUMID,
                                 0, winreg.KEY_SET_VALUE)
        icon = os.path.join(HERE, "nordbuds.ico")
        if not os.path.exists(icon):
            icon = os.path.join(HERE, "nordbuds.png")
        with key:
            winreg.SetValueEx(key, "DisplayName", 0, winreg.REG_SZ, "Nord Buds Widget")
            winreg.SetValueEx(key, "IconUri", 0, winreg.REG_SZ, icon)
        _toast_app[0] = True
    except Exception as e:
        log(f"toast app registration failed: {e}")
        _toast_app[0] = False
    return TOAST_AUMID if _toast_app[0] else POWERSHELL_AUMID


def _send_toast(xml):
    """Show a Windows toast through PowerShell's built-in WinRT bindings. Nothing to install;
    the toast is signed as Nord Buds Widget once the app id is registered."""
    import base64
    aumid = _toast_app_id()
    ps = (
        "[Windows.UI.Notifications.ToastNotificationManager,Windows.UI.Notifications,"
        "ContentType=WindowsRuntime]|Out-Null;"
        "[Windows.Data.Xml.Dom.XmlDocument,Windows.Data.Xml.Dom.XmlDocument,"
        "ContentType=WindowsRuntime]|Out-Null;"
        "$x=New-Object Windows.Data.Xml.Dom.XmlDocument;"
        "$x.LoadXml('" + xml.replace("'", "''") + "');"
        "$t=New-Object Windows.UI.Notifications.ToastNotification $x;"
        "[Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier('"
        + aumid + "').Show($t)"
    )
    cmd = base64.b64encode(ps.encode("utf-16-le")).decode("ascii")
    try:
        r = subprocess.run(["powershell", "-NoProfile", "-EncodedCommand", cmd],
                           capture_output=True, text=True, encoding="utf-8", errors="replace",
                           timeout=25, creationflags=0x08000000)
        if r.returncode != 0:
            log(f"toast failed: {(r.stderr or r.stdout).strip()[:300]}")
    except Exception as e:
        log(f"toast error: {e}")


_last_notify = [0.0]


def notify_connected(battery):
    """Toast when the earbuds connect: battery of both buds and the case. Missing parts are
    simply left out and the toast is still shown. Runs in a worker thread. Turn it off with
    "notify_connect": false in settings.json."""
    if time.time() - _last_notify[0] < 1:              # guard against a duplicate send
        return
    if not load_cfg().get("notify_connect", True):
        return
    parts = []                                         # (label, level, charging)
    for key, label in (("left", "Left"), ("case", "Case"), ("right", "Right")):
        v = battery.get(key)
        if not v or v.get("stale"):                    # case closed: last known level is stale
            continue
        parts.append((label, int(v.get("level", 0)), bool(v.get("charging"))))
    _last_notify[0] = time.time()

    lines = (" · ".join(f"{label} {lvl}%{' ⚡' if chg else ''}" for label, lvl, chg in parts)
             or "Battery level not available yet")
    log(f"toast: {lines}")                             # keep the log in step with what Windows showed
    icon = urllib.parse.quote(os.path.join(HERE, "nordbuds.png").replace("\\", "/"), safe="/:")
    xml = ('<toast><visual><binding template="ToastGeneric">'
           '<text>Earbuds connected</text>'
           f'<text>{lines}</text>'
           f'<image placement="appLogoOverride" src="file:///{icon}" hint-crop="circle"/>'
           '</binding></visual></toast>')
    _send_toast(xml)


def notify_find_warning():
    """Heads-up before the find-my-earbuds alert: it plays loudly, so the toast gives the user
    a few seconds to turn the volume down. Runs in a worker thread; BudsLink sends the find
    command after the same short delay."""
    icon = urllib.parse.quote(os.path.join(HERE, "nordbuds.png").replace("\\", "/"), safe="/:")
    log("toast: find-my-earbuds volume warning")
    xml = ('<toast><visual><binding template="ToastGeneric">'
           '<text>Find my earbuds</text>'
           '<text>The alert plays loudly in the earbuds. Turn the volume down — it starts in a few seconds.</text>'
           f'<image placement="appLogoOverride" src="file:///{icon}" hint-crop="circle"/>'
           '</binding></visual></toast>')
    _send_toast(xml)


# ============================================================================= media on this PC

VK_MEDIA_PLAY_PAUSE = 0xB3
KEYEVENTF_KEYUP, INPUT_KEYBOARD = 0x0002, 1

# Resident media watcher/controller: one PowerShell process that polls the media session
# every 150 ms, prints transitions, and accepts "pause" / "play" / "quit" commands on a
# loopback UDP port via WinRT TryPauseAsync/TryPlayAsync (idempotent — never toggles the
# wrong way). Auto-exits if the parent Python process disappears.
_WATCH_PS_TMPL = (
    "[Windows.Media.Control.GlobalSystemMediaTransportControlsSessionManager,"
    "Windows.Media.Control,ContentType=WindowsRuntime]|Out-Null;"
    "Add-Type -AssemblyName System.Runtime.WindowsRuntime;"
    "$asTaskGen=([System.WindowsRuntimeSystemExtensions].GetMethods()|"
    "?{$_.Name -eq 'AsTask' -and $_.GetParameters().Count -eq 1"
    " -and $_.GetParameters()[0].ParameterType.Name -eq 'IAsyncOperation`1'})[0];"
    "$t=$asTaskGen.MakeGenericMethod([Windows.Media.Control"
    ".GlobalSystemMediaTransportControlsSessionManager]).Invoke($null,@("
    "[Windows.Media.Control.GlobalSystemMediaTransportControlsSessionManager]::RequestAsync()));"
    "$t.Wait(8000)|Out-Null;"
    "$mgr=$t.Result;"
    "$asTaskBool=$asTaskGen.MakeGenericMethod([bool]);"
    "$udp=New-Object System.Net.Sockets.UdpClient("
    "(New-Object System.Net.IPEndPoint([System.Net.IPAddress]::Loopback,0)));"
    "$port=([System.Net.IPEndPoint]$udp.Client.LocalEndPoint).Port;"
    "[Console]::Out.WriteLine('port='+$port);[Console]::Out.Flush();"
    "$ep=New-Object System.Net.IPEndPoint([System.Net.IPAddress]::Loopback,0);"
    "function Stat{"
    "$p=$false;$any=$false;"
    "foreach($x in $mgr.GetSessions()){$any=$true;"
    "if($x.GetPlaybackInfo().PlaybackStatus.ToString() -eq 'Playing'){$p=$true}};"
    "if(-not $any){return 'None'};if($p){return 'Playing'};return 'Paused'};"
    "$prev='';$ticks=0;"
    "while($true){"
    "while($udp.Available -gt 0){"
    "$cmd=[Text.Encoding]::UTF8.GetString($udp.Receive([ref]$ep)).Trim();"
    "if($cmd -eq 'quit'){$udp.Close();exit 0}"
    "elseif($cmd -eq 'pause'){"
    "foreach($x in $mgr.GetSessions()){"
    "if($x.GetPlaybackInfo().PlaybackStatus.ToString() -eq 'Playing'){"
    "$pt=$asTaskBool.Invoke($null,@($x.TryPauseAsync()));"
    "if($pt){$pt.Wait(1000)|Out-Null}}}"
    "}elseif($cmd -eq 'play'){"
    "$cur=$mgr.GetCurrentSession();"
    "if(-not $cur){foreach($x in $mgr.GetSessions()){"
    "if($x.GetPlaybackInfo().PlaybackStatus.ToString() -eq 'Paused'){$cur=$x;break}}};"
    "if($cur -and $cur.GetPlaybackInfo().PlaybackStatus.ToString() -ne 'Playing'){"
    "$pt=$asTaskBool.Invoke($null,@($cur.TryPlayAsync()));"
    "if($pt){$pt.Wait(1000)|Out-Null}}}"
    "};"
    "$s=Stat;"
    "if($s -ne $prev){"
    "[Console]::Out.WriteLine(([DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds()).ToString()+' media='+$s);"
    "[Console]::Out.Flush();$prev=$s};"
    "$ticks++;if($ticks -ge 30){$ticks=0;try{[void][System.Diagnostics.Process]::GetProcessById(__PPID__)}catch{break}};"
    "Start-Sleep -Milliseconds 150};"
    "$udp.Close()"
)


class _KEYBDINPUT(ctypes.Structure):
    _fields_ = [("wVk", wt.WORD), ("wScan", wt.WORD), ("dwFlags", wt.DWORD), ("time", wt.DWORD),
                ("dwExtraInfo", ctypes.c_size_t)]


class _MOUSEINPUT(ctypes.Structure):
    """The union's largest member: without it the struct size differs from the real INPUT and
    SendInput rejects the call with ERROR_INVALID_PARAMETER."""
    _fields_ = [("dx", wt.LONG), ("dy", wt.LONG), ("mouseData", wt.DWORD), ("dwFlags", wt.DWORD),
                ("time", wt.DWORD), ("dwExtraInfo", ctypes.c_size_t)]


class _INPUT_UNION(ctypes.Union):
    _fields_ = [("mi", _MOUSEINPUT), ("ki", _KEYBDINPUT)]


class _INPUT(ctypes.Structure):
    _fields_ = [("type", wt.DWORD), ("u", _INPUT_UNION)]


_media_user32 = ctypes.WinDLL("user32")
_media_user32.SendInput.argtypes = [wt.UINT, ctypes.POINTER(_INPUT), ctypes.c_int]


def media_toggle():
    """Press the global play/pause media key: playing media stops, paused media resumes.
    Callers check the current state first, so this is a pause or a play as needed."""
    try:
        press, release = _INPUT(), _INPUT()
        press.type = release.type = INPUT_KEYBOARD
        press.u.ki = _KEYBDINPUT(VK_MEDIA_PLAY_PAUSE, 0, 0, 0, 0)
        release.u.ki = _KEYBDINPUT(VK_MEDIA_PLAY_PAUSE, 0, KEYEVENTF_KEYUP, 0, 0)
        arr = (_INPUT * 2)(press, release)
        if not _media_user32.SendInput(2, arr, ctypes.sizeof(_INPUT)):
            log("media key: SendInput was blocked")
    except Exception as e:
        log(f"media key failed: {e}")


_MEDIA_PS = (
    "[Windows.Media.Control.GlobalSystemMediaTransportControlsSessionManager,"
    "Windows.Media.Control,ContentType=WindowsRuntime]|Out-Null;"
    "Add-Type -AssemblyName System.Runtime.WindowsRuntime;"
    "$asTask=([System.WindowsRuntimeSystemExtensions].GetMethods()|"
    "?{$_.Name -eq 'AsTask' -and $_.GetParameters().Count -eq 1"
    " -and $_.GetParameters()[0].ParameterType.Name -eq 'IAsyncOperation`1'})[0];"
    "$t=$asTask.MakeGenericMethod([Windows.Media.Control"
    ".GlobalSystemMediaTransportControlsSessionManager]).Invoke($null,@("
    "[Windows.Media.Control.GlobalSystemMediaTransportControlsSessionManager]::RequestAsync()));"
    "$t.Wait(8000)|Out-Null;"
    "$p=$false;"
    "foreach($x in $t.Result.GetSessions()){"
    "if($x.GetPlaybackInfo().PlaybackStatus.ToString() -eq 'Playing'){$p=$true}};"
    "Write-Output ('playing=' + $p)"
)


def _media_playing_query():
    """Ask Windows (WinRT through PowerShell, same route as the toasts) whether any media
    session is currently playing. True/False; None when Windows will not say."""
    import base64
    cmd = base64.b64encode(_MEDIA_PS.encode("utf-16-le")).decode("ascii")
    try:
        r = subprocess.run(["powershell", "-NoProfile", "-EncodedCommand", cmd],
                           capture_output=True, text=True, encoding="utf-8", errors="replace",
                           timeout=14, creationflags=0x08000000)
        if r.returncode == 0:
            return "playing=True" in (r.stdout or "")
        log(f"media query failed: {(r.stderr or r.stdout or '').strip()[:200]}")
    except Exception as e:
        log(f"media query error: {e}")
    return None


_media_cache = [0.0, None]                                  # [answered_at, result]
_media_watcher = None


class MediaWatcher(threading.Thread):
    """Keeps one PowerShell process alive that reports media play/pause transitions with
    timestamps and accepts explicit pause/play commands over loopback UDP."""

    def __init__(self):
        super().__init__(daemon=True)
        self.proc = None
        self.port = None
        self._udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.status = None                                  # True playing, False paused, None no sessions
        self.seen_at = 0.0
        self.ready = False
        self.history = collections.deque(maxlen=32)         # [(ts, status), ...]
        self._lock = threading.Lock()
        self._stop_evt = threading.Event()

    def run(self):
        import base64
        ps = _WATCH_PS_TMPL.replace("__PPID__", str(os.getpid()))
        cmd = base64.b64encode(ps.encode("utf-16-le")).decode("ascii")
        while not self._stop_evt.is_set():
            try:
                proc = subprocess.Popen(
                    ["powershell", "-NoProfile", "-EncodedCommand", cmd],
                    stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                    text=True, encoding="utf-8", errors="replace", bufsize=1,
                    creationflags=0x08000000)
            except Exception as e:
                log(f"media watcher: failed to start: {e}")
                return
            with self._lock:
                self.proc = proc
                self.port = None
                self.ready = False
            log("media watcher: started")
            for line in proc.stdout:
                line = line.strip()
                if not line:
                    continue
                if line.startswith("port="):
                    try:
                        p = int(line.split("=", 1)[1])
                        with self._lock:
                            self.port = p
                    except ValueError:
                        pass
                    continue
                state = line.rsplit(" ", 1)[-1]
                if state == "media=Playing":
                    new_status = True
                elif state == "media=Paused":
                    new_status = False
                elif state == "media=None":
                    new_status = None
                else:
                    continue
                now = time.time()
                with self._lock:
                    self.status = new_status
                    self.seen_at = now
                    self.ready = True
                    self.history.append((now, new_status))
                log(f"media watch: {line}")
            log("media watcher: exited")
            with self._lock:
                if self.proc is proc:
                    self.proc = None
                    self.port = None
                    self.ready = False
            if self._stop_evt.is_set():
                break
            time.sleep(2.0)

    def send_cmd(self, cmd):
        """Send 'pause' or 'play' to the resident PowerShell SMTC controller."""
        with self._lock:
            port = self.port
            proc = self.proc
            if not port or not proc or proc.poll() is not None or not self.ready:
                return False
        try:
            self._udp.sendto(cmd.encode("ascii"), ("127.0.0.1", port))
            return True
        except OSError:
            return False

    def was_playing_before(self, window=1.2):
        """Return the last known non-None media state strictly before `now - window`.
        Ignores transient None states and recent transitions inside the window."""
        now = time.time()
        cutoff = now - window
        with self._lock:
            if not self.ready:
                return None
            for ts, st in reversed(self.history):
                if st is None:
                    continue
                if ts <= cutoff:
                    return st
            # Every non-None entry happened inside the window (e.g. None -> Playing on a
            # rogue firmware toggle); before the window nothing was playing.
            return False

    def stop(self):
        self._stop_evt.set()
        with self._lock:
            port = self.port
            proc = self.proc
        if port:
            try:
                self._udp.sendto(b"quit", ("127.0.0.1", port))
            except OSError:
                pass
        if proc and proc.poll() is None:
            try:
                proc.terminate()
            except Exception:
                pass
        try:
            self._udp.close()
        except OSError:
            pass


def media_playing():
    """Is any media session playing on this PC right now? The resident watcher answers
    instantly; until it boots (or if PowerShell is missing) a cached one-shot query runs."""
    w = _media_watcher
    if w is not None and w.is_alive() and w.ready:
        return w.status
    if time.time() - _media_cache[0] < 1.0:
        return _media_cache[1]
    r = _media_playing_query()
    _media_cache[0], _media_cache[1] = time.time(), r
    return r


def media_pause():
    """Idempotently pause any playing Windows media session (never starts a paused one)."""
    w = _media_watcher
    if w is not None and w.send_cmd("pause"):
        return True
    if _media_playing_query() is True:
        media_toggle()
        return True
    return False


def media_play():
    """Idempotently resume the current Windows media session (never pauses a playing one)."""
    w = _media_watcher
    if w is not None and w.send_cmd("play"):
        return True
    if _media_playing_query() is False:
        media_toggle()
        return True
    return False


# ============================================================================= link

NO_ANSWER = "no-answer"


def _worn_value(v):
    """Decode the wear-state byte of one component. Older OPPO/OnePlus models report 0x00 for
    "out of the ear" and 0x01 for "in" (BudsLink). The Nord Buds 4 Pro reports flag bits
    instead: 0x07 in the ear, 0x05 out, 0x04 for the case -- the wear flag is bit 0x02."""
    if v >= 2:
        return bool(v & 0x02)
    return v == 1


def fresh_state():
    return {
        "connected": False, "searching": True, "error": None, "firmware": None, "product": None,
        "battery": {}, "mode": None,
        "eq": None, "custom_eq": None, "bass": None,
        "features": {}, "devices": [], "finding": False,
        "pc_connected": None, "pc_busy": None, "release_until": None, "corner_colors": None,
        "bt_on": None,
        "wear": {},                                          # left/right: worn (in the ear)?
        # PC-only in-ear detection. It is stored here and never sent to the earbuds, so the
        # firmware setting shared with the phone stays as it is.
        "pause_on_remove": bool(load_cfg().get("pause_on_remove", True)),
        "toast": None, "toast_id": 0,
    }


class BudsLink(threading.Thread):
    """Keeps a connection to the buds open, parses replies/reports into `state`."""

    def __init__(self):
        super().__init__(daemon=True)
        self.mac = None
        self.sock = None
        self.seq = 0
        self.send_lock = threading.Lock()
        self.state_lock = threading.Lock()
        self.stop_evt = threading.Event()
        self.wake = threading.Event()
        self.state = fresh_state()
        self.version = 0
        self.find_timer = None
        self._find_gen = 0             # bumps on every find toggle: cancels a pending start
        self.last_rx = 0.0
        self.released = False          # user disconnected this PC on purpose: don't auto-reconnect
        self.hold_token = None
        self.silent = False            # the buds accept the link but do not answer
        self.silent_tries = 0
        self.pending_notify = False    # show the connect toast on the first battery reply
        self.conn_id = 0               # bumps on every connection: stale toast timers bail out
        self._pause_gen = 0            # bumps to invalidate pending media guards
        self._pause_before_out = None  # was music playing before the bud came out?
        self._guard_lock = threading.Lock()
        self._guard_target = None      # active guard's target state (True/False)
        self._guard_until = 0.0        # active guard's deadline
        self._guard_gen = 0            # bumps on every new guard or cancellation

    # ---------------------------------------------------------------- state helpers
    def snapshot(self):
        with self.state_lock:
            return json.loads(json.dumps(self.state))

    def update(self, **kw):
        with self.state_lock:
            self.state.update(kw)
            self.version += 1

    def toast(self, msg):
        with self.state_lock:
            self.state["toast"] = msg
            self.state["toast_id"] += 1

    # ---------------------------------------------------------------- sending
    def send(self, cmd, payload=b""):
        with self.send_lock:
            if not self.sock:
                return False
            self.seq = (self.seq + 1) & 0xFF
            try:
                self.sock.sendall(make_frame(cmd, self.seq, payload))
                time.sleep(0.03)
                return True
            except OSError:
                return False

    def query_all(self):
        self.send(C.BATTERY)
        self.send(C.GET_ANC, b"\x01\x01")
        self.send(C.GET_EQ)
        self.send(C.GET_CUSTOM_EQ)
        self.send(C.GET_BASS)
        ids = list(FEATURES)
        self.send(C.GET_FEATURES, bytes([len(ids)] + ids))
        self.send(C.GET_DEVICES)

    CONNECT_TOAST_DELAY = 3.0
    FIND_WARN_DELAY = 3.5                            # s before the loud find alert starts

    def _send_connect_toast(self, cid=None):
        """One toast per fresh connection: as soon as a battery reply arrives, or after a short
        wait if the buds stay quiet. A missing case level (or no levels at all) does not stop it."""
        if cid is not None and cid != self.conn_id:
            return                                    # a newer connection owns the toast now
        if not self.pending_notify:
            return
        self.pending_notify = False
        with self.state_lock:
            battery = json.loads(json.dumps(self.state["battery"]))
        threading.Thread(target=notify_connected, args=(battery,), daemon=True).start()

    # ---------------------------------------------------------------- wear (in-ear status)
    def _wear_event(self, p):
        """REPORT kind 0x02: in-ear status. BudsLink documents [0x02, count, comp, wear, ...],
        comp 1 = left, 2 = right, but the Nord Buds 4 firmware does not report "out of the ear"
        as 0x00 the way that project expects -- both buds always come back non-zero. The raw
        payloads are logged so the exact out-of-ear value can be decoded from a real session."""
        pairs = p[2:2 + p[1] * 2] if len(p) >= 3 and 1 <= p[1] <= 4 else p[2:]
        vals = {}
        for k in range(0, len(pairs) - 1, 2):
            who = {1: "left", 2: "right"}.get(pairs[k])
            if who:
                vals[who] = pairs[k + 1]
        if not vals:
            log(f"wear event: unrecognised layout {bytes(p).hex()}")
            return
        changed = {who: _worn_value(v) for who, v in vals.items()}
        log(f"wear event: {vals} -> {changed} (raw {bytes(p).hex()})")
        threading.Thread(target=self._wear_watch, args=(bytes(p).hex(),), daemon=True).start()
        with self.state_lock:
            wear = self.state["wear"]
            came_out = [who for who, worn in changed.items() if not worn and wear.get(who, True)]
            came_in = [who for who, worn in changed.items() if worn and not wear.get(who, True)]
            wear.update(changed)
            enabled = self.state["pause_on_remove"]
        now = time.time()
        if enabled:
            # PC in-ear detection is on: enforce the buds' wear state on this PC, including
            # the firmware's habit of pressing play after a removal or slight slip.
            if came_out:
                with self._guard_lock:
                    active_before = self._pause_before_out if self._guard_until > now else None
                if active_before is None:
                    self._pause_before_out = self._was_playing_at_out()
                else:
                    self._pause_before_out = active_before
            if came_in or all(wear.values()):
                self._cancel_pause_checks()        # buds back in the ears: native playback wins
                if came_in and self._pause_before_out is False:
                    # Music was paused when the bud came out -- keep it silent immediately
                    # through re-insertion too: the firmware likes to press play on any wear change.
                    self._arm_guard(False, duration=5.0)
                else:
                    self._cancel_guard()
                    self._pause_before_out = None
            elif came_out:
                if self._pause_before_out is False:
                    # Music was ALREADY paused before the bud slipped out: kill any rogue play
                    # immediately (~150 ms) instead of waiting 2+ seconds.
                    self._cancel_pause_checks()
                    self._arm_guard(False, duration=5.0)
                else:
                    self._cancel_guard()
                    self._arm_pause_checks("out")  # every removal re-arms, replacing older checks
        else:
            # PC in-ear detection is off: ignore the wear change on this PC. The firmware
            # still pauses/resumes on its own, so undo those changes and leave the user's
            # state alone. If a guard is already active (e.g. bud slipped out and back in
            # within a second), keep its original pre-event target instead of latching a
            # rogue play/pause!
            self._pause_before_out = None
            if came_out or came_in:
                with self._guard_lock:
                    target = self._guard_target if (self._guard_until > now and self._guard_target is not None) else None
                if target is None:
                    target = self._was_playing_at_out()
                if target is not None:
                    self._arm_guard(target, duration=5.0)

    def _playing_now(self):
        """Latest media state known to the resident watcher."""
        w = _media_watcher
        if w is not None and w.is_alive() and w.ready:
            return w.status
        return media_playing()

    def _was_playing_at_out(self):
        """Was music playing just before this wear event? Uses the MediaWatcher transition
        history so a firmware toggle within the last 1.2 s (or a brief None) doesn't fool us."""
        w = _media_watcher
        if w is not None and w.is_alive() and w.ready:
            st = w.was_playing_before(1.2)
            if st is not None:
                return st
        return media_playing()

    _wear_watch_busy = False

    def _wear_watch(self, raw):
        """Diagnostic: right after a wear event, see whether music starts playing on its own
        and log the raw payload next to it. One watcher at a time, so a burst of sensor events
        costs one query instead of ten."""
        if self._wear_watch_busy:
            return
        self._wear_watch_busy = True
        try:
            before = media_playing()
            time.sleep(3.5)
            after = media_playing()
            log(f"wear watch: raw={raw} before={before} after={after}"
                + ("  <-- MUSIC STARTED BY ITSELF" if before is False and after is True else ""))
        finally:
            self._wear_watch_busy = False

    def _arm_pause_checks(self, phase):
        """Check for a resumed session shortly after the change, then again once more in case
        the firmware's play arrives late. phase "out" enforces silence while a bud is out;
        phase "in" keeps music silent after re-insertion when it was paused at removal."""
        self._pause_gen += 1
        gen = self._pause_gen
        delay = load_cfg().get("pause_on_remove_delay", 2.2)
        try:
            delay = max(1.0, min(10.0, float(delay)))
        except (TypeError, ValueError):
            delay = 2.2
        for mult in (1, 2):
            t = threading.Timer(delay * mult, self._pause_check, args=(gen, phase))
            t.daemon = True
            t.start()

    def _cancel_pause_checks(self):
        self._pause_gen += 1                       # pending checks see a stale generation, quit

    def _pause_check(self, gen, phase):
        if gen != self._pause_gen:
            return                                 # a newer wear event owns the situation
        with self.state_lock:
            wear = dict(self.state["wear"])
            enabled = self.state["pause_on_remove"]
        if not enabled or not wear:
            return
        worn_all = all(wear.values())
        if (phase == "out" and worn_all) or (phase == "in" and not worn_all):
            return                                 # the buds moved on: the guard is stale
        playing = media_playing()
        log(f"pause check ({phase}): playing={playing} wear={wear}")
        if playing is not True:
            return                                 # silent (or Windows would not say): hands off
        with self.state_lock:                      # re-check after the query
            worn_now = all(self.state["wear"].get(k, True) for k in self.state["wear"])
            enabled_now = self.state["pause_on_remove"]
        if not enabled_now:
            return                                 # the PC switch went off mid-query
        if (phase == "out" and worn_now) or (phase == "in" and not worn_now):
            return
        log("in-ear (this PC): the firmware restarted media - pausing")
        media_pause()

    KEEP_WATCH_SECONDS = 5.0

    def _arm_guard(self, target, duration=None):
        """Hold playback at `target` (False=Paused, True=Playing) for `duration` seconds
        after a wear event, retrying idempotently until the firmware settles."""
        if duration is None:
            duration = self.KEEP_WATCH_SECONDS
        with self._guard_lock:
            self._guard_gen += 1
            gen = self._guard_gen
            self._guard_target = target
            self._guard_until = time.time() + duration
        threading.Thread(target=self._guard_loop, args=(gen, target, duration), daemon=True).start()

    def _cancel_guard(self):
        with self._guard_lock:
            self._guard_gen += 1
            self._guard_target = None
            self._guard_until = 0.0

    def _guard_loop(self, gen, target, duration):
        started = time.time()
        deadline = started + duration
        last_cmd_at = 0.0
        fallback_used = False
        while time.time() < deadline:
            with self._guard_lock:
                if gen != self._guard_gen:
                    return
            playing = self._playing_now()
            now = time.time()
            if now >= deadline:
                break
            if playing is not None and playing != target and now - last_cmd_at >= 0.45:
                if target is False:
                    log("in-ear guard: suppressing rogue playback -> pausing")
                    if now - started > 1.2 and not fallback_used and last_cmd_at > 0:
                        media_toggle()
                        fallback_used = True
                    else:
                        media_pause()
                else:
                    log("in-ear guard: restoring playback -> playing")
                    if now - started > 1.2 and not fallback_used and last_cmd_at > 0:
                        media_toggle()
                        fallback_used = True
                    else:
                        media_play()
                last_cmd_at = now
            time.sleep(0.15)
        with self._guard_lock:
            if gen == self._guard_gen:
                self._guard_target = None
                self._guard_until = 0.0
                self._pause_before_out = None

    # ---------------------------------------------------------------- actions (from UI)
    def _drop_link(self):
        with self.send_lock:
            if self.sock:
                try:
                    self.sock.close()
                except OSError:
                    pass

    def _pc(self, op):
        """Connect/disconnect this PC's audio links via Windows (frees the buds for other devices)."""
        try:
            import bt_audio
            if op == "disconnect":
                self.released = True
                self._drop_link()
                time.sleep(0.5)
                res = bt_audio.disconnect()
            else:
                self.released = False
                self.hold_token = None
                self.update(release_until=None)
                res = bt_audio.reconnect()
            if not res:
                self.toast("Windows couldn't find the earbuds' audio devices. Are they paired with this PC?")
            elif any(hr != 0 for _, hr in res):
                self.toast(f"Windows reported an error ({res[0][1]:#x}). Try again.")
        except Exception as e:                     # never let a COM error kill the service
            self.toast(f"Couldn't {op} this PC: {e}")
        for _ in range(30):                        # wait up to ~12 s for Windows to settle
            time.sleep(0.4)
            c = pc_connected(self.mac) if self.mac else None
            if c is not None and c == (op != "disconnect"):
                break
        self.update(pc_busy=None, pc_connected=pc_connected(self.mac) if self.mac else None)
        self.wake.set()
        if op == "disconnect":
            self._hold_released()

    HOLD_SECONDS = 120

    def _hold_released(self):
        """The buds re-page remembered devices and come straight back to this PC. Keep pushing
        them off for a while so another device can take the slot; then return to normal."""
        import bt_audio
        token = object()
        self.hold_token = token
        end = time.time() + self.HOLD_SECONDS
        self.update(release_until=end)
        while time.time() < end and self.released and self.hold_token is token:
            time.sleep(1)
            if pc_connected(self.mac):
                try:
                    bt_audio.disconnect()
                except Exception:
                    pass
        if self.hold_token is token:
            self.released = False
            self.update(release_until=None)
            self.wake.set()

    def act(self, a):
        t = a.get("type")
        if t == "pc":
            op = a["op"]
            if op not in ("connect", "disconnect"):
                raise ValueError(op)
            if self.mac is None:
                return {"ok": False, "error": "Earbuds not found"}
            self.update(pc_busy=op)
            threading.Thread(target=self._pc, args=(op,), daemon=True).start()
            return {"ok": True}
        if t == "cfg":                            # settings work with the buds disconnected
            if a.get("key") != "pause_on_remove":
                return {"ok": False, "error": "unknown setting"}
            on = bool(a["on"])
            self.update(pause_on_remove=on)
            self._cancel_pause_checks()           # a pending guard belongs to the old mode
            self._cancel_guard()
            self._pause_before_out = None
            cfg = load_cfg()
            cfg["pause_on_remove"] = on
            save_cfg(cfg)
            return {"ok": True}
        if not self.sock:
            if t == "refresh":                        # retry now instead of waiting
                self.wake.set()
                return {"ok": True}
            return {"ok": False, "error": "Earbuds not connected"}
        if t == "mode":
            m = a["mode"]
            self.send(C.SET_ANC, bytes([0x01, 0x01, SET_MODE_BYTES[m]]))
            self.update(mode=m)
            threading.Timer(0.4, lambda: self.send(C.GET_ANC, b"\x01\x01")).start()
        elif t == "eq":
            pid = int(a["id"])
            self.send(C.SET_EQ, bytes([pid]))
            self.update(eq=pid)
            threading.Timer(0.4, lambda: self.send(C.GET_EQ)).start()
        elif t == "custom_eq":
            ce = self.state.get("custom_eq")
            if not ce:
                return {"ok": False, "error": "Custom EQ not available"}
            if len(a["dbs"]) != len(ce["freqs"]):
                raise ValueError(f"custom EQ needs {len(ce['freqs'])} values")
            dbs = [max(ce["min"], min(ce["max"], int(v))) for v in a["dbs"]]
            name = ce["name"].encode("utf-8")
            p = bytearray([0x02, u8(ce["min"]), u8(ce["max"]), ce["id"], len(name)]) + name
            p.append(len(ce["freqs"]))
            for f, db in zip(ce["freqs"], dbs):
                p += bytes([f & 0xFF, (f >> 8) & 0xFF, u8(db)])
            self.send(C.SET_CUSTOM_EQ, bytes(p))
            with self.state_lock:
                self.state["custom_eq"]["dbs"] = dbs
            if self.state.get("eq") != ce["id"]:
                self.send(C.SET_EQ, bytes([ce["id"]]))
                self.update(eq=ce["id"])
        elif t == "bass":
            b = self.state.get("bass") or {"min": -5, "max": 5}
            lvl = max(b["min"], min(b["max"], int(a["level"])))
            self.send(C.SET_BASS, bytes([u8(b["min"]), u8(b["max"]), u8(lvl)]))
            with self.state_lock:
                self.state["bass"] = {**b, "level": lvl}
        elif t == "feature":
            fid = FEATURE_IDS[a["name"]]
            on = bool(a["on"])
            self.send(C.SET_FEATURE, bytes([fid, 1 if on else 0]))
            with self.state_lock:
                self.state["features"][a["name"]] = on
            ids = list(FEATURES)
            threading.Timer(0.5, lambda: self.send(C.GET_FEATURES, bytes([len(ids)] + ids))).start()
        elif t == "find":
            on = bool(a["on"])
            self._find_gen += 1                       # a newer toggle wins over a pending start
            gen = self._find_gen
            if self.find_timer:
                self.find_timer.cancel()
            if on:
                # Warn before the loud alert: the toast shows now, the buds start a few
                # seconds later, so the volume can be turned down in time.
                self.update(finding=True)
                threading.Thread(target=notify_find_warning, daemon=True).start()
                t = threading.Timer(self.FIND_WARN_DELAY, self._find_start, args=(gen,))
                t.daemon = True
                t.start()
            else:
                self.send(C.FIND_BUDS, b"\x00")       # stopping is immediate, no warning
                self.update(finding=False)
        elif t == "refresh":
            threading.Thread(target=self._refresh_or_reconnect, daemon=True).start()
        else:
            return {"ok": False, "error": "unknown action"}
        return {"ok": True}

    # ---------------------------------------------------------------- parsing
    def _battery(self, items):
        b = self.state["battery"]
        for k in range(0, len(items) - 1, 2):
            who = {1: "left", 2: "right", 3: "case"}.get(items[k])
            if not who:
                continue
            lvl, chg = items[k + 1] & 0x7F, bool(items[k + 1] & 0x80)
            if who == "case" and lvl == 0 and not chg:
                if "case" in b:
                    b["case"]["stale"] = True       # case closed / out of range: keep last known
                continue
            b[who] = {"level": lvl, "charging": chg}

    def _devices(self, p, pos, count):
        devs = []
        for _ in range(count):
            if pos + 10 > len(p):
                break
            mac = ":".join(f"{x:02X}" for x in reversed(p[pos:pos + 6]))
            elen, conn, flag, nlen = p[pos + 6], p[pos + 7], p[pos + 8], p[pos + 9]
            name = p[pos + 10:pos + 10 + nlen].decode("utf-8", "replace").rstrip("\0")
            devs.append({"mac": mac, "name": name or f"Device {mac[-5:]}",
                         "connected": conn in (1, 2), "current": bool(flag & 0x01),
                         "audio": bool(flag & 0x04)})
            pos = pos + 7 + elen if elen else pos + 10 + nlen
        devs.sort(key=lambda d: (not d["current"], not d["connected"], d["name"].lower()))
        self.state["devices"] = devs

    def _features(self, p, pos, count):
        for _ in range(count):
            if pos + 1 >= len(p):
                break
            name = FEATURES.get(p[pos])
            if name:
                self.state["features"][name] = p[pos + 1] == 1
            pos += 2

    def _custom_eq(self, p):
        if not p:
            return
        pos, count = 1, p[0]
        for _ in range(count):
            if pos + 5 > len(p):
                break
            sel, mn, mx, eid, nlen = p[pos], s8(p[pos + 1]), s8(p[pos + 2]), p[pos + 3], p[pos + 4]
            pos += 5
            name = p[pos:pos + nlen].decode("utf-8", "replace").rstrip("\0")
            pos += nlen
            bands = p[pos] if pos < len(p) else 0
            pos += 1
            freqs, dbs = [], []
            for _ in range(bands):
                if pos + 3 > len(p):
                    break
                freqs.append(p[pos] | (p[pos + 1] << 8))
                dbs.append(s8(p[pos + 2]))
                pos += 3
            self.state["custom_eq"] = {"id": eid, "name": name or "Custom", "min": mn, "max": mx,
                                       "freqs": freqs, "dbs": dbs}
            if sel:
                self.state["eq"] = eid
            break                                   # Nord Buds 4 exposes one custom slot

    def _refresh_or_reconnect(self):
        """Re-query everything; if the buds don't answer within 4 s the link is stale, so reconnect."""
        before = self.last_rx
        self.query_all()
        time.sleep(4)
        if self.last_rx <= before:
            self.silent = True
            self._drop_link()

    def _on_frame(self, cmd, p):
        self.last_rx = time.time()
        battery_frame = cmd == 0x8106 or (cmd == C.REPORT and bool(p) and p[0] == 0x01)
        wear_frame = cmd == C.REPORT and bool(p) and p[0] == 0x02
        with self.state_lock:
            st = self.state
            if self.silent and self.sock:             # the buds answer again
                st["connected"], st["error"] = True, None
            self.silent, self.silent_tries = False, 0
            if cmd == 0x8106 and len(p) >= 2 and p[0] == 0:
                self._battery(p[2:2 + p[1] * 2])
            elif cmd == 0x810C and len(p) >= 4 and p[0] == 0 and p[1] == 0x01:
                st["mode"] = decode_mode(p[3], p[4] if len(p) > 4 else 0) or st["mode"]
            elif cmd == 0x8105 and len(p) > 1:
                st["firmware"] = "".join(c for c in p[1:].decode("ascii", "replace") if c.isprintable())
            elif cmd == 0x8103 and len(p) >= 4 and p[0] == 0:
                pid = p[1] | (p[2] << 8) | (p[3] << 16)      # model id, e.g. 0x065414 = OnePlus Buds 4
                if st.get("product") != pid:
                    st["product"] = pid
                    log(f"product id: {pid:#08x}")
            elif cmd == 0x810F and len(p) >= 2 and p[0] == 0:
                st["eq"] = p[1]
            elif cmd == C.EQ_EVENT and p:
                st["eq"] = p[1] if len(p) >= 2 and p[0] == 0 else p[0]
            elif cmd == 0x8122 and p and p[0] == 0:
                self._custom_eq(p[1:])
            elif cmd == C.CUSTOM_EQ_EVENT:
                self._custom_eq(p)
            elif cmd in (0x8124, C.BASS_EVENT):
                off = 1 if len(p) >= 4 and p[0] == 0 else 0
                if len(p) >= off + 3:
                    st["bass"] = {"min": s8(p[off]), "max": s8(p[off + 1]), "level": s8(p[off + 2])}
            elif cmd == 0x810D and len(p) >= 2 and p[0] == 0:
                self._features(p, 2, p[1])
            elif cmd == C.FEATURE_EVENT and p:
                self._features(p, 1, p[0])
            elif cmd == 0x8112 and len(p) >= 2 and p[0] == 0:
                self._devices(p, 2, p[1])
            elif cmd == C.DEVICES_EVENT and p:
                self._devices(p, 1, p[0])
            elif cmd in (0x840B, 0x050E, 0x0513, 0x0516):
                threading.Timer(0.8, lambda: self.send(C.GET_DEVICES)).start()
                if cmd == 0x840B and p and p[0] != 0:
                    self._toast_locked("The earbuds couldn't switch to that device. Is its Bluetooth on and in range?")
            elif cmd in (0x8100, 0x0500):
                pass                                  # HELLO ACK / status ping
            elif cmd in ACK_NAMES:
                if p and p[0] != 0:
                    self._toast_locked(f"{ACK_NAMES[cmd]}: the earbuds rejected the change (code {p[0]})")
            elif cmd == C.REPORT and p:
                kind = p[0]
                if kind == 0x01 and len(p) >= 2:
                    self._battery(p[2:2 + p[1] * 2])
                elif kind == 0x03 and len(p) >= 4:
                    st["mode"] = decode_mode(p[3], p[4] if len(p) > 4 else 0) or st["mode"]
                elif kind == 0x02:
                    pass                                  # in-ear status: handled after the lock
                elif kind == 0x06 and len(p) >= 2:
                    self._devices(p, 2, p[1])
                elif kind == 0x05:
                    ids = list(FEATURES)
                    threading.Timer(0.2, lambda: self.send(C.GET_FEATURES, bytes([len(ids)] + ids))).start()
                else:
                    log_unknown_frame(cmd, p)
            else:
                log_unknown_frame(cmd, p)
                return
            self.version += 1
        if battery_frame:
            self._send_connect_toast()                # outside state_lock: the toast copies state
        if wear_frame:
            self._wear_event(p)                       # outside state_lock: it manages its own

    def _toast_locked(self, msg):
        self.state["toast"] = msg
        self.state["toast_id"] += 1

    # ---------------------------------------------------------------- main loop
    def run(self):
        prev_pc = None
        while not self.stop_evt.is_set():
            if self.mac is None:
                self.update(searching=True)
                self.mac = find_buds()
                if self.mac is None:
                    self.update(searching=False, error="Nord Buds 4 aren't paired with this PC.",
                                bt_on=bluetooth_on())
                    self.wake.wait(10)
                    self.wake.clear()
                    continue
            # Only open the control link while Windows has the buds connected; opening it
            # otherwise would pull the buds back to this PC.
            pc = pc_connected(self.mac)
            fresh = prev_pc is False and pc is True        # Windows saw the buds come back
            prev_pc = pc
            if self.released or pc is False:
                self.update(connected=False, searching=False, pc_connected=False if self.released else pc, error=None,
                            bt_on=bluetooth_on())
                self.wake.wait(4)
                self.wake.clear()
                continue
            try:
                s = rfcomm_connect(self.mac)
                with self.send_lock:
                    self.sock = s
                self.last_rx = time.time()
                quiet = self.silent and self.silent_tries >= 2    # one slow answer is not reported
                self.update(connected=not quiet, searching=False, pc_connected=True, bt_on=True,
                            error=NO_ANSWER if quiet else None)
                self.pending_notify = fresh and not quiet  # a real reconnect, not a link retry
                if self.pending_notify:
                    self.update(battery={})                # never toast the last session's levels
                    self.conn_id += 1
                    threading.Timer(self.CONNECT_TOAST_DELAY, self._send_connect_toast,
                                    args=(self.conn_id,)).start()
                self.send(C.HELLO)
                self.send(C.FIRMWARE)
                self.send(C.PRODUCT)
                self.query_all()
                threading.Thread(target=self._poller, args=(s,), daemon=True).start()
                buf = bytearray()
                while True:
                    chunk = s.recv(2048)
                    if not chunk:
                        break
                    buf.extend(chunk)
                    for cmd, payload in split_frames(buf):
                        self._on_frame(cmd, payload)
            except OSError as e:
                self.update(error=str(e) if not self.silent else NO_ANSWER if self.silent_tries else None)
            with self.send_lock:
                if self.sock:
                    try:
                        self.sock.close()
                    except OSError:
                        pass
                self.sock = None
            now_pc = pc_connected(self.mac)
            self.update(connected=False, searching=False, finding=False, pc_connected=now_pc)
            prev_pc = now_pc                             # re-read: the buds may have gone while linked
            if self.silent:                           # retry at once, then less often, up to once a minute
                self.silent_tries += 1
            self.wake.wait(max(2, min(60, 10 * (self.silent_tries - 1))) if self.silent else
                           2 if not self.released else 4)
            self.wake.clear()

    def _poller(self, s):
        while not self.stop_evt.is_set() and self.sock is s:
            for _ in range(20):                      # every 20 s; check Windows state every 2 s
                time.sleep(1)
                if self.sock is not s:
                    return
                if _ % 2 == 0 and pc_connected(self.mac) is False:
                    self._drop_link()                # Windows lost the buds: stop pretending
                    return
            sent_at = time.time()
            self.send(C.BATTERY)
            self.send(C.GET_DEVICES)
            time.sleep(5)
            if self.sock is s and self.last_rx < sent_at:
                self.silent = True
                self._drop_link()                    # no answer: stale link, reconnect

    def _find_start(self, gen):
        """Play the find alert once the warning had time to show, unless the user cancelled."""
        if gen != self._find_gen:
            return
        if not self.send(C.FIND_BUDS, b"\x01"):
            self.update(finding=False)
            return
        self.find_timer = threading.Timer(30, lambda: self.act({"type": "find", "on": False}))
        self.find_timer.start()

    def close(self):
        self.stop_evt.set()
        self.wake.set()
        with self.send_lock:
            if self.sock:
                try:
                    self.sock.close()
                except OSError:
                    pass


# ============================================================================= settings

_cfg_lock = threading.Lock()


def load_cfg():
    with _cfg_lock:
        try:
            with open(CFG_PATH, "r", encoding="utf-8") as f:
                return json.load(f)
        except Exception:
            return {}


def save_cfg(cfg):
    with _cfg_lock:
        try:
            os.makedirs(APP_DIR, exist_ok=True)
            tmp = CFG_PATH + ".tmp"
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump(cfg, f)
            os.replace(tmp, CFG_PATH)
        except Exception:
            pass


# ============================================================================= desktop widget window (Win32)

_user32 = ctypes.WinDLL("user32", use_last_error=True)
_gdi32 = ctypes.WinDLL("gdi32")
try:
    _dwm = ctypes.WinDLL("dwmapi")
    _dwm.DwmFlush.restype = ctypes.c_long
except OSError:
    _dwm = None
_EnumProc = ctypes.WINFUNCTYPE(wt.BOOL, wt.HWND, wt.LPARAM)
LONG_PTR = ctypes.c_ssize_t

_user32.GetWindowLongPtrW.restype = LONG_PTR
_user32.GetWindowLongPtrW.argtypes = [wt.HWND, ctypes.c_int]
_user32.SetWindowLongPtrW.restype = LONG_PTR
_user32.SetWindowLongPtrW.argtypes = [wt.HWND, ctypes.c_int, LONG_PTR]
_user32.SetWindowPos.argtypes = [wt.HWND, wt.HWND, ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_int, wt.UINT]
_user32.GetWindow.restype = wt.HWND
_user32.GetWindow.argtypes = [wt.HWND, wt.UINT]
_user32.FindWindowExW.restype = wt.HWND
_user32.FindWindowExW.argtypes = [wt.HWND, wt.HWND, wt.LPCWSTR, wt.LPCWSTR]
_user32.GetForegroundWindow.restype = wt.HWND
_user32.MonitorFromWindow.restype = wt.HANDLE
_user32.MonitorFromWindow.argtypes = [wt.HWND, wt.DWORD]
_user32.MonitorFromPoint.restype = wt.HANDLE
_user32.MonitorFromPoint.argtypes = [wt.POINT, wt.DWORD]
_user32.GetMonitorInfoW.argtypes = [wt.HANDLE, ctypes.c_void_p]
_user32.SetWindowRgn.argtypes = [wt.HWND, wt.HANDLE, wt.BOOL]
_user32.InvalidateRect.argtypes = [wt.HWND, ctypes.c_void_p, wt.BOOL]
_user32.UpdateWindow.argtypes = [wt.HWND]
_user32.PostMessageW.argtypes = [wt.HWND, wt.UINT, wt.WPARAM, wt.LPARAM]
_gdi32.CreateRoundRectRgn.restype = wt.HANDLE
_gdi32.CreateSolidBrush.restype = wt.HANDLE
_user32.SetParent.restype = wt.HWND
_user32.SetParent.argtypes = [wt.HWND, wt.HWND]
_user32.SetFocus.argtypes = [wt.HWND]
_user32.WindowFromPoint.restype = wt.HWND
_user32.WindowFromPoint.argtypes = [wt.POINT]
_user32.GetAncestor.restype = wt.HWND
_user32.GetAncestor.argtypes = [wt.HWND, wt.UINT]
_user32.DefWindowProcW.restype = LONG_PTR
_user32.DefWindowProcW.argtypes = [wt.HWND, wt.UINT, wt.WPARAM, wt.LPARAM]
_user32.CreateWindowExW.restype = wt.HWND
_user32.CreateWindowExW.argtypes = [wt.DWORD, wt.LPCWSTR, wt.LPCWSTR, wt.DWORD, ctypes.c_int, ctypes.c_int,
                                    ctypes.c_int, ctypes.c_int, wt.HWND, wt.HANDLE, wt.HANDLE, ctypes.c_void_p]
_WNDPROC = ctypes.WINFUNCTYPE(LONG_PTR, wt.HWND, wt.UINT, wt.WPARAM, wt.LPARAM)

GWL_STYLE, GWL_EXSTYLE = -16, -20
WS_CAPTION, WS_THICKFRAME, WS_SYSMENU = 0x00C00000, 0x00040000, 0x00080000
WS_MINIMIZEBOX, WS_MAXIMIZEBOX = 0x00020000, 0x00010000
WS_MINIMIZE, WS_MAXIMIZE = 0x20000000, 0x01000000
WS_POPUP, WS_CHILD, WS_CLIPCHILDREN = 0x80000000, 0x40000000, 0x02000000
WS_EX_TOOLWINDOW, WS_EX_APPWINDOW = 0x00000080, 0x00040000
SWP_NOSIZE, SWP_NOMOVE, SWP_NOZORDER, SWP_NOACTIVATE, SWP_FRAMECHANGED = 0x1, 0x2, 0x4, 0x10, 0x20
HWND_TOP, HWND_TOPMOST, HWND_NOTOPMOST = 0, -1, -2

VIEW_SIZES = {"compact": (226, 92), "full": (392, 820)}       # in DIPs (scaled for DPI)
MARGIN = 24
HOST_CLASS = "NordBudsWidgetHost"
CORNER_RADIUS = 16                                            # window clip, DIPs (CSS radius is 18)


class _MONITORINFO(ctypes.Structure):
    _fields_ = [("cbSize", wt.DWORD), ("rcMonitor", wt.RECT), ("rcWork", wt.RECT), ("dwFlags", wt.DWORD)]


class _WNDCLASS(ctypes.Structure):
    _fields_ = [("style", wt.UINT), ("lpfnWndProc", _WNDPROC), ("cbClsExtra", ctypes.c_int),
                ("cbWndExtra", ctypes.c_int), ("hInstance", wt.HANDLE), ("hIcon", wt.HANDLE),
                ("hCursor", wt.HANDLE), ("hbrBackground", wt.HANDLE), ("lpszMenuName", wt.LPCWSTR),
                ("lpszClassName", wt.LPCWSTR)]


def _class_name(hwnd):
    buf = ctypes.create_unicode_buffer(128)
    _user32.GetClassNameW(hwnd, buf, 128)
    return buf.value


def find_window():
    found = []

    def cb(hwnd, _):
        if _user32.IsWindowVisible(hwnd):
            buf = ctypes.create_unicode_buffer(256)
            _user32.GetWindowTextW(hwnd, buf, 256)
            if buf.value == WINDOW_TITLE and _class_name(hwnd).startswith("Chrome_WidgetWin"):
                found.append(hwnd)
        return True

    _user32.EnumWindows(_EnumProc(cb), 0)
    return found[0] if found else None


def close_stray_windows():
    """Close Edge windows of ours left over from a crashed or half-started run. They sit
    off-screen at the launch spot yet own a taskbar entry (and the shared Edge profile), so a
    fresh start must not inherit them."""
    found = []

    def cb(hwnd, _):
        if _user32.IsWindowVisible(hwnd) and _class_name(hwnd).startswith("Chrome_WidgetWin"):
            buf = ctypes.create_unicode_buffer(256)
            _user32.GetWindowTextW(hwnd, buf, 256)
            if buf.value == WINDOW_TITLE:
                found.append(hwnd)
        return True

    _user32.EnumWindows(_EnumProc(cb), 0)
    for hwnd in found:
        try:
            _user32.PostMessageW(hwnd, 0x0010, 0, 0)               # WM_CLOSE
        except Exception:
            pass
    if found:
        log(f"startup: closed {len(found)} stray Edge window(s) from an old run")
    return found


def kill_browser(proc):
    """Kill an Edge tree that failed to hand over its window: neither an off-screen taskbar
    window nor a wedged profile lock may survive a failed start; the supervisor then retries."""
    try:
        if proc and proc.poll() is None:
            subprocess.run(["taskkill", "/PID", str(proc.pid), "/T", "/F"],
                           capture_output=True, timeout=10, creationflags=0x08000000)
    except Exception:
        pass


def desktop_window():
    """The top-level window hosting the desktop icons (Progman, or a WorkerW on some setups)."""
    found = []

    def cb(hwnd, _):
        if _user32.FindWindowExW(hwnd, None, "SHELLDLL_DefView", None):
            found.append(hwnd)
        return True

    _user32.EnumWindows(_EnumProc(cb), 0)
    return found[0] if found else _user32.FindWindowExW(None, None, "Progman", None)


def browser_path():
    for p in (r"%ProgramFiles(x86)%\Microsoft\Edge\Application\msedge.exe",
              r"%ProgramFiles%\Microsoft\Edge\Application\msedge.exe",
              r"%ProgramFiles%\Google\Chrome\Application\chrome.exe",
              r"%LocalAppData%\Google\Chrome\Application\chrome.exe"):
        p = os.path.expandvars(p)
        if os.path.exists(p):
            return p
    return None


class DesktopWidget:
    """Shows the Edge window as a frameless, taskbar-less widget that lives on the desktop
    layer (just above the wallpaper/icons, below every application window). The Edge window is
    hosted as a child of our own borderless window, so only the page is visible."""

    def __init__(self, link=None):
        self.link = link
        self.hwnd = None                              # our host window (top level)
        self.edge = None                              # the Edge window (child of the host)
        self.proc = None                              # the launched Edge process (for force close)
        self._wndproc = None
        self.view = "compact"
        self.animating = False                        # a size transition is running
        self.want_view = None                         # newest view the page asked for mid-flight
        self.flight_clip = None                       # last clip a turned-around flight drew
        self.fg_at_show = None                        # foreground window when we popped up
        self.fg_lost_at = 0.0                         # first tick we saw the page unfocused
        self.lock = threading.Lock()
        self.away_evt = threading.Event()             # fires the moment the widget is deactivated
        self._user_closed = False                     # the card's own close button was pressed
        cfg = load_cfg()
        self.anchor = cfg.get("anchor")               # top-left of the compact widget, physical px
        self.cap = None                               # height of Edge's own title strip, physical px

    # ---------------------------------------------------------------- geometry
    def _scale(self):
        try:
            return _user32.GetDpiForWindow(self.hwnd) / 96.0
        except Exception:
            return 1.0

    def _work_area(self, point=None):
        mon = (_user32.MonitorFromPoint(wt.POINT(*point), 0) if point else None) or \
              _user32.MonitorFromWindow(self.hwnd, 2)
        mi = _MONITORINFO()
        mi.cbSize = ctypes.sizeof(mi)
        _user32.GetMonitorInfoW(mon, ctypes.byref(mi))
        r = mi.rcWork
        return r.left, r.top, r.right, r.bottom

    def _rect(self):
        r = wt.RECT()
        _user32.GetWindowRect(self.hwnd, ctypes.byref(r))
        return r.left, r.top, r.right - r.left, r.bottom - r.top

    def _valid_anchor(self):
        if not self.anchor or len(self.anchor) != 2:
            return None
        x, y = self.anchor
        if x <= -10000 or y <= -10000:                # minimised-window coordinates: ignore
            return None
        if not _user32.MonitorFromPoint(wt.POINT(int(x) + 20, int(y) + 20), 0):   # off every screen
            return None
        return int(x), int(y)

    def _target_rect(self, view):
        """Where and how big the window should be for a view, kept on screen."""
        s = self._scale()
        cw = int(VIEW_SIZES["compact"][0] * s)
        w, h = (int(v * s) for v in VIEW_SIZES[view])
        anchor = self._valid_anchor()
        if anchor is None:
            l, t, r, b = self._work_area()
            anchor = (r - cw - int(MARGIN * s), t + int(MARGIN * s))
            self.anchor = list(anchor)
        x, y = anchor
        l, t, r, b = self._work_area((x + 20, y + 20))
        h = min(h, b - t - int(8 * s))                # never taller than the screen
        if view != "compact":
            x -= (w - cw) // 2                        # the panel opens around the card's centre
        x = max(l, min(x, r - w))                     # keep the whole widget on screen
        y = max(t, min(y, b - h))
        return x, y, w, h

    def _clip(self, l, t, r, b):
        d = int(2 * CORNER_RADIUS * self._scale())
        _user32.SetWindowRgn(self.hwnd, _gdi32.CreateRoundRectRgn(l, t, r + 1, b + 1, d, d), True)

    def _fill(self, old, new, dl, dt):
        """Ask the page to paint the strips the growing clip just uncovered (child coordinates)."""
        ol, ot, orr, ob = old
        nl, nt, nr, nb = new
        strips = []
        if nl < ol:
            strips.append((dl + nl, dt + nt, dl + ol + 1, dt + nb + 1))
        if nr > orr:
            strips.append((dl + orr, dt + nt, dl + nr + 1, dt + nb + 1))
        if nb > ob:
            strips.append((dl + nl, dt + ob, dl + nr + 1, dt + nb + 1))
        for l, t, r, b in strips:
            _user32.InvalidateRect(self.edge, ctypes.byref(wt.RECT(l, t, r, b)), False)

    def _warm(self):
        """Make the page paint its surface before the clip starts moving. Edge parks the backing
        store of a window that sat idle for a long time, and the first frames of the animation
        would then show nothing at all -- the page has to be nudged, not the Edge frame."""
        try:
            page = self._page_hwnd() or self.edge
            _user32.InvalidateRect(page, None, False)
            _user32.UpdateWindow(page)
        except Exception:
            pass

    def _kick(self):
        """Chromium can stay on its first, empty frame after the Edge window is reparented from
        the off-screen launch spot: the page paints black until the window gets a real resize.
        Wiggle it by 2 px behind the clip -- the browser then composes its surface."""
        e = self.edge
        if not e or not _user32.IsWindow(e) or self.animating:
            return
        try:
            r = wt.RECT()
            _user32.GetWindowRect(e, ctypes.byref(r))
            w, h = r.right - r.left, r.bottom - r.top
            if w <= 0 or h <= 0:
                return
            # GetWindowRect returns screen coordinates, but SetWindowPos wants parent-client
            # coordinates for this child window. Moving it by the screen origin used to park the
            # page far outside the host, and the guard then spent half a second dragging it back
            # -- that was the blink after every fold. Only the size wiggles; the position stays.
            _user32.SetWindowPos(e, None, 0, 0, w + 2, h + 2,
                                 SWP_NOMOVE | SWP_NOZORDER | SWP_NOACTIVATE)
            time.sleep(0.05)
            if self.animating:                 # a flight has taken over the Edge size meanwhile
                return
            _user32.SetWindowPos(e, None, 0, 0, w, h,
                                 SWP_NOMOVE | SWP_NOZORDER | SWP_NOACTIVATE)
        except Exception:
            pass

    def _edge_to(self, w, h):
        """Hand the Edge child the size of a w x h page right now, without the settle loop."""
        dl, dt, dr, db = self._frame_offsets()
        _user32.SetWindowPos(self.edge, None, -dl, -dt, w + dl + dr, h + dt + db,
                             SWP_NOZORDER | SWP_NOACTIVATE | SWP_FRAMECHANGED)
        return dl, dt                              # where the page sits inside Edge's frame

    def _place(self, view, activate=False):
        x, y, w, h = self._target_rect(view)
        flags = SWP_FRAMECHANGED | (0 if activate else SWP_NOACTIVATE)
        if view == "compact" and not activate:
            # Landing after a fold: leave the topmost band the flight borrowed, then tuck the
            # card back above the desktop in the same breath. HWND_NOTOPMOST alone would park
            # it over every app until the next guard tick.
            _user32.SetWindowPos(self.hwnd, HWND_NOTOPMOST, x, y, w, h, flags)
            after = self._insert_after()
            if after is not None:
                _user32.SetWindowPos(self.hwnd, after, 0, 0, 0, 0,
                                     SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE)
        else:
            if activate:
                # The fold flies in the topmost band; a re-open must drop out of it, or the
                # panel would keep floating above every app. HWND_TOP alone does not demote.
                _user32.SetWindowPos(self.hwnd, HWND_NOTOPMOST, 0, 0, 0, 0,
                                     SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE)
            after = HWND_TOP if activate else self._insert_after()
            if after is None:
                flags |= SWP_NOZORDER
            _user32.SetWindowPos(self.hwnd, after, x, y, w, h, flags)
        self._clip(0, 0, w, h)                        # clip before anything can paint a stale shape
        if _user32.IsZoomed(self.edge) or _user32.IsIconic(self.edge):
            _user32.ShowWindow(self.edge, 4)          # back to a normal window, without activating
        # Edge surrounds the page with its own title strip and borders. Shift and size the Edge
        # child so the *page* fills our window exactly; Edge's frame falls outside and is clipped.
        dl, dt, dr, db = self._frame_offsets()
        ew, eh = w + dl + dr, h + dt + db
        for _ in range(4):
            _user32.SetWindowPos(self.edge, None, -dl, -dt, ew, eh,
                                 SWP_NOZORDER | SWP_NOACTIVATE | SWP_FRAMECHANGED)
            time.sleep(0.12)
            now = self._frame_offsets()
            er = wt.RECT()
            _user32.GetWindowRect(self.edge, ctypes.byref(er))
            pw, ph = er.right - er.left - now[0] - now[2], er.bottom - er.top - now[1] - now[3]
            if now[:2] == (dl, dt) and pw > w and ph > h:
                break
            dl, dt = now[:2]                          # Edge paints up to 1 px less than its page area
            ew, eh = ew + max(0, w + 1 - pw), eh + max(0, h + 1 - ph)
        if activate:
            self._force_foreground()
        threading.Thread(target=self._publish_corners, args=(x, y, w, h), daemon=True).start()

    ANIM_OPEN, ANIM_CLOSE = 0.30, 0.26               # seconds the whole unfold / fold takes

    @staticmethod
    def _pace():
        """Wait for the next screen composition, not a fixed 60 Hz guess. On a 180 Hz display
        a 1/60 sleep repeats every step for three refreshes, and that beat is what reads as
        micro-judder; DwmFlush moves the clip once per real refresh instead."""
        if _dwm is not None:
            try:
                if _dwm.DwmFlush() == 0:
                    return
            except Exception:
                pass
        time.sleep(1 / 60)

    def _animate(self, view, activate=False):
        """Unfold the visible *shape* of the window, not the window itself: the card stretches
        left and right into a bar, then the bar drops down; closing walks that path backwards.
        Only the window region moves. The window keeps its final rectangle and the page keeps its
        final layout for the whole flight, so Edge never reflows or repaints its surface and
        Windows never has a window resize to chase -- that resizing is what made the old
        animation blink out on slower engines and on animated-wallpaper desktops.

        A newer view request turns the flight around mid-air: the leg below stops, and the
        successor starts from the exact clip on screen instead of finishing the wrong landing."""
        with self.lock:
            if not self.alive():
                self.animating = False
                return
            self.animating = True
            resumed = self.flight_clip                # the clip a turned-around flight stopped at
            self.flight_clip = None
            try:
                x0, y0, w0, h0 = self._rect()
                x, y, w, h = self._target_rect(view)
                same = (x, y, w, h) == (x0, y0, w0, h0)
                log(f"anim {view}: {w0}x{h0}@{x0},{y0} -> {w}x{h}@{x},{y}"
                    f"{' (instant)' if same and not resumed else ''}"
                    f"{' (resume)' if resumed else ''}")
                if same and not resumed:
                    self._place(view, activate)
                    return
                self._warm()
                opening = view == "full"
                if opening:
                    self._edge_to(w, h)               # page takes the panel layout up front
                    if activate:
                        _user32.SetWindowPos(self.hwnd, HWND_NOTOPMOST, 0, 0, 0, 0,
                                             SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE)
                    _user32.SetWindowPos(self.hwnd, HWND_TOP if activate else None, x, y, w, h,
                                         SWP_NOACTIVATE | (0 if activate else SWP_NOZORDER))
                    dl, dt = self._frame_offsets()[:2]
                    if resumed:                       # ball caught in the air: straight back out
                        start = resumed
                        legs = [((0, 0, w, h), self.ANIM_OPEN * .8)]
                    else:
                        start = (x0 - x, y0 - y, x0 - x + w0, y0 - y + h0)   # the card's outline
                        legs = [((0, 0, w, y0 - y + h0), self.ANIM_OPEN * .45),  # widen
                                ((0, 0, w, h), self.ANIM_OPEN * .55)]            # then drop down
                else:
                    # Show Desktop (Win+D or the taskbar's far-right button) hands the desktop a
                    # shell window (WinUIDesktopWin32WindowClass) that sits above the whole normal
                    # band. HWND_TOP cannot climb over it, so the fold would play behind the
                    # wallpaper and only the landed card would show. Topmost beats every band;
                    # the flight is short, and _place() drops back onto the desktop layer at the
                    # end, so the card never floats over other apps afterwards.
                    _user32.SetWindowPos(self.hwnd, HWND_TOPMOST, 0, 0, 0, 0,
                                         SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE)
                    cx, cy = x - x0, y - y0           # where the card sits inside this window
                    if resumed:                       # clicked away mid-open: fold back from here
                        start = resumed
                        legs = [((cx, cy, cx + w, cy + h), self.ANIM_CLOSE * .85)]
                    else:
                        start = (0, 0, w0, h0)
                        legs = [((0, 0, w0, cy + h), self.ANIM_CLOSE * .55),   # roll up into the bar
                                ((cx, cy, cx + w, cy + h), self.ANIM_CLOSE * .45)]  # narrow into card
                    dl, dt = 0, 0
                self._clip(*start)
                self.flight_clip = start
                l, t, r, b = start
                turned = False
                for leg_idx, ((tl, tt, tr, tb), dur) in enumerate(legs):
                    t0 = time.time()
                    k = 0.0
                    while True:
                        k = min(1.0, (time.time() - t0) / dur)
                        # the card's stretch opens with a quick ease-out; the bar then drops
                        # with an ease-in-out, so the drop starts from rest instead of snapping
                        # to full speed at the corner (that velocity reset was a visible twitch)
                        if opening and leg_idx == 0:
                            e = 1 - (1 - k) ** 3
                        else:
                            e = 4 * k ** 3 if k < .5 else 1 - (-2 * k + 2) ** 3 / 2
                        nl, nt = int(round(l + (tl - l) * e)), int(round(t + (tt - t) * e))
                        nr, nb = int(round(r + (tr - r) * e)), int(round(b + (tb - b) * e))
                        self._clip(nl, nt, nr, nb)
                        if opening:
                            self._fill((l, t, r, b), (nl, nt, nr, nb), dl, dt)
                        l, t, r, b = nl, nt, nr, nb
                        self.flight_clip = (nl, nt, nr, nb)
                        if self.want_view is not None and self.want_view != view:
                            turned = True                 # a newer request takes over from here
                            break
                        if k >= 1:
                            break
                        self._pace()
                    if turned:
                        break
                if turned:
                    log(f"anim {view}: turned around at {self.flight_clip}")
                    return
                self.flight_clip = None
                self._place(view, activate)                # the Edge resize here is the real repaint
            except Exception:
                log(f"view animation failed: {sys.exc_info()[1]}")
                self.flight_clip = None
                self._place(view, activate)                # land on the target size anyway
            finally:
                self.animating = False

    def _force_foreground(self):
        """Windows only lets the active app hand over focus; briefly share its input queue
        (AttachThreadInput) so the request is honoured. If the user already clicked away while
        the panel was still unfolding, the focus stays where they put it."""
        h = self.hwnd
        k32 = ctypes.WinDLL("kernel32")
        try:
            fg = _user32.GetForegroundWindow()
            if fg and fg != h and fg != self.fg_at_show:
                return                                    # clicked away mid-flight: don't steal
            fg_tid = _user32.GetWindowThreadProcessId(fg, None) if fg else 0
            me = k32.GetCurrentThreadId()
            attached = bool(fg_tid and fg_tid != me and _user32.AttachThreadInput(me, fg_tid, True))
            try:
                _user32.ShowWindow(h, 5)                  # SW_SHOW
                _user32.BringWindowToTop(h)
                _user32.SetForegroundWindow(h)
            finally:
                if attached:
                    _user32.AttachThreadInput(me, fg_tid, False)
        except Exception:
            pass

    def _publish_corners(self, x, y, w, h):
        """Tell the page what the screen looks like behind each corner so it can blend the
        anti-aliased rounded corners into it. The sampled pixels lie inside our rectangle but
        outside the rounded clip, so they show what is behind the widget."""
        if not self.link:
            return
        try:
            import desk_colors
            time.sleep(0.2)                           # let the new position reach the screen
            i = 2
            pts = [(x + i, y + i), (x + w - 1 - i, y + i), (x + i, y + h - 1 - i), (x + w - 1 - i, y + h - 1 - i)]
            desk = desktop_window()
            cols = list(self.link.snapshot().get("corner_colors") or [None] * 4)
            for n, pt in enumerate(pts):              # a corner covered by an app keeps its last colour
                if _user32.GetAncestor(_user32.WindowFromPoint(wt.POINT(*pt)), 2) == desk:
                    cols[n] = desk_colors.sample([pt], avg=1)[0] or cols[n]
            if all(cols) and cols != self.link.snapshot().get("corner_colors"):
                self.link.update(corner_colors=cols)
        except Exception:
            pass

    def _page_hwnd(self):
        found = []

        def cb(h, _):
            if _class_name(h) == "Chrome_RenderWidgetHostHWND" and _user32.IsWindowVisible(h):
                found.append(h)
                return False
            return True

        _user32.EnumChildWindows(self.edge, _EnumProc(cb), 0)
        return found[0] if found else None

    def _frame_offsets(self):
        """(left, top, right, bottom) distance between Edge's window edge and the page area."""
        ph = self._page_hwnd()
        if ph:
            wr, pr = wt.RECT(), wt.RECT()
            _user32.GetWindowRect(self.edge, ctypes.byref(wr))
            _user32.GetWindowRect(ph, ctypes.byref(pr))
            offs = (pr.left - wr.left, pr.top - wr.top, wr.right - pr.right, wr.bottom - pr.bottom)
            if all(0 <= o < 300 for o in offs):
                return offs
        return (0, self._cap(), 0, 0)

    def page_rect(self):
        return self._rect()                           # the host window is exactly the page

    def _page_displaced(self):
        """True when Edge has moved or resized its window so the page no longer fills ours."""
        if _user32.IsZoomed(self.edge) or _user32.IsIconic(self.edge):
            return True
        if not self._page_hwnd():
            return False
        hr, er = wt.RECT(), wt.RECT()
        _user32.GetWindowRect(self.hwnd, ctypes.byref(hr))
        _user32.GetWindowRect(self.edge, ctypes.byref(er))
        # Compare Edge itself, not its render page: the page can legitimately be a few pixels
        # smaller than the viewport (scrollbars, fractional DPI), and that used to make the
        # guard re-place the window over and over, repainting the widget for no reason.
        dl, dt, dr, db = self._frame_offsets()
        return (er.left > hr.left - dl + 2 or er.top > hr.top - dt + 2 or
                er.right < hr.right + dr - 2 or er.bottom < hr.bottom + db - 2)

    def _cap(self):
        return self.cap if self.cap is not None else int(32 * self._scale())

    def set_metrics(self, outer, inner, dpr):
        cap = max(0, int(round((float(outer) - float(inner)) * float(dpr))))
        if cap > 200:
            return
        with self.lock:
            if cap != self.cap:
                self.cap = cap
                if self.alive() and not self._page_hwnd():        # only the fallback offsets use it
                    self._place(self.view, activate=False)

    def _insert_after(self):
        """Window to insert ours *below*: the one just above the desktop window. Never returns
        HWND_BOTTOM: sinking under the desktop leaves the widget invisible until some later tick
        drags it back, which looks exactly like the panel vanishing and the card appearing later."""
        desk = desktop_window()
        if not desk:
            return None                               # desktop unknown: leave the z-order alone
        prev = _user32.GetWindow(desk, 3)             # GW_HWNDPREV
        if prev == self.hwnd:
            return None                               # already sitting right above the desktop
        return prev or HWND_TOP                       # desktop is topmost: we go above it

    # ---------------------------------------------------------------- lifecycle
    def launch(self, url):
        exe = browser_path()
        if not exe:
            import webbrowser
            webbrowser.open(url)
            return None
        w, h = VIEW_SIZES["compact"]
        args = [exe, f"--app={url}", f"--user-data-dir={os.path.join(APP_DIR, 'window')}",
                f"--window-size={w},{h}", "--window-position=-3000,-3000",      # appear off-screen,
                "--no-first-run", "--no-default-browser-check",                 # then move into place
                "--disable-gpu", "--disable-gpu-compositing",                   # needed for clipped window
                "--disable-features=Translate,msEdgeSidebarV2,msUndersideButton,CalculateNativeWinOcclusion",
                "--disable-backgrounding-occluded-windows", "--disable-renderer-backgrounding",
                "--disable-background-timer-throttling"]
        return subprocess.Popen(args)

    def attach(self, timeout=40):
        end = time.time() + timeout
        while time.time() < end:
            hwnd = find_window()
            if hwnd:
                self.edge = hwnd
                if not self._create_host():
                    return False
                self._style()
                return True
            time.sleep(0.25)
        return False

    def _create_host(self):
        """Create our borderless top-level window (no taskbar button, no Alt+Tab) on its own
        message-loop thread."""
        ready = threading.Event()

        def proc(hwnd, msg, wp, lp):
            if msg == 0x0006 and (wp & 0xFFFF) == 0:              # WM_ACTIVATE, WA_INACTIVE
                self.away_evt.set()                               # the page waits on this to fold
            if msg == 0x0007 and self.edge:                       # WM_SETFOCUS: keys go to the page
                _user32.SetFocus(self.edge)
                return 0
            if msg == 0x0112 and (wp & 0xFFF0) == 0xF010:         # SC_MOVE: take the mouse from the page
                _user32.ReleaseCapture()
            if msg == 0x0010:                                     # WM_CLOSE
                self.close()
                return 0
            if msg == 0x0002:                                     # WM_DESTROY
                _user32.PostQuitMessage(0)
            return _user32.DefWindowProcW(hwnd, msg, wp, lp)

        def pump():
            self._wndproc = _WNDPROC(proc)
            wc = _WNDCLASS()
            wc.lpfnWndProc = self._wndproc
            wc.lpszClassName = HOST_CLASS
            wc.hbrBackground = _gdi32.CreateSolidBrush(0x003C322B)      # page background (BGR)
            _user32.RegisterClassW(ctypes.byref(wc))
            self.hwnd = _user32.CreateWindowExW(WS_EX_TOOLWINDOW, HOST_CLASS, WINDOW_TITLE,
                                                WS_POPUP | WS_CLIPCHILDREN, -3000, -3000, 10, 10,
                                                None, None, None, None)
            ready.set()
            msg = wt.MSG()
            while self.hwnd and _user32.GetMessageW(ctypes.byref(msg), None, 0, 0) > 0:
                _user32.TranslateMessage(ctypes.byref(msg))
                _user32.DispatchMessageW(ctypes.byref(msg))

        threading.Thread(target=pump, daemon=True).start()
        ready.wait(10)
        if not self.hwnd:
            return False
        try:                                                      # Windows 11: no system border or rounding
            dwm = ctypes.WinDLL("dwmapi")
            for attr, val in ((33, 1), (34, 0xFFFFFFFE)):         # corner preference, border colour
                dwm.DwmSetWindowAttribute(wt.HWND(self.hwnd), attr, ctypes.byref(wt.DWORD(val)), 4)
        except Exception:
            pass
        return True

    def _style(self):
        e = self.edge
        st = _user32.GetWindowLongPtrW(e, GWL_STYLE)
        st &= ~(WS_POPUP | WS_CAPTION | WS_THICKFRAME | WS_SYSMENU | WS_MINIMIZEBOX | WS_MAXIMIZEBOX |
                WS_MINIMIZE | WS_MAXIMIZE)
        _user32.ShowWindow(e, 0)
        _user32.SetWindowLongPtrW(e, GWL_STYLE, st | WS_CHILD)
        _user32.SetParent(e, self.hwnd)
        _user32.ShowWindow(e, 5)
        h = self.hwnd
        with self.lock:
            self.view = "compact"
            self._place("compact")
        _user32.ShowWindow(h, 4)                                  # SW_SHOWNOACTIVATE
        with self.lock:
            self._place("compact")
        for delay in (1.5, 5.0):                                  # a slow page load still gets a kick
            threading.Timer(delay, self._kick).start()

    def alive(self):
        return bool(self.hwnd) and bool(_user32.IsWindow(self.hwnd)) and bool(_user32.IsWindow(self.edge))

    def revive(self, url):
        """Bring the card back after it was closed or its Edge window died. Reuses the still
        living host window when there is one, otherwise relaunches the whole thing."""
        if self.alive():
            return True
        try:
            self._user_closed = False
            if self.hwnd and _user32.IsWindow(self.hwnd):
                # The host survives its Edge child. Launch a new Edge window and host it there;
                # the old pump thread just keeps serving the same window.
                self.edge = None
                self.proc = self.launch(url)
                end = time.time() + 40
                hwnd = None
                while time.time() < end and not hwnd:
                    hwnd = find_window()
                    if not hwnd:
                        time.sleep(0.25)
                if not hwnd:
                    kill_browser(self.proc)                 # never leave a stray taskbar window
                    self.proc = None
                    return False
                self.edge = hwnd
                self._style()
            else:
                self.hwnd = None
                self.edge = None
                close_stray_windows(app_too=False)          # the card may be a leftover zombie
                self.proc = self.launch(url)
                if not self.attach():
                    kill_browser(self.proc)
                    self.proc = None
                    return False
            threading.Thread(target=self.guard, daemon=True).start()
            log(f"card revived hwnd={self.hwnd}")
            return True
        except Exception:
            log(f"card revive failed: {sys.exc_info()[1]}")
            return False

    # ---------------------------------------------------------------- actions from the page
    def fold_now(self):
        """True when the user is looking at something else while the panel is open."""
        fg = _user32.GetForegroundWindow()
        return (self.view == "full" and fg != self.hwnd
                and not (self.fg_at_show and fg == self.fg_at_show))

    def wait_fold(self, timeout=10.0):
        """Block until the widget loses the foreground while it is open. The page keeps one such
        request hanging, so this costs nothing at all until the user actually clicks away."""
        if self.view != "full":
            return False
        self.away_evt.wait(timeout)
        self.away_evt.clear()
        return self.fold_now()

    def set_view(self, view):
        if view not in VIEW_SIZES or not self.alive():
            return False
        self.want_view = view                         # a running flight turns around at its next frame
        with self.lock:
            self.want_view = None                     # this request takes over now
            if self.view == view:
                return True
            if self.view == "compact":
                self._remember_anchor()
            if view == "compact":
                self.fg_at_show = None
            self.view = view
            self.animating = True                     # claim it now: the guard must not jump the gun
        threading.Thread(target=self._animate, args=(view, view == "full"), daemon=True).start()
        return True

    def drag(self):
        if self.alive():
            start = self._rect()
            _user32.PostMessageW(self.hwnd, 0x0112, 0xF012, 0)      # WM_SYSCOMMAND, SC_MOVE|HTCAPTION
            threading.Timer(0.6, self._after_drag, args=(start,)).start()

    def _after_drag(self, start):
        # the move loop runs in our window's thread; poll until the window stops moving
        last = None
        for _ in range(100):
            if not self.alive():
                return
            r = self._rect()
            if r == last:
                break
            last = r
            time.sleep(0.15)
        with self.lock:
            if self._rect() == start:                 # not moved: keep the stored position
                return
            x, y, w, h = self.page_rect()
            ax, ay = self.anchor or start[:2]             # move the compact position by the same distance
            self.anchor = [ax + x - start[0], ay + y - start[1]]
            self._save_anchor()
            threading.Thread(target=self._publish_corners, args=(x, y, w, h), daemon=True).start()

    def close(self, user=True):
        self._user_closed = user
        if self.alive():
            _user32.PostMessageW(self.edge, 0x0010, 0, 0)           # WM_CLOSE

    def show(self):
        """Pop the widget up in front of everything, expanded (launch from a shortcut)."""
        if self.alive():
            self.fg_at_show = _user32.GetForegroundWindow()
            _user32.ShowWindow(self.hwnd, 4)
            self.set_view("full")
            threading.Timer(0.45, self._focus_page).start()

    def _focus_page(self):
        """The page takes key presses only after a click in it: click an empty spot of its margin."""
        ph = self._page_hwnd()
        if ph:
            lp = (6 << 16) | 8
            _user32.PostMessageW(ph, 0x0201, 1, lp)                 # WM_LBUTTONDOWN
            _user32.PostMessageW(ph, 0x0202, 0, lp)                 # WM_LBUTTONUP

    def _remember_anchor(self):
        if not self.alive() or _user32.IsIconic(self.hwnd):
            return
        x, y, w, h = self.page_rect()
        if x > -10000 and y > -10000:
            self.anchor = [x, y]

    def _save_anchor(self):
        if self._valid_anchor():
            cfg = load_cfg()
            cfg["anchor"] = self.anchor
            cfg.pop("window_pos", None)
            cfg.pop("topmost", None)
            save_cfg(cfg)

    # ---------------------------------------------------------------- keep it on the desktop layer
    def guard(self):
        """Every 0.5 s: undo minimise (Win+D / Show desktop) and, unless the user is using the
        widget, keep it below all application windows."""
        tick = 0
        while self.alive():
            time.sleep(0.5)
            tick += 1
            try:
                if _user32.IsIconic(self.hwnd):                  # Win+D / Show desktop put it down
                    _user32.ShowWindow(self.hwnd, 4)
                    self._warm()                                 # ...and the page may have gone idle
                fg = _user32.GetForegroundWindow()
                if fg == self.hwnd:
                    self.fg_at_show = None                            # user is in the widget
                    self.fg_lost_at = 0.0
                elif self.view == "full" and self.fg_at_show and fg == self.fg_at_show:
                    self.fg_lost_at = 0.0
                    _user32.SetWindowPos(self.hwnd, HWND_TOP, 0, 0, 0, 0,
                                         SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE)   # stay visible
                else:
                    with self.lock:
                        if _user32.GetForegroundWindow() == self.hwnd:
                            pass                                      # got the focus while we waited
                        elif self.view == "full":                     # clicked away: collapse
                            # Wake the page's hanging fold request first: it shades the veil and
                            # folds with the card's skin, which is what the animation is tuned
                            # for. Only fold from here when the page stayed open (busy reload).
                            now = time.time()
                            if not self.fg_lost_at:
                                self.fg_lost_at = now
                                self.away_evt.set()
                            elif now - self.fg_lost_at > 0.45:
                                self.fg_lost_at = 0.0
                                self.view = "compact"
                                self.fg_at_show = None
                                self.animating = True                 # claim it before the thread wakes
                                threading.Thread(target=self._animate, args=("compact",),
                                                 daemon=True).start()
                        else:
                            self.fg_lost_at = 0.0
                            after = self._insert_after()
                            if after is not None:
                                _user32.SetWindowPos(self.hwnd, after, 0, 0, 0, 0,
                                                     SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE)
                with self.lock:
                    # Never re-place while a transition owns the geometry: doing it here used to
                    # snap the window to its end size in the very tick that started the fold.
                    if not self.animating and self._page_displaced():
                        log(f"guard: page drifted from the window, re-placing {self.view}")
                        self._place(self.view)
                if tick % 2 == 0 and self.view == "compact" and not self.animating:
                    threading.Thread(target=self._publish_corners, args=self.page_rect(), daemon=True).start()
                if tick % 20 == 0:
                    with self.lock:
                        if self.view == "compact" and not self.animating:
                            self._remember_anchor()
                            self._save_anchor()
            except Exception:
                pass


# ============================================================================= native tray flyout
# An EarTrumpet-style quick panel: a small dark rounded window that pops up right above the
# tray icon on a left click and closes the moment it loses focus. Everything is drawn with
# GDI in the app's own palette -- no browser involved. It lives in its own thread with a
# standard message pump.

FLYOUT_CLASS = "NordBudsWidgetFlyout"
FLYOUT_W, FLYOUT_H = 340, 438                  # panel size in DIPs, scaled for the monitor's DPI
FLYOUT_RADIUS = 14                             # window clip radius, DIPs
FLYOUT_MARGIN = 12                             # gap to the taskbar / screen edges
FLYOUT_GRACE = 0.45                            # s: ignore the click that just closed the panel
WS_EX_TOPMOST = 0x00000008
_flyout_ref = [None]                           # the live quick panel, for toggling and shutdown


class _SIZE2(ctypes.Structure):
    _fields_ = [("cx", ctypes.c_long), ("cy", ctypes.c_long)]


class _PAINTSTRUCT(ctypes.Structure):
    _fields_ = [("hdc", wt.HANDLE), ("fErase", wt.BOOL), ("rcPaint", wt.RECT), ("fRestore", wt.BOOL),
                ("fIncUpdate", wt.BOOL), ("rgbReserved", ctypes.c_ubyte * 32)]


class _TME(ctypes.Structure):
    _fields_ = [("cbSize", wt.DWORD), ("dwFlags", wt.DWORD), ("hwndTrack", wt.HWND), ("dwHoverTime", wt.DWORD)]


def _rgb(css):
    """'#rrggbb' as a COLORREF (0x00bbggrr)."""
    return int(css[5:7], 16) << 16 | int(css[3:5], 16) << 8 | int(css[1:3], 16)


def _mix(c1, c2, t):
    """Blend two COLORREFs; t is the share of c2."""
    f = lambda a, b: int(round(a + (b - a) * t))
    return (f(c1 & 0xFF, c2 & 0xFF) | (f((c1 >> 8) & 0xFF, (c2 >> 8) & 0xFF) << 8)
            | (f((c1 >> 16) & 0xFF, (c2 >> 16) & 0xFF) << 16))


_BG, _BG2 = _rgb("#2b323c"), _rgb("#262c35")           # the panel and its wells (the page's palette)
_CARD, _CARD_HI = _rgb("#343c48"), _rgb("#3d4653")
_LINE, _FG = _rgb("#4a5463"), _rgb("#f3f5f8")
_MUTED, _FAINT = _rgb("#aab3c0"), _rgb("#7d8796")
_ACCENT, _OK, _WARN = _rgb("#eb0028"), _rgb("#31c48d"), _rgb("#f5a524")
_WHITE = _rgb("#ffffff")
_RING = _mix(_BG, _WHITE, 0.08)                        # the panel's 1px inner border
_ACCENT_SOFT = _mix(_BG2, _ACCENT, 0.16)               # the selected EQ chip's fill

_DT_CENTER, _DT_VCENTER, _DT_SINGLELINE = 0x1, 0x4, 0x20
_DT_NOPREFIX, _DT_END_ELLIPSIS = 0x800, 0x8000
_PS_NULL = 5                                           # CreatePen style: no outline on fills

try:
    _shcore = ctypes.WinDLL("shcore")
    _shcore.GetDpiForMonitor.argtypes = [wt.HANDLE, ctypes.c_int,
                                         ctypes.POINTER(wt.DWORD), ctypes.POINTER(wt.DWORD)]
except OSError:
    _shcore = None


def _monitor_scale(mon):
    """DPI scale of a monitor (HMONITOR); None when Windows will not say."""
    if _shcore and mon:
        dx, dy = wt.DWORD(96), wt.DWORD(96)
        try:
            if _shcore.GetDpiForMonitor(mon, 0, ctypes.byref(dx), ctypes.byref(dy)) == 0 and dx.value:
                return dx.value / 96.0
        except Exception:
            pass
    return None


_gdi32.CreateFontW.restype = wt.HANDLE
_gdi32.CreateFontW.argtypes = [ctypes.c_int] * 13 + [wt.LPCWSTR]
_gdi32.SelectObject.restype = wt.HANDLE
_gdi32.SelectObject.argtypes = [wt.HANDLE, wt.HANDLE]
_gdi32.DeleteObject.argtypes = [wt.HANDLE]
_gdi32.CreateCompatibleDC.restype = wt.HANDLE
_gdi32.CreateCompatibleDC.argtypes = [wt.HANDLE]
_gdi32.CreateCompatibleBitmap.restype = wt.HANDLE
_gdi32.CreateCompatibleBitmap.argtypes = [wt.HANDLE, ctypes.c_int, ctypes.c_int]
_gdi32.BitBlt.argtypes = [wt.HANDLE, ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_int,
                          wt.HANDLE, ctypes.c_int, ctypes.c_int, wt.DWORD]
_gdi32.DeleteDC.argtypes = [wt.HANDLE]
_gdi32.FillRgn.argtypes = [wt.HANDLE, wt.HANDLE, wt.HANDLE]
_gdi32.FrameRgn.argtypes = [wt.HANDLE, wt.HANDLE, wt.HANDLE, ctypes.c_int, ctypes.c_int]
_gdi32.CreatePen.restype = wt.HANDLE
_gdi32.CreatePen.argtypes = [ctypes.c_int, ctypes.c_int, wt.COLORREF]
_gdi32.SetTextColor.argtypes = [wt.HANDLE, wt.COLORREF]
_gdi32.SetBkMode.argtypes = [wt.HANDLE, ctypes.c_int]
_gdi32.Ellipse.argtypes = [wt.HANDLE, ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_int]
_gdi32.MoveToEx.argtypes = [wt.HANDLE, ctypes.c_int, ctypes.c_int, ctypes.c_void_p]
_gdi32.LineTo.argtypes = [wt.HANDLE, ctypes.c_int, ctypes.c_int]
_gdi32.GetTextExtentPoint32W.argtypes = [wt.HANDLE, wt.LPCWSTR, ctypes.c_int, ctypes.POINTER(_SIZE2)]
_user32.DrawTextW.argtypes = [wt.HANDLE, wt.LPCWSTR, ctypes.c_int, ctypes.POINTER(wt.RECT), wt.UINT]
_user32.DrawIconEx.argtypes = [wt.HANDLE, ctypes.c_int, ctypes.c_int, wt.HANDLE, ctypes.c_int,
                               ctypes.c_int, wt.UINT, wt.HANDLE, wt.UINT]
_user32.BeginPaint.restype = wt.HANDLE
_user32.BeginPaint.argtypes = [wt.HWND, ctypes.POINTER(_PAINTSTRUCT)]
_user32.EndPaint.argtypes = [wt.HWND, ctypes.POINTER(_PAINTSTRUCT)]
_user32.GetClientRect.argtypes = [wt.HWND, ctypes.POINTER(wt.RECT)]
_user32.SetTimer.argtypes = [wt.HWND, wt.UINT, wt.UINT, ctypes.c_void_p]
_user32.KillTimer.argtypes = [wt.HWND, wt.UINT]
_user32.TrackMouseEvent.restype = wt.BOOL
_user32.TrackMouseEvent.argtypes = [ctypes.POINTER(_TME)]

_flyout_active = [None]                        # the instance whose window messages we serve
_flyout_class_done = [False]


def _flyout_wndproc(hwnd, msg, wp, lp):
    """One window class per process, so its proc can't be bound to a stale instance: it
    dispatches to whoever owns the live window (a replaced instance keeps working)."""
    self = _flyout_active[0]
    if self is not None:
        return self._msg(hwnd, msg, wp, lp)
    return _user32.DefWindowProcW(hwnd, msg, wp, lp)


_flyout_proc_cb = _WNDPROC(_flyout_wndproc)


class _TrayFlyout:
    """The quick panel above the tray icon (left click). Shows the battery, noise control, EQ
    presets, the find-me switch and the PC connect button, drawn natively. The panel hides
    itself when it loses the foreground, on Esc, or on a second left click. Actions go straight
    to BudsLink.act -- no HTTP round trip."""

    MODES = (("anc", "Noise cancelling"), ("transparency", "Transparency"), ("off", "Off"))
    EQS = (("Balanced", 0), ("Serenade", 1), ("Bass", 2))

    def __init__(self, link):
        self.link = link
        self.hwnd = None
        self._shown = False
        self.hidden_at = 0.0
        self._st = link.snapshot() if link else {}
        self._hover = -1
        self._tracking = False
        self._hits = []
        self._brushes = {}
        self._fonts = {}
        self._icon = None
        self._ready = threading.Event()

    # ---------------------------------------------------------------- lifecycle
    def is_shown(self):
        return self._shown and bool(self.hwnd) and bool(_user32.IsWindow(self.hwnd))

    def start(self):
        self._ready.clear()
        threading.Thread(target=self._pump, daemon=True).start()
        self._ready.wait(5)
        return bool(self.hwnd)

    def _load_icon(self):
        path = os.path.join(HERE, "nordbuds.ico")
        if not os.path.exists(path):
            return None
        try:
            return _user32.LoadImageW(None, path, IMAGE_ICON, 0, 0, LR_DEFAULTSIZE | LR_LOADFROMFILE)
        except Exception:
            return None

    def _pump(self):
        self._icon = self._load_icon()
        if not _flyout_class_done[0]:                          # the class is process-wide: one
            wc = _WNDCLASS()                                   # registration with a shared proc
            wc.lpfnWndProc = _flyout_proc_cb
            wc.lpszClassName = FLYOUT_CLASS
            _user32.RegisterClassW(ctypes.byref(wc))
            _flyout_class_done[0] = True
        _flyout_active[0] = self
        self.hwnd = _user32.CreateWindowExW(WS_EX_TOOLWINDOW | WS_EX_TOPMOST, FLYOUT_CLASS,
                                            "NordBudsWidgetFlyout", WS_POPUP,
                                            -3000, -3000, 10, 10, None, None, None, None)
        try:                                                   # no system rounding or border: our
            dwm = ctypes.WinDLL("dwmapi")                      # clip + painted ring instead
            for attr, val in ((33, 1), (34, 0xFFFFFFFE)):      # corner pref, border colour
                dwm.DwmSetWindowAttribute(wt.HWND(self.hwnd), attr, ctypes.byref(wt.DWORD(val)), 4)
        except Exception:
            pass
        self._ready.set()
        msg = wt.MSG()
        while self.hwnd and _user32.GetMessageW(ctypes.byref(msg), None, 0, 0) > 0:
            _user32.TranslateMessage(ctypes.byref(msg))
            _user32.DispatchMessageW(ctypes.byref(msg))

    def _msg(self, hwnd, msg, wp, lp):
        if msg == 0x000F:                                  # WM_PAINT
            self._paint()
            return 0
        if msg == 0x0014:                                  # WM_ERASEBKGND: we paint everything
            return 1
        if msg == 0x0006 and (wp & 0xFFFF) == 0 and self._shown:      # WM_ACTIVATE inactive
            self._hide()                                   # clicked anywhere else: close
        elif msg == 0x0200:                                # WM_MOUSEMOVE
            self._move(lp)
        elif msg == 0x0201:                                # WM_LBUTTONDOWN
            self._click(lp)
        elif msg == 0x02A2:                                # WM_MOUSELEAVE
            self._tracking = False
            if self._hover != -1:
                self._hover = -1
                _user32.InvalidateRect(hwnd, None, False)
        elif msg == 0x0113 and wp == 1:                    # WM_TIMER: refresh the state
            self._tick()
        elif msg == 0x0100 and wp == 0x1B:                 # WM_KEYDOWN Esc
            self._hide()
        elif msg == 0x0010:                                # WM_CLOSE
            if QUIT.is_set():
                _user32.DestroyWindow(hwnd)
            else:
                self._hide()
            return 0
        elif msg == 0x0002:                                # WM_DESTROY
            self._cleanup()
            _user32.PostQuitMessage(0)
        return _user32.DefWindowProcW(hwnd, msg, wp, lp)

    # ---------------------------------------------------------------- show / hide
    def show(self):
        """Pop up right above the tray icon: the mouse sits on the icon after the click, so it
        anchors on the cursor, clamped into the work area of that monitor."""
        if not self.hwnd or not _user32.IsWindow(self.hwnd):
            if not self.start():
                return False
        pt = wt.POINT()
        _user32.GetCursorPos(ctypes.byref(pt))
        mon = _user32.MonitorFromPoint(pt, 2)                  # nearest: the icon's monitor
        mi = _MONITORINFO()
        mi.cbSize = ctypes.sizeof(mi)
        _user32.GetMonitorInfoW(mon, ctypes.byref(mi))
        s = _monitor_scale(wt.HANDLE(mon)) or self._scale()
        x, y, w, h = self._anchor((pt.x, pt.y), mi.rcWork, mi.rcMonitor, s)
        try:
            self._st = self.link.snapshot()
        except Exception:
            pass
        self._hover, self._tracking = -1, False
        d = int(2 * FLYOUT_RADIUS * s)
        _user32.SetWindowRgn(self.hwnd, _gdi32.CreateRoundRectRgn(0, 0, w + 1, h + 1, d, d), True)
        _user32.SetWindowPos(self.hwnd, HWND_TOPMOST, x, y, w, h, SWP_NOACTIVATE)
        _user32.ShowWindow(self.hwnd, 8)                       # SW_SHOWNA
        force_foreground(self.hwnd)
        self._shown = True
        _user32.SetTimer(self.hwnd, 1, 700, None)
        _user32.InvalidateRect(self.hwnd, None, False)
        return True

    def hide(self):
        self._hide(by_deactivate=False)                        # a deliberate close: no grace period

    @staticmethod
    def _anchor(pt, wa, mr, s):
        """Where the panel goes for a tray click at `pt`: beside the icon, on the edge its
        taskbar sits on -- bottom, top or a side, including an auto-hidden bar whose reveal
        never shrinks the work area (then the click point itself tells where the bar is)."""
        if hasattr(wa, "left"):
            wa = (wa.left, wa.top, wa.right, wa.bottom)
        if hasattr(mr, "left"):
            mr = (mr.left, mr.top, mr.right, mr.bottom)
        w = int(FLYOUT_W * s)
        h = min(int(FLYOUT_H * s), wa[3] - wa[1] - 2 * FLYOUT_MARGIN)
        gap = int(FLYOUT_MARGIN * s)
        lift = int(26 * s)                                     # clearance to the icon itself
        band = int(80 * s)                                     # an auto-hide reveal band
        x = max(wa[0] + gap, min(pt[0] - w // 2, wa[2] - gap - w))
        if pt[1] >= wa[3]:                                     # bottom taskbar: sit above it
            y = min(wa[3] - gap - h, pt[1] - h - lift)
        elif pt[1] < wa[1]:                                    # top taskbar: hang below the icon
            y = max(wa[1] + gap, pt[1] + lift)
        elif pt[0] >= wa[2]:                                   # right taskbar: open to the left
            x = max(wa[0] + gap, min(pt[0] - w - lift, wa[2] - gap - w))
            y = max(wa[1] + gap, min(pt[1] - h // 2, wa[3] - gap - h))
        elif pt[0] < wa[0]:                                    # left taskbar: open to the right
            x = max(wa[0] + gap, pt[0] + lift)
            y = max(wa[1] + gap, min(pt[1] - h // 2, wa[3] - gap - h))
        elif wa[3] == mr[3] and mr[3] - pt[1] <= band:         # auto-hidden bottom bar
            y = pt[1] - h - lift
        elif wa[1] == mr[1] and pt[1] - mr[1] <= band:         # auto-hidden top bar
            y = pt[1] + lift
        else:                                                  # not on a bar at all
            y = wa[3] - gap - h
        return x, max(wa[1] + gap, min(y, wa[3] - gap - h)), w, h

    def _hide(self, by_deactivate=True):
        if self.hwnd and _user32.IsWindow(self.hwnd):
            _user32.KillTimer(self.hwnd, 1)
            _user32.ShowWindow(self.hwnd, 0)
        self._shown = False
        self.hidden_at = time.time() if by_deactivate else 0.0

    # ---------------------------------------------------------------- state & input
    def _tick(self):
        if QUIT.is_set():
            self._hide()
            return
        if not self._shown:
            return
        try:
            st = self.link.snapshot()
        except Exception:
            return
        if st != self._st:                                     # battery, mode, connection changed
            self._st = st
            self._hover = -1
            _user32.InvalidateRect(self.hwnd, None, False)

    @staticmethod
    def _pt(lp):
        return ctypes.c_short(lp & 0xFFFF).value, ctypes.c_short((lp >> 16) & 0xFFFF).value

    def _hit_at(self, px, py):
        for i, h in enumerate(self._hits):
            if h[2] <= px < h[2] + h[4] and h[3] <= py < h[3] + h[5]:
                return i
        return -1

    def _move(self, lp):
        if not self._shown:
            return
        i = self._hit_at(*self._pt(lp))
        if 0 <= i < len(self._hits) and not self._hits[i][6]:  # disabled rows don't highlight
            i = -1
        if i != self._hover:
            self._hover = i
            _user32.InvalidateRect(self.hwnd, None, False)
        if not self._tracking:
            tme = _TME(ctypes.sizeof(_TME), 0x2, self.hwnd, 0)             # TME_LEAVE
            if _user32.TrackMouseEvent(ctypes.byref(tme)):
                self._tracking = True

    def _click(self, lp):
        if not self._shown:
            return
        i = self._hit_at(*self._pt(lp))
        if not (0 <= i < len(self._hits)) or not self._hits[i][6]:
            return
        kind, val = self._hits[i][0], self._hits[i][1]
        st = self._st
        try:
            if kind == "mode":
                self.link.act({"type": "mode", "mode": val})
            elif kind == "eq":
                self.link.act({"type": "eq", "id": val})
            elif kind == "find":
                self.link.act({"type": "find", "on": not st.get("finding")})
            elif kind == "pause_on_remove":
                self.link.act({"type": "cfg", "key": "pause_on_remove", "on": not st.get("pause_on_remove")})
            elif kind == "pc":
                op = "disconnect" if st.get("pc_connected") else "connect"
                self.link.act({"type": "pc", "op": op})
            self._st = self.link.snapshot()
            self._hover = -1
            _user32.InvalidateRect(self.hwnd, None, False)
        except Exception:
            log(f"flyout action failed: {sys.exc_info()[1]}")

    # ---------------------------------------------------------------- drawing
    def _scale(self):
        try:
            return _user32.GetDpiForWindow(self.hwnd) / 96.0
        except Exception:
            return 1.0

    def _brush(self, color):
        b = self._brushes.get(color)
        if not b:
            b = self._brushes[color] = _gdi32.CreateSolidBrush(color)
        return b

    def _font(self, px, weight=400):
        key = (px, weight)
        f = self._fonts.get(key)
        if not f:
            f = self._fonts[key] = _gdi32.CreateFontW(-px, 0, 0, 0, weight, 0, 0, 0, 0, 0, 0, 5, 0,
                                                      "Segoe UI")       # CLEARTYPE_QUALITY
        return f

    def _rrect(self, hdc, x, y, w, h, r, fill=None, line=None):
        rgn = _gdi32.CreateRoundRectRgn(x, y, x + w + 1, y + h + 1, r * 2, r * 2)
        if fill is not None:
            _gdi32.FillRgn(hdc, rgn, self._brush(fill))
        if line is not None:
            _gdi32.FrameRgn(hdc, rgn, self._brush(line), 1, 1)
        _gdi32.DeleteObject(rgn)

    def _text(self, hdc, x, y, w, h, s, color, px, weight=400, center=False):
        old = _gdi32.SelectObject(hdc, self._font(px, weight))
        _gdi32.SetTextColor(hdc, color)
        _gdi32.SetBkMode(hdc, 1)                               # TRANSPARENT
        r = wt.RECT(x, y, x + w, y + h)
        _user32.DrawTextW(hdc, s, -1, ctypes.byref(r),
                          _DT_SINGLELINE | _DT_VCENTER | _DT_NOPREFIX | _DT_END_ELLIPSIS
                          | (_DT_CENTER if center else 0))
        _gdi32.SelectObject(hdc, old)

    def _switch(self, hdc, x, y, w, h, on):
        self._rrect(hdc, x, y, w, h, h // 2, _ACCENT if on else _BG2, None if on else _LINE)
        k = max(12, h - int(4 * (self._scale())))
        kx = x + w - k - 2 if on else x + 2
        pen = _gdi32.CreatePen(_PS_NULL, 1, 0)
        oldp = _gdi32.SelectObject(hdc, pen)
        oldb = _gdi32.SelectObject(hdc, self._brush(_WHITE))
        _gdi32.Ellipse(hdc, kx, y + (h - k) // 2, kx + k, y + (h - k) // 2 + k)
        _gdi32.SelectObject(hdc, oldb)
        _gdi32.SelectObject(hdc, oldp)
        _gdi32.DeleteObject(pen)

    def _paint(self):
        ps = _PAINTSTRUCT()
        hdc = _user32.BeginPaint(self.hwnd, ctypes.byref(ps))
        if not hdc:
            return
        try:
            rc = wt.RECT()
            _user32.GetClientRect(self.hwnd, ctypes.byref(rc))
            W, H = rc.right - rc.left, rc.bottom - rc.top
            mem = _gdi32.CreateCompatibleDC(hdc)
            bmp = _gdi32.CreateCompatibleBitmap(hdc, W, H)
            old = _gdi32.SelectObject(mem, bmp)
            try:
                self._draw(mem, W, H)
                _gdi32.BitBlt(hdc, 0, 0, W, H, mem, 0, 0, 0x00CC0020)      # SRCCOPY
            finally:
                _gdi32.SelectObject(mem, old)
                _gdi32.DeleteObject(bmp)
                _gdi32.DeleteDC(mem)
        finally:
            _user32.EndPaint(self.hwnd, ctypes.byref(ps))

    def _draw(self, hdc, W, H):
        s = self._scale()
        st = self._st
        conn = bool(st.get("connected"))
        hits = []
        self._hits = hits

        def hit(kind, val, x, y, w, h, en=True):
            hits.append((kind, val, x, y, w, h, bool(en)))
            return len(hits) - 1

        def hovered(idx):
            return self._hover == idx

        # panel: rounded background + a 1px inner ring
        r = int(FLYOUT_RADIUS * s)
        full = _gdi32.CreateRoundRectRgn(0, 0, W + 1, H + 1, r * 2, r * 2)
        _gdi32.FillRgn(hdc, full, self._brush(_BG))
        _gdi32.FrameRgn(hdc, full, self._brush(_RING), 1, 1)
        _gdi32.DeleteObject(full)

        pad = int(14 * s)
        x0 = pad
        cw = W - pad * 2
        gap = int(8 * s)
        y = int(12 * s)

        # ---- header: icon, title, status
        ih = int(30 * s)
        if self._icon:
            _user32.DrawIconEx(hdc, x0, y, self._icon, ih, ih, 0, None, 3)
        tx = x0 + ih + int(10 * s)
        self._text(hdc, tx, y, cw, int(18 * s), "Nord Buds 4", _FG, int(14 * s), 600)
        if conn:
            sub, dot = self._status(st), _OK
        elif st.get("searching"):
            sub, dot = "Looking for the earbuds…", _WARN
        elif st.get("bt_on") is False:
            sub, dot = "Bluetooth is off on this PC", _FAINT
        elif st.get("error"):
            sub, dot = str(st["error"]), _FAINT
        else:
            sub, dot = "Earbuds not connected", _FAINT
        dy = y + int(19 * s)
        dd = int(6 * s)
        pen = _gdi32.CreatePen(_PS_NULL, 1, 0)
        oldp = _gdi32.SelectObject(hdc, pen)
        oldb = _gdi32.SelectObject(hdc, self._brush(dot))
        _gdi32.Ellipse(hdc, tx, dy + int(4 * s), tx + dd, dy + int(4 * s) + dd)
        _gdi32.SelectObject(hdc, oldb)
        _gdi32.SelectObject(hdc, oldp)
        _gdi32.DeleteObject(pen)
        self._text(hdc, tx + dd + int(6 * s), dy, W - pad - tx - dd - int(6 * s), int(14 * s),
                   sub, _MUTED, int(11 * s))
        y += int(46 * s)

        # ---- battery cells (same order as the app's main panel: Left, Case, Right)
        bh = int(64 * s)
        bw = (cw - gap * 2) // 3
        for i, (key, lbl) in enumerate((("left", "Left"), ("case", "Case"), ("right", "Right"))):
            x = x0 + i * (bw + gap)
            self._rrect(hdc, x, y, bw, bh, int(10 * s), _CARD, _LINE)
            self._text(hdc, x, y + int(7 * s), bw, int(12 * s), lbl, _MUTED, int(10 * s), center=True)
            v = (st.get("battery") or {}).get(key)
            lvl = int(v["level"]) if v and not v.get("stale") and v.get("level") is not None else None
            if lvl is None:
                self._text(hdc, x, y + int(24 * s), bw, int(22 * s), "–", _MUTED, int(15 * s), 600,
                           center=True)
            else:
                self._battery_text(hdc, x, y + int(24 * s), bw, int(22 * s), lvl,
                                   bool(v.get("charging")), s)
        y += bh + int(12 * s)

        # ---- noise control segmented control
        self._text(hdc, x0, y, cw, int(16 * s), "NOISE CONTROL", _MUTED, int(10 * s), 600)
        y += int(20 * s)
        sh = int(48 * s)
        self._rrect(hdc, x0, y, cw, sh, int(12 * s), _BG2, _LINE)
        third = cw // 3
        cur = st.get("mode")
        for i, (m, txt) in enumerate(self.MODES):
            x = x0 + i * third
            w = third if i < 2 else cw - 2 * third
            active = cur == m
            idx = hit("mode", m, x, y, w, sh, conn)
            if active:
                self._rrect(hdc, x + int(3 * s), y + int(3 * s), w - int(6 * s), sh - int(6 * s),
                            int(9 * s), _ACCENT)
                col = _WHITE
            elif conn and hovered(idx):
                col = _FG
            else:
                col = _MUTED if conn else _FAINT
            self._text(hdc, x + int(6 * s), y, w - int(12 * s), sh, txt, col, int(11 * s),
                       600 if active else 400, center=True)
        y += sh + int(12 * s)

        # ---- EQ preset chips
        self._text(hdc, x0, y, cw, int(16 * s), "AUDIO EFFECTS", _MUTED, int(10 * s), 600)
        y += int(20 * s)
        ch_h = int(36 * s)
        cwid = (cw - gap * 2) // 3
        cur_eq = st.get("eq")
        for i, (name, pid) in enumerate(self.EQS):
            x = x0 + i * (cwid + gap)
            active = cur_eq == pid
            idx = hit("eq", pid, x, y, cwid, ch_h, conn)
            if active:
                self._rrect(hdc, x, y, cwid, ch_h, int(10 * s), _ACCENT_SOFT, _ACCENT)
                col, wgt = _FG, 600
            elif conn and hovered(idx):
                self._rrect(hdc, x, y, cwid, ch_h, int(10 * s), _CARD_HI, _LINE)
                col, wgt = _FG, 400
            else:
                self._rrect(hdc, x, y, cwid, ch_h, int(10 * s), _BG2, _LINE)
                col, wgt = (_FG if conn else _FAINT), 400
            self._text(hdc, x, y, cwid, ch_h, name, col, int(11 * s), wgt, center=True)
        y += ch_h + int(12 * s)

        # ---- find-my-earbuds row with a switch
        rh = int(42 * s)
        idx = hit("find", None, x0, y, cw, rh, conn)
        self._rrect(hdc, x0, y, cw, rh, int(10 * s), _CARD_HI if (conn and hovered(idx)) else _CARD,
                    _LINE)
        self._text(hdc, x0 + int(14 * s), y, cw // 2, rh, "Find my earbuds",
                   _FG if conn else _FAINT, int(12 * s))
        self._switch(hdc, x0 + cw - int(14 * s) - int(38 * s), y + (rh - int(20 * s)) // 2,
                     int(38 * s), int(20 * s), bool(st.get("finding")))
        y += rh + gap

        # ---- PC-only in-ear detection switch (always available)
        idx = hit("pause_on_remove", None, x0, y, cw, rh, True)
        self._rrect(hdc, x0, y, cw, rh, int(10 * s), _CARD_HI if hovered(idx) else _CARD, _LINE)
        self._text(hdc, x0 + int(14 * s), y, cw - int(74 * s), rh, "In-ear on this PC", _FG, int(12 * s))
        self._switch(hdc, x0 + cw - int(14 * s) - int(38 * s), y + (rh - int(20 * s)) // 2,
                     int(38 * s), int(20 * s), bool(st.get("pause_on_remove")))
        y += rh + gap

        # ---- PC connect / disconnect row
        busy = bool(st.get("pc_busy"))
        idx = hit("pc", None, x0, y, cw, rh, not busy)
        self._rrect(hdc, x0, y, cw, rh, int(10 * s),
                    _CARD_HI if (not busy and hovered(idx)) else _CARD, _LINE)
        if busy:
            txt, col = "Working…", _MUTED
        elif st.get("pc_connected"):
            txt, col = "Disconnect this PC", _FG
        else:
            txt, col = "Connect to this PC", _FG
        self._text(hdc, x0, y, cw, rh, txt, col, int(12 * s), center=True)

    def _battery_text(self, hdc, x, y, w, h, lvl, chg, s):
        pct = f"{lvl}%"
        old = _gdi32.SelectObject(hdc, self._font(int(15 * s), 600))
        _gdi32.SetTextColor(hdc, _FG)
        _gdi32.SetBkMode(hdc, 1)
        sz = _SIZE2()
        _gdi32.GetTextExtentPoint32W(hdc, pct, len(pct), ctypes.byref(sz))
        bolt = 0
        if chg:
            bz = _SIZE2()
            _gdi32.GetTextExtentPoint32W(hdc, "⚡", 1, ctypes.byref(bz))
            bolt = bz.cx + int(3 * s)
        # The percentage stays dead centre, like in the cells without a bolt: the charging
        # mark hangs to its right instead of dragging the number sideways.
        sx = x + (w - sz.cx) // 2
        r = wt.RECT(sx, y, sx + sz.cx + 2, y + h)
        _user32.DrawTextW(hdc, pct, -1, ctypes.byref(r), _DT_SINGLELINE | _DT_VCENTER | _DT_NOPREFIX)
        _gdi32.SelectObject(hdc, old)
        if chg:
            self._text(hdc, sx + sz.cx + int(3 * s), y, bolt + 2, h, "⚡", _WARN, int(12 * s))

    @staticmethod
    def _status(st):
        parts = []
        for key, label in (("left", "L"), ("case", "C"), ("right", "R")):
            v = (st.get("battery") or {}).get(key)
            if v and not v.get("stale"):
                parts.append(f"{label} {v['level']}%{' ⚡' if v.get('charging') else ''}")
        return " · ".join(parts) if parts else "Earbuds connected"

    def _cleanup(self):
        for h in list(self._brushes.values()):
            _gdi32.DeleteObject(h)
        self._brushes = {}
        for h in list(self._fonts.values()):
            _gdi32.DeleteObject(h)
        self._fonts = {}
        if self._icon:
            _user32.DestroyIcon(self._icon)
            self._icon = None


# ============================================================================= tray icon

TRAY_CLASS = "NordBudsWidgetTray"
TRAY_ID = 1
WM_APP_TRAY = 0x8001                       # WM_APP + 1: messages the tray icon posts to us
WM_NULL = 0
NIM_ADD, NIM_MODIFY, NIM_DELETE = 0, 1, 2
NIF_MESSAGE, NIF_ICON, NIF_TIP = 0x1, 0x2, 0x4
IMAGE_ICON, LR_DEFAULTSIZE, LR_LOADFROMFILE = 1, 0x40, 0x10
MF_STRING, MF_POPUP, MF_GRAYED, MF_CHECKED = 0, 0x10, 0x1, 0x8
MF_SEPARATOR = 0x800
TPM_RIGHTBUTTON, TPM_NONOTIFY, TPM_RETURNCMD = 0x2, 0x80, 0x100

_shell32 = ctypes.WinDLL("shell32")
_shell32.Shell_NotifyIconW.argtypes = [wt.DWORD, ctypes.c_void_p]
_user32.CreatePopupMenu.restype = wt.HANDLE
_user32.AppendMenuW.argtypes = [wt.HANDLE, wt.UINT, ctypes.c_size_t, wt.LPCWSTR]
_user32.TrackPopupMenu.restype = ctypes.c_int
_user32.TrackPopupMenu.argtypes = [wt.HANDLE, wt.UINT, ctypes.c_int, ctypes.c_int, ctypes.c_int,
                                   wt.HWND, ctypes.c_void_p]
_user32.CheckMenuRadioItem.argtypes = [wt.HANDLE, wt.UINT, wt.UINT, wt.UINT, wt.UINT]
_user32.CheckMenuItem.argtypes = [wt.HANDLE, wt.UINT, wt.UINT]
_user32.DestroyMenu.argtypes = [wt.HANDLE]
_user32.GetCursorPos.argtypes = [ctypes.POINTER(wt.POINT)]
_user32.LoadImageW.restype = wt.HANDLE
_user32.LoadImageW.argtypes = [wt.HANDLE, wt.LPCWSTR, wt.UINT, ctypes.c_int, ctypes.c_int, wt.UINT]
_user32.RegisterWindowMessageW.restype = wt.UINT
_user32.RegisterWindowMessageW.argtypes = [wt.LPCWSTR]
_user32.SetForegroundWindow.argtypes = [wt.HWND]
_user32.DestroyIcon.argtypes = [wt.HANDLE]
_user32.SystemParametersInfoW.argtypes = [wt.UINT, wt.UINT, ctypes.c_void_p, wt.UINT]

QUIT = threading.Event()                           # set by shutdown_app: main() stops supervising
_URL = [None]                                      # the page URL, for reviving the card


def force_foreground(hwnd):
    """Bring a window up and to the foreground even though our process is not the active one."""
    k32 = ctypes.WinDLL("kernel32")
    try:
        fg = _user32.GetForegroundWindow()
        fg_tid = _user32.GetWindowThreadProcessId(fg, None) if fg else 0
        me = k32.GetCurrentThreadId()
        attached = bool(fg_tid and fg_tid != me and _user32.AttachThreadInput(me, fg_tid, True))
        try:
            _user32.ShowWindow(hwnd, 9)              # SW_RESTORE: undo a minimise from the taskbar
            _user32.BringWindowToTop(hwnd)
            _user32.SetForegroundWindow(hwnd)
        finally:
            if attached:
                _user32.AttachThreadInput(me, fg_tid, False)
    except Exception:
        pass


class _NOTIFYICONDATAW(ctypes.Structure):
    _fields_ = [("cbSize", wt.DWORD), ("hWnd", wt.HWND), ("uID", wt.UINT), ("uFlags", wt.UINT),
                ("uCallbackMessage", wt.UINT), ("hIcon", wt.HANDLE), ("szTip", wt.WCHAR * 128),
                ("dwState", wt.DWORD), ("dwStateMask", wt.DWORD), ("szInfo", wt.WCHAR * 256),
                ("uVersion", wt.UINT), ("szInfoTitle", wt.WCHAR * 64), ("dwInfoFlags", wt.DWORD),
                ("guidItem", _GUID), ("hBalloonIcon", wt.HANDLE)]


class Tray:
    """Taskbar notification-area icon. Left click opens the native quick panel above the icon,
    right click opens a menu with the same controls as the widget plus a force close. The icon
    exists from process start to exit, so the app always has a visible handle even if the
    widget window dies."""

    CARD, FIND, POR, QUIT = 2, 30, 31, 40
    MODE_IDS = {"off": 10, "anc": 11, "transparency": 12}
    EQ_IDS = {0: 20, 1: 21, 2: 22}
    MODE_LABELS = {"off": "Noise: off", "anc": "Noise: ANC", "transparency": "Noise: transparency"}

    def __init__(self, link):
        self.link = link
        self.widget = None
        self.hwnd = None
        self.icon = None
        self._proc = None
        self._nid = None
        self._taskbar_msg = 0
        self._last_click = 0.0
        self.ready = threading.Event()

    def start(self):
        self.icon = self._load_icon()
        self._taskbar_msg = _user32.RegisterWindowMessageW("TaskbarCreated")
        threading.Thread(target=self._pump, daemon=True).start()
        self.ready.wait(5)

    def stop(self):
        if self.hwnd and _user32.IsWindow(self.hwnd):
            _user32.PostMessageW(self.hwnd, 0x0010, 0, 0)               # WM_CLOSE

    def _load_icon(self):
        path = os.path.join(HERE, "nordbuds.ico")
        if not os.path.exists(path):
            return None
        try:
            return _user32.LoadImageW(None, path, IMAGE_ICON, 0, 0, LR_DEFAULTSIZE | LR_LOADFROMFILE)
        except Exception:
            return None

    def _add_icon(self):
        if not self.hwnd:
            return
        nid = _NOTIFYICONDATAW()
        nid.cbSize = ctypes.sizeof(nid)
        nid.hWnd = self.hwnd
        nid.uID = TRAY_ID
        nid.uFlags = NIF_MESSAGE | NIF_TIP | (NIF_ICON if self.icon else 0)
        nid.uCallbackMessage = WM_APP_TRAY
        nid.hIcon = self.icon
        nid.szTip = "Nord Buds Widget"
        self._nid = nid
        _shell32.Shell_NotifyIconW(NIM_ADD, ctypes.byref(nid))

    def _remove_icon(self):
        if self._nid:
            _shell32.Shell_NotifyIconW(NIM_DELETE, ctypes.byref(self._nid))
            self._nid = None

    def _pump(self):
        def proc(hwnd, msg, wp, lp):
            if msg == WM_APP_TRAY:
                m = lp & 0xFFFF
                if m == 0x0202:                            # left button up: the quick panel
                    self._toggle_flyout()
                elif m in (0x0205, 0x0206):                 # right button up / menu key
                    self._menu()
                return 0
            if msg and msg == self._taskbar_msg:            # Explorer restarted: put the icon back
                self._remove_icon()
                self._add_icon()
                return 0
            if msg == 0x0010:                               # WM_CLOSE: icon away, loop ends
                self._remove_icon()
                _user32.DestroyWindow(hwnd)
                return 0
            if msg == 0x0002:                               # WM_DESTROY
                _user32.PostQuitMessage(0)
            return _user32.DefWindowProcW(hwnd, msg, wp, lp)

        self._proc = _WNDPROC(proc)
        wc = _WNDCLASS()
        wc.lpfnWndProc = self._proc
        wc.lpszClassName = TRAY_CLASS
        _user32.RegisterClassW(ctypes.byref(wc))
        self.hwnd = _user32.CreateWindowExW(WS_EX_TOOLWINDOW, TRAY_CLASS, "NordBudsWidgetTray",
                                            WS_POPUP, 0, 0, 0, 0, None, None, None, None)
        self._add_icon()
        self.ready.set()
        msg = wt.MSG()
        while self.hwnd and _user32.GetMessageW(ctypes.byref(msg), None, 0, 0) > 0:
            _user32.TranslateMessage(ctypes.byref(msg))
            _user32.DispatchMessageW(ctypes.byref(msg))

    def _show_card(self):
        """Bring the desktop card back: expand it if it lives, revive it if it was closed."""
        w = self.widget
        if not w:
            return
        try:
            if w.alive():
                w.show()
            elif _URL[0] and w.revive(_URL[0]):
                w.show()
        except Exception:
            log(f"tray card revive failed: {sys.exc_info()[1]}")

    @staticmethod
    def _status_text(st):
        if st.get("connected"):
            parts = []
            for key, label in (("left", "L"), ("case", "C"), ("right", "R")):
                v = (st.get("battery") or {}).get(key)
                if v and not v.get("stale"):
                    parts.append(f"{label} {v['level']}%{' ⚡' if v.get('charging') else ''}")
            return " · ".join(parts) if parts else "Earbuds connected"
        if st.get("searching"):
            return "Looking for the earbuds…"
        if st.get("bt_on") is False:
            return "Bluetooth is off on this PC"
        return "Earbuds not connected"

    def _toggle_flyout(self):
        """Left click: pop the native quick panel up above the icon; click again to close it."""
        if QUIT.is_set():
            return
        now = time.time()
        if now - self._last_click < 0.3:
            return                                  # a double click must not open-then-close
        self._last_click = now
        f = _flyout_ref[0]
        if f and f.is_shown():
            f.hide()
            return
        if f and time.time() - f.hidden_at < FLYOUT_GRACE:
            return                                  # the click that just closed it: don't reopen
        if f is None or not (f.hwnd and _user32.IsWindow(f.hwnd)):
            f = _flyout_ref[0] = _TrayFlyout(self.link)      # first use, or the window died
        try:
            f.show()
        except Exception:
            log(f"flyout show failed: {sys.exc_info()[1]}")

    def _menu(self):
        f = _flyout_ref[0]
        if f and f.is_shown():
            f.hide()                                # the menu replaces the quick panel
        st = self.link.snapshot() if self.link else {}
        conn = st.get("connected")
        m = _user32.CreatePopupMenu()
        _user32.AppendMenuW(m, MF_STRING | MF_GRAYED, 0, self._status_text(st))
        _user32.AppendMenuW(m, MF_SEPARATOR, 0, None)
        _user32.AppendMenuW(m, MF_STRING, self.CARD, "Show desktop card")
        _user32.AppendMenuW(m, MF_SEPARATOR, 0, None)
        for mode, mid in self.MODE_IDS.items():
            _user32.AppendMenuW(m, MF_STRING | (0 if conn else MF_GRAYED), mid, self.MODE_LABELS[mode])
        _user32.AppendMenuW(m, MF_SEPARATOR, 0, None)
        for pid, eid in self.EQ_IDS.items():
            _user32.AppendMenuW(m, MF_STRING | (0 if conn else MF_GRAYED), eid, f"EQ: {EQ_PRESETS[pid]}")
        _user32.AppendMenuW(m, MF_STRING | (0 if conn else MF_GRAYED), self.FIND,
                            "Find earbuds" + (" (playing)" if st.get("finding") else ""))
        _user32.AppendMenuW(m, MF_SEPARATOR, 0, None)
        _user32.AppendMenuW(m, MF_STRING, self.POR, "In-ear detection (this PC)")
        _user32.AppendMenuW(m, MF_SEPARATOR, 0, None)
        _user32.AppendMenuW(m, MF_STRING, self.QUIT, "Close the app (force)")
        if conn and st.get("mode") in self.MODE_IDS:
            _user32.CheckMenuRadioItem(m, 10, 12, self.MODE_IDS[st["mode"]], 0)
        if conn and st.get("eq") in self.EQ_IDS:
            _user32.CheckMenuRadioItem(m, 20, 22, self.EQ_IDS[st["eq"]], 0)
        if st.get("finding"):
            _user32.CheckMenuItem(m, self.FIND, MF_CHECKED)
        if st.get("pause_on_remove"):
            _user32.CheckMenuItem(m, self.POR, MF_CHECKED)
        pt = wt.POINT()
        _user32.GetCursorPos(ctypes.byref(pt))
        # TrackPopupMenu wants us to own the foreground while the menu is open, and needs a
        # final WM_NULL so the menu closes when the mouse leaves (Microsoft KB135788).
        _user32.SetForegroundWindow(self.hwnd)
        cmd = _user32.TrackPopupMenu(m, TPM_RETURNCMD | TPM_RIGHTBUTTON | TPM_NONOTIFY,
                                     pt.x, pt.y, 0, self.hwnd, None)
        _user32.DestroyMenu(m)
        _user32.PostMessageW(self.hwnd, WM_NULL, 0, 0)
        self._dispatch(cmd, st)

    def _dispatch(self, cmd, st):
        if not cmd:
            return
        try:
            if cmd == self.CARD:
                self._show_card()
            elif cmd in self.MODE_IDS.values():
                mode = next(k for k, v in self.MODE_IDS.items() if v == cmd)
                self.link.act({"type": "mode", "mode": mode})
            elif cmd in self.EQ_IDS.values():
                pid = next(k for k, v in self.EQ_IDS.items() if v == cmd)
                self.link.act({"type": "eq", "id": pid})
            elif cmd == self.FIND:
                self.link.act({"type": "find", "on": not st.get("finding")})
            elif cmd == self.POR:
                self.link.act({"type": "cfg", "key": "pause_on_remove",
                               "on": not st.get("pause_on_remove")})
            elif cmd == self.QUIT:
                shutdown_app(self.widget, self.link)
        except Exception:
            log(f"tray action failed: {sys.exc_info()[1]}")


def shutdown_app(widget, link):
    """Force close: the card's Edge window gets WM_CLOSE, which unwinds guard() and main() the
    same way the panel's close button does, and the link is stopped at once. If the process is
    still alive after a few seconds, the whole Edge process tree is killed and we exit hard."""
    log("quit: requested")
    QUIT.set()
    try:
        if widget is not None:
            if widget.edge:
                _user32.PostMessageW(widget.edge, 0x0010, 0, 0)         # WM_CLOSE to Edge
            if widget.hwnd and _user32.IsWindow(widget.hwnd):
                _user32.PostMessageW(widget.hwnd, 0x0010, 0, 0)         # ...and to our host
        f = _flyout_ref[0]
        if f and f.hwnd:
            _user32.PostMessageW(f.hwnd, 0x0010, 0, 0)                  # ...and to the quick panel
    except Exception:
        pass
    if link is not None:
        link.close()
    threading.Timer(3.0, _force_kill, args=(widget,)).start()


def _force_kill(widget):
    log("quit: still alive after 3 s, killing the process tree")
    try:
        if _media_watcher is not None:
            _media_watcher.stop()
    except Exception:
        pass
    try:
        proc = getattr(widget, "proc", None)
        if proc and proc.poll() is None:
            subprocess.run(["taskkill", "/PID", str(proc.pid), "/T", "/F"],
                           capture_output=True, timeout=10, creationflags=0x08000000)
    except Exception:
        pass
    os._exit(0)


# ============================================================================= HTTP server

class Handler(BaseHTTPRequestHandler):
    link: BudsLink = None
    widget: DesktopWidget = None
    token = ""

    def log_message(self, *a):
        pass

    def _send(self, code, body, ctype="application/json"):
        data = body if isinstance(body, bytes) else json.dumps(body).encode("utf-8")
        try:
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
        except OSError:
            pass                                     # the page closed or dropped the request

    def _authorized(self):
        return secrets.compare_digest(self.headers.get("X-Token", ""), self.token)

    def do_GET(self):
        path = self.path.split("?", 1)[0]          # ignore the query: /<token>/?x=1 serves the page
        if path == f"/{self.token}/" or path == f"/{self.token}":
            with open(os.path.join(HERE, "nordbuds_ui.html"), "rb") as f:
                html = f.read().replace(b"__TOKEN__", self.token.encode())
            return self._send(200, html, "text/html; charset=utf-8")
        if path in ("/favicon.ico", "/icon.png"):
            name = "nordbuds.ico" if path.endswith(".ico") else "nordbuds.png"
            try:
                with open(os.path.join(HERE, name), "rb") as f:
                    return self._send(200, f.read(), "image/x-icon" if name.endswith(".ico") else "image/png")
            except OSError:
                return self._send(404, {"error": "no icon"})
        if path.startswith("/assets/nordbuds4pro/"):
            fname = path[len("/assets/nordbuds4pro/"):]
            if not fname or "/" in fname or "\\" in fname or ".." in fname:
                return self._send(403, {"error": "forbidden"})
            ext = os.path.splitext(fname)[1].lower()
            ctypes_map = {
                ".webp": "image/webp", ".webm": "video/webm", ".mp4": "video/mp4",
                ".png": "image/png", ".json": "application/json",
            }
            ctype = ctypes_map.get(ext)
            if not ctype:
                return self._send(404, {"error": "unsupported asset"})
            fpath = os.path.join(HERE, "assets", "nordbuds4pro", fname)
            try:
                with open(fpath, "rb") as f:
                    data = f.read()
                self.send_response(200)
                self.send_header("Content-Type", ctype)
                self.send_header("Cache-Control", "public, max-age=86400")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)
            except OSError:
                self._send(404, {"error": "asset not found"})
            return
        if path == "/api/ping":
            return self._send(200, {"ok": True})
        if path == "/api/view" and self._authorized():
            # The page keeps one of these requests hanging while it is open and Python answers it
            # the moment the widget is deactivated, so the page can fold itself the same way the
            # collapse button does. No polling, no wake-ups while nothing happens.
            w = self.widget
            if not w:
                return self._send(200, {"view": "", "fold": False})
            fold = w.wait_fold() if "hold" in self.path else w.fold_now()
            return self._send(200, {"view": w.view, "fold": fold})
        if path == "/api/state" and self._authorized():
            st = self.link.snapshot()
            st["view"] = self.widget.view if self.widget else "full"
            st["pinned"] = bool(self.widget and self.widget.fg_at_show)   # summoned by shortcut
            return self._send(200, st)
        self._send(404, {"error": "not found"})

    def do_POST(self):
        if not self._authorized() or self.headers.get("Content-Type", "") != "application/json":
            return self._send(403, {"error": "forbidden"})
        try:
            body = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0)) or 0) or b"{}")
        except ValueError:
            return self._send(400, {"error": "bad json"})
        if self.path == "/api/action":
            try:
                return self._send(200, self.link.act(body))
            except (KeyError, ValueError, TypeError) as e:
                return self._send(400, {"ok": False, "error": f"bad request: {e}"})
        if self.path == "/api/win":
            w, op = self.widget, body.get("op")
            if not w:
                return self._send(200, {"ok": False})
            if op in ("compact", "full"):
                return self._send(200, {"ok": w.set_view(op)})
            if op == "drag":
                w.drag()
                return self._send(200, {"ok": True})
            if op == "close":
                w.close()
                return self._send(200, {"ok": True})
            if op == "quit":
                shutdown_app(w, self.link)
                return self._send(200, {"ok": True})
            if op == "metrics":
                w.set_metrics(body.get("outer", 0), body.get("inner", 0), body.get("dpr", 1))
                return self._send(200, {"ok": True})
        self._send(404, {"error": "not found"})


def existing_instance():
    try:
        with open(INSTANCE_FILE, "r", encoding="utf-8") as f:
            inst = json.load(f)
        urllib.request.urlopen(f"http://127.0.0.1:{inst['port']}/api/ping", timeout=1.5)
        return inst
    except Exception:
        return None


def main(serve_only=False, startup=False):
    os.makedirs(APP_DIR, exist_ok=True)
    log(f"start args={sys.argv[1:]} exe={sys.executable}")
    _toast_app_id()                                             # show up in Windows notifications
    try:
        ctypes.windll.shcore.SetProcessDpiAwareness(2)              # per-monitor DPI aware
    except Exception:
        pass
    inst = None if serve_only else existing_instance()
    if inst:                                       # already running: stay quiet -- the tray icon
        log(f"already running on port {inst['port']}: nothing to open")   # and card are already up
        return

    link = BudsLink()
    link.start()
    global _media_watcher
    _media_watcher = MediaWatcher()                    # instant media state for the pause guard
    _media_watcher.start()
    Handler.link = link
    Handler.token = secrets.token_urlsafe(24)
    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    port = server.server_address[1]
    with open(INSTANCE_FILE, "w", encoding="utf-8") as f:
        json.dump({"port": port, "token": Handler.token, "pid": os.getpid()}, f)
    threading.Thread(target=server.serve_forever, daemon=True).start()

    tray = Tray(link)                                  # taskbar icon: available even if the
    tray.start()                                       # widget window never appears

    url = f"http://127.0.0.1:{port}/{Handler.token}/"
    _URL[0] = url                                     # the page URL, for reviving the card
    if serve_only:                                   # testing: no window, run until killed
        print(url, flush=True)
        while True:
            time.sleep(1)

    widget = DesktopWidget(link)
    Handler.widget = widget
    tray.widget = widget
    strays = close_stray_windows()                     # a crashed run can leave Edge windows
    end = time.time() + 1.5                            # that still own taskbar entries/profile
    while strays and time.time() < end and any(_user32.IsWindow(h) for h in strays):
        time.sleep(0.1)
    proc = widget.launch(url)
    widget.proc = proc
    log(f"edge launched: {getattr(proc, 'pid', None)}")
    if widget.attach():
        log(f"window attached hwnd={widget.hwnd}")
        threading.Thread(target=widget.guard, daemon=True).start()
    else:
        log("ERROR: widget window never appeared - killing the stalled Edge")
        kill_browser(proc)                           # no invisible taskbar window: retry clean
        widget.proc = None

    last_revive = 0.0
    while not QUIT.is_set():                         # the app lives in the tray until quit
        time.sleep(1)
        if widget.alive() or widget._user_closed or QUIT.is_set():
            continue
        if widget.proc and widget.proc.poll() is None:
            continue                                 # Edge is still coming up: give it time
        if time.time() - last_revive <= 15:
            continue                                 # rate limit: at most one try per 15 s
        log("card window is gone - reviving it")
        last_revive = time.time()
        widget.revive(url)
    log("supervisor: quit")

    link.close()
    server.shutdown()
    tray.stop()
    if _media_watcher is not None:
        _media_watcher.stop()
    try:
        os.remove(INSTANCE_FILE)
    except OSError:
        pass


if __name__ == "__main__":
    import traceback
    threading.excepthook = lambda a: log("thread error: " + "".join(traceback.format_exception(a.exc_type, a.exc_value, a.exc_traceback)))
    try:
        main(serve_only="--serve" in sys.argv, startup="--startup" in sys.argv)
    except Exception:
        log("FATAL: " + traceback.format_exc())
        raise
