# WifiTrayIcon

After Windows 11 24H2, the network icon is no longer displayed as an individual icon. This software restores that icon to the icon tray. It was made for use with [RetroBar](https://github.com/dremin/RetroBar), which hides the combined icon.

This is a fork of [xpewster/WifiTrayIcon](https://github.com/xpewster/WifiTrayIcon). It adds a built-in Wi-Fi network picker, because the native Windows flyout does not appear when a replacement taskbar such as RetroBar is used.

![Tray icon](https://github.com/xpewster/WifiTrayIcon/raw/master/example.png)

## Features

- Shows ethernet status or Wi-Fi status (including signal strength)
- Light or dark mode with theme auto-detection
- Left-click: list of nearby Wi-Fi networks, sorted by signal strength
  - Click a known or open network to connect
  - Click a new password-protected network to enter its password in a small dialog
  - Click the connected network (marked with a check) to disconnect
  - Hidden networks via "Hidden network..."
  - "Forget network" submenu to remove a saved network
  - Turn Wi-Fi on or off
- Right-click: menu to open related Windows settings, refresh, change icon theme, or exit

![Wi-Fi network list (network names hidden)](docs/menu.png)

## Behaviour worth knowing

- **Wrong password:** a profile that was just created for a first-time connection is removed again if the connection fails, so nothing is left behind. If a saved network stops working (for example the router password changed), you are asked whether to forget it and enter the password again.
- **Supported security:** WPA/WPA2-PSK and WPA3-SAE (password prompt), open networks, and 64-digit hex keys. WEP, enterprise (802.1X) and Enhanced Open (OWE) networks open Windows Settings instead.
- **Hidden networks** are assumed to be WPA2-PSK, or open when no password is entered.
- **Forgetting** a network that is shared with all users (an "All User" profile) or applied by policy may need administrator rights. The app tells you and opens Settings in that case.
- **Scanning** happens at start-up and when the menu is opened, not on a timer. Networks stay listed for five minutes after they were last seen, because drivers often return partial scan results.
- **Location:** on recent Windows 11 builds, listing Wi-Fi networks may require Location services to be on. If the list is empty, the menu offers a shortcut to the Location settings.
- Saved passwords are stored by Windows in the normal per-user Wi-Fi profile. This app does not store them.

## Build

Requires the Visual Studio C++ build tools (MSVC) and the Windows SDK. From a "x64 Native Tools" prompt:

```
rc /nologo /fo app.res app.rc
cl /nologo /EHsc /std:c++17 /W4 /DUNICODE /D_UNICODE /O2 /Fe:WifiTrayIcon.exe wifi_tray_icon.cpp app.res ^
   /link /SUBSYSTEM:WINDOWS user32.lib shell32.lib wlanapi.lib iphlpapi.lib ws2_32.lib ole32.lib advapi32.lib
```

or run `build.bat` after adjusting the Visual Studio path inside it.
The executable is not code signed, so antivirus engines may flag it. Building it yourself from source is the safest option.

## Status and limitations

- Limited testing so far: tested on Windows 11 24H2 with RetroBar and one Realtek adapter.
- At most 40 networks are listed.
- Captive-portal sign-in pages depend on Windows opening them.
- Whether a manual disconnect stays disconnected, or Windows reconnects by itself, is up to Windows.

## Credits

Original project and tray-icon code by [xpewster](https://github.com/xpewster/WifiTrayIcon).
