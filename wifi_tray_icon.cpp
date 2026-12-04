#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <windowsx.h>       // GET_X_LPARAM / GET_Y_LPARAM
#include <shellapi.h>
#include <iphlpapi.h>       // transitively pulls in netioapi.h
#include <wlanapi.h>
#include <netlistmgr.h>     // INetworkListManager
#include <ocidl.h>          // IConnectionPointContainer
#include <IPTypes.h>

#include <algorithm>
#include <cwctype>
#include <string>
#include <vector>

#include "resource.h"

// =============================================================================
// Constants
// =============================================================================

constexpr UINT WM_TRAY_CALLBACK = WM_APP + 1;
constexpr UINT WM_RECOMPUTE     = WM_APP + 2;

constexpr wchar_t kWindowClassName[] = L"NetworkTrayHiddenWindow";
constexpr wchar_t kAppMutexName[]    = L"Local\\NetworkTray-{a1b2c3d4-e5f6-7890-1234-567890abcdef}";


static constexpr GUID kTrayIconGuid =
    { 0xa1b2c3d4, 0xe5f6, 0x7890,
      { 0x12, 0x34, 0x56, 0x78, 0x90, 0xab, 0xcd, 0xef } };

// =============================================================================
// State types
// =============================================================================

enum class InterfaceType { None, Ethernet, WiFi };
enum class ConnectivityState { Disconnected, Limited, Internet };
enum class ThemePref { Auto = 0, Light = 1, Dark = 2 };

struct NetworkState {
    InterfaceType     type         = InterfaceType::None;
    ConnectivityState connectivity = ConnectivityState::Disconnected;
    int               signalQuality = 0;     // 0..100, Wi-Fi only
    std::wstring      ssid;                   // Wi-Fi only
    std::wstring      adapterName;
    bool              radioOff      = false;  // Wi-Fi radio disabled / no adapter

    bool operator==(const NetworkState& o) const {
        return type == o.type
            && connectivity == o.connectivity
            && signalQuality == o.signalQuality
            && ssid == o.ssid
            && adapterName == o.adapterName
            && radioOff == o.radioOff;
    }
    bool operator!=(const NetworkState& o) const { return !(*this == o); }
};

// =============================================================================
// Globals
// =============================================================================

namespace g {
    HINSTANCE                hInstance        = nullptr;
    HWND                     hWnd             = nullptr;
    UINT                     taskbarCreatedMsg = 0;

    HANDLE                   wlanHandle       = nullptr;
    HANDLE                   ipChangeHandle   = nullptr;

    INetworkListManager*     nlm              = nullptr;
    IConnectionPoint*        nlmConnPoint     = nullptr;
    DWORD                    nlmCookie        = 0;

    NetworkState             currentState;
    ThemePref                themePref         = ThemePref::Auto;
}

// =============================================================================
// NLM event sink
// =============================================================================

class NlmEventSink : public INetworkListManagerEvents {
    LONG m_ref = 1;
public:
    STDMETHODIMP QueryInterface(REFIID riid, void** ppv) override {
        if (!ppv) return E_POINTER;
        if (riid == IID_IUnknown || riid == IID_INetworkListManagerEvents) {
            *ppv = this;
            AddRef();
            return S_OK;
        }
        *ppv = nullptr;
        return E_NOINTERFACE;
    }
    STDMETHODIMP_(ULONG) AddRef() override  { return InterlockedIncrement(&m_ref); }
    STDMETHODIMP_(ULONG) Release() override {
        LONG r = InterlockedDecrement(&m_ref);
        if (r == 0) delete this;
        return r;
    }
    STDMETHODIMP ConnectivityChanged(NLM_CONNECTIVITY /*newConnectivity*/) override {
        if (g::hWnd) PostMessageW(g::hWnd, WM_RECOMPUTE, 0, 0);
        return S_OK;
    }
};

// =============================================================================
// Worker-thread notification callbacks — only post; do not touch shared state
// =============================================================================

constexpr UINT WM_WIFI_RESULT     = WM_APP + 3;   // lParam = WifiResult*, receiver deletes it
constexpr UINT WM_WIFI_SCAN_DONE  = WM_APP + 5;
constexpr UINT_PTR kAttemptTimerId = 2;
constexpr UINT kAttemptTimeoutMs   = 25 * 1000;

struct WifiResult {
    std::wstring profile;
    ULONG        reason;
    bool         success;
};

static void CALLBACK WlanNotificationCallback(PWLAN_NOTIFICATION_DATA d, PVOID) {
    if (!g::hWnd) return;
    if (d && d->NotificationSource == WLAN_NOTIFICATION_SOURCE_ACM) {
        if (d->NotificationCode == wlan_notification_acm_scan_complete) {
            PostMessageW(g::hWnd, WM_WIFI_SCAN_DONE, 0, 0);
        } else if ((d->NotificationCode == wlan_notification_acm_connection_attempt_fail ||
                    d->NotificationCode == wlan_notification_acm_connection_complete) && d->pData) {
            // Report which profile it was about; the UI thread decides whether it matters.
            auto* c = reinterpret_cast<PWLAN_CONNECTION_NOTIFICATION_DATA>(d->pData);
            auto* r = new WifiResult{
                c->strProfileName, c->wlanReasonCode,
                d->NotificationCode == wlan_notification_acm_connection_complete &&
                    c->wlanReasonCode == WLAN_REASON_CODE_SUCCESS };
            if (!PostMessageW(g::hWnd, WM_WIFI_RESULT, 0, reinterpret_cast<LPARAM>(r))) delete r;
        }
    }
    PostMessageW(g::hWnd, WM_RECOMPUTE, 0, 0);
}

static void CALLBACK IpInterfaceChangeCallback(PVOID, PMIB_IPINTERFACE_ROW, MIB_NOTIFICATION_TYPE) {
    if (g::hWnd) PostMessageW(g::hWnd, WM_RECOMPUTE, 0, 0);
}

// =============================================================================
// State computation
// =============================================================================

// Pick the "best" interface index that would carry traffic to the internet.
// Falls back to 0 (caller will then try any-up adapter).
static DWORD FindBestInterfaceIndex() {
    SOCKADDR_IN dest = {};
    dest.sin_family = AF_INET;
    InetPtonW(AF_INET, L"8.8.8.8", &dest.sin_addr);
    DWORD idx = 0;
    if (GetBestInterfaceEx(reinterpret_cast<sockaddr*>(&dest), &idx) != NO_ERROR) return 0;
    return idx;
}

static bool InitWlan();
static void ShutdownWlan();

// WlanEnumInterfaces that also copes with the WLAN service not being up yet
// (app started early at logon) and with a handle gone stale after sleep or an
// adapter being unplugged: the handle is reopened once and the call retried.
static bool EnumWlanInterfaces(PWLAN_INTERFACE_INFO_LIST* out) {
    *out = nullptr;
    for (int attempt = 0; attempt < 2; ++attempt) {
        if (!g::wlanHandle && !InitWlan()) return false;
        DWORD rc = WlanEnumInterfaces(g::wlanHandle, nullptr, out);
        if (rc == ERROR_SUCCESS && *out) return true;
        if (rc == ERROR_INVALID_HANDLE) { ShutdownWlan(); continue; }
        return false;
    }
    return false;
}

static void FillWiFiDetails(NetworkState& state) {
    PWLAN_INTERFACE_INFO_LIST ifList = nullptr;
    if (!EnumWlanInterfaces(&ifList)) return;

    bool anyConnected = false;
    for (DWORD i = 0; i < ifList->dwNumberOfItems; ++i) {
        const auto& info = ifList->InterfaceInfo[i];
        if (info.isState != wlan_interface_state_connected) continue;
        anyConnected = true;

        DWORD dataSize = 0;
        PVOID data = nullptr;
        WLAN_OPCODE_VALUE_TYPE opType = wlan_opcode_value_type_invalid;
        if (WlanQueryInterface(g::wlanHandle, &info.InterfaceGuid,
                wlan_intf_opcode_current_connection, nullptr,
                &dataSize, &data, &opType) != ERROR_SUCCESS || !data) {
            continue;
        }
        auto* attrs = reinterpret_cast<WLAN_CONNECTION_ATTRIBUTES*>(data);
        state.signalQuality = static_cast<int>(attrs->wlanAssociationAttributes.wlanSignalQuality);

        const auto& ssid = attrs->wlanAssociationAttributes.dot11Ssid;
        if (ssid.uSSIDLength > 0) {
            int n = MultiByteToWideChar(CP_UTF8, 0,
                reinterpret_cast<LPCSTR>(ssid.ucSSID),
                static_cast<int>(ssid.uSSIDLength), nullptr, 0);
            if (n > 0) {
                state.ssid.assign(n, L'\0');
                MultiByteToWideChar(CP_UTF8, 0,
                    reinterpret_cast<LPCSTR>(ssid.ucSSID),
                    static_cast<int>(ssid.uSSIDLength),
                    state.ssid.data(), n);
            }
        }
        WlanFreeMemory(data);
        break;
    }

    if (!anyConnected) {
        // Wi-Fi adapter present but not associated. Treat as no Wi-Fi for icon
        // purposes; the caller will fall back to other interfaces or off.
        state.type = InterfaceType::None;
        state.radioOff = true;
    }
    WlanFreeMemory(ifList);
}

static NetworkState ComputeNetworkState() {
    NetworkState state;

    // 1. Overall connectivity from NLM
    NLM_CONNECTIVITY conn = NLM_CONNECTIVITY_DISCONNECTED;
    if (g::nlm) g::nlm->GetConnectivity(&conn);

    constexpr int kInternetMask =
        NLM_CONNECTIVITY_IPV4_INTERNET | NLM_CONNECTIVITY_IPV6_INTERNET;
    constexpr int kLocalMask =
        NLM_CONNECTIVITY_IPV4_LOCALNETWORK | NLM_CONNECTIVITY_IPV6_LOCALNETWORK
      | NLM_CONNECTIVITY_IPV4_SUBNET      | NLM_CONNECTIVITY_IPV6_SUBNET
      | NLM_CONNECTIVITY_IPV4_NOTRAFFIC   | NLM_CONNECTIVITY_IPV6_NOTRAFFIC;

    if (conn & kInternetMask)       state.connectivity = ConnectivityState::Internet;
    else if (conn & kLocalMask)     state.connectivity = ConnectivityState::Limited;
    else                            state.connectivity = ConnectivityState::Disconnected;

    // 2. Find the primary outbound interface and classify it
    DWORD bestIfIndex = FindBestInterfaceIndex();

    ULONG bufLen = 16 * 1024;
    std::vector<BYTE> buf;
    PIP_ADAPTER_ADDRESSES adapters = nullptr;
    DWORD rc = ERROR_BUFFER_OVERFLOW;
    for (int attempt = 0; attempt < 3 && rc == ERROR_BUFFER_OVERFLOW; ++attempt) {
        buf.resize(bufLen);
        adapters = reinterpret_cast<PIP_ADAPTER_ADDRESSES>(buf.data());
        rc = GetAdaptersAddresses(AF_UNSPEC,
            GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER,
            nullptr, adapters, &bufLen);
    }

    auto classify = [&](PIP_ADAPTER_ADDRESSES a) {
        if (a->IfType == IF_TYPE_ETHERNET_CSMACD) state.type = InterfaceType::Ethernet;
        else if (a->IfType == IF_TYPE_IEEE80211)  state.type = InterfaceType::WiFi;
        if (a->FriendlyName) state.adapterName = a->FriendlyName;
    };

    if (rc == NO_ERROR && adapters) {
        PIP_ADAPTER_ADDRESSES matched = nullptr;
        PIP_ADAPTER_ADDRESSES anyUpEth = nullptr;
        PIP_ADAPTER_ADDRESSES anyUpWifi = nullptr;
        for (auto* a = adapters; a; a = a->Next) {
            const bool isEth  = (a->IfType == IF_TYPE_ETHERNET_CSMACD);
            const bool isWifi = (a->IfType == IF_TYPE_IEEE80211);
            if (!isEth && !isWifi) continue;
            if (a->OperStatus != IfOperStatusUp) continue;
            if (a->IfIndex == bestIfIndex) { matched = a; break; }
            if (isEth  && !anyUpEth)  anyUpEth  = a;
            if (isWifi && !anyUpWifi) anyUpWifi = a;
        }
        if      (matched)     classify(matched);
        else if (anyUpEth)    classify(anyUpEth);
        else if (anyUpWifi)   classify(anyUpWifi);
    }

    // 3. If we picked Wi-Fi, fetch signal + SSID
    if (state.type == InterfaceType::WiFi) {
        FillWiFiDetails(state);
    }

    return state;
}

// =============================================================================
// Theme detection
// =============================================================================

// Each dark icon resource ID equals its light counterpart plus this offset.
constexpr int kDarkIconOffset = 1000;

static constexpr wchar_t kSettingsKey[] = L"Software\\NetworkTray";

// The taskbar follows "SystemUsesLightTheme" Returns true when the taskbar is light. Defaults
// to light if the value is missing or unreadable.
static bool SystemUsesLightTheme() {
    DWORD value = 1;
    DWORD size  = sizeof(value);
    if (RegGetValueW(HKEY_CURRENT_USER,
            L"Software\\Microsoft\\Windows\\CurrentVersion\\Themes\\Personalize",
            L"SystemUsesLightTheme", RRF_RT_REG_DWORD,
            nullptr, &value, &size) != ERROR_SUCCESS) {
        return true;
    }
    return value != 0;
}

static bool UseDarkIcons() {
    switch (g::themePref) {
        case ThemePref::Light: return true;
        case ThemePref::Dark:  return false;
        case ThemePref::Auto:
        default:               return !SystemUsesLightTheme();
    }
}

// Resolves a (light) icon resource ID to the variant matching the active theme.
static int ThemedIcon(int lightId) {
    return UseDarkIcons() ? lightId + kDarkIconOffset : lightId;
}

static void LoadThemePref() {
    DWORD value = 0;
    DWORD size  = sizeof(value);
    if (RegGetValueW(HKEY_CURRENT_USER, kSettingsKey, L"ThemePref",
            RRF_RT_REG_DWORD, nullptr, &value, &size) == ERROR_SUCCESS
        && value <= static_cast<DWORD>(ThemePref::Dark)) {
        g::themePref = static_cast<ThemePref>(value);
    }
}

static void SaveThemePref() {
    HKEY key = nullptr;
    if (RegCreateKeyExW(HKEY_CURRENT_USER, kSettingsKey, 0, nullptr, 0,
            KEY_SET_VALUE, nullptr, &key, nullptr) == ERROR_SUCCESS) {
        DWORD value = static_cast<DWORD>(g::themePref);
        RegSetValueExW(key, L"ThemePref", 0, REG_DWORD,
            reinterpret_cast<const BYTE*>(&value), sizeof(value));
        RegCloseKey(key);
    }
}

// =============================================================================
// Icon + tooltip selection
// =============================================================================

static int IconResourceForState(const NetworkState& s) {
    if (s.type == InterfaceType::WiFi) {
        int bars = s.signalQuality / 20;
        if (bars < 0) bars = 0;
        if (bars > 4) bars = 4;
        switch (s.connectivity) {
            case ConnectivityState::Internet: return IDI_WIFI_0 + bars;
            case ConnectivityState::Limited:  return IDI_WIFI_0_LIMITED + bars;
            default:                          return IDI_WIFI_OFF;
        }
    }
    if (s.type == InterfaceType::Ethernet) {
        switch (s.connectivity) {
            case ConnectivityState::Internet: return IDI_ETHERNET;
            case ConnectivityState::Limited:  return IDI_ETHERNET_LIMITED;
            default:                          return IDI_ETHERNET_UNPLUGGED;
        }
    }
    return IDI_DISCONNECTED;
}

static std::wstring TooltipForState(const NetworkState& s) {
    wchar_t buf[128] = {};
    auto suffix = [&](ConnectivityState c) -> const wchar_t* {
        switch (c) {
            case ConnectivityState::Internet: return L"";
            case ConnectivityState::Limited:  return L" — No internet";
            default:                          return L" — Disconnected";
        }
    };
    switch (s.type) {
    case InterfaceType::WiFi:
        if (s.ssid.empty())
            swprintf_s(buf, L"Wi-Fi%s", suffix(s.connectivity));
        else
            swprintf_s(buf, L"%s (%d%%)%s", s.ssid.c_str(), s.signalQuality,
                       suffix(s.connectivity));
        break;
    case InterfaceType::Ethernet:
        swprintf_s(buf, L"Ethernet: %s",
            s.connectivity == ConnectivityState::Internet ? L"Connected" :
            s.connectivity == ConnectivityState::Limited  ? L"No internet" :
                                                             L"Unplugged");
        break;
    default:
        wcscpy_s(buf, L"Not connected");
        break;
    }
    return buf;
}

// =============================================================================
// Tray icon management
// =============================================================================

static void FillNotifyIconData(NOTIFYICONDATAW& nid) {
    ZeroMemory(&nid, sizeof(nid));
    nid.cbSize           = sizeof(nid);
    nid.hWnd             = g::hWnd;
    nid.uFlags           = NIF_MESSAGE | NIF_ICON | NIF_TIP | NIF_GUID | NIF_SHOWTIP;
    nid.uCallbackMessage = WM_TRAY_CALLBACK;
    nid.guidItem         = kTrayIconGuid;
}

static void AddTrayIcon() {
    NOTIFYICONDATAW nid;
    FillNotifyIconData(nid);
    nid.hIcon = LoadIconW(g::hInstance, MAKEINTRESOURCEW(ThemedIcon(IDI_DISCONNECTED)));
    wcscpy_s(nid.szTip, L"Network");
    Shell_NotifyIconW(NIM_ADD, &nid);

    nid.uVersion = NOTIFYICON_VERSION_4;
    Shell_NotifyIconW(NIM_SETVERSION, &nid);
}

static void UpdateTrayIcon(const NetworkState& state) {
    int iconId = ThemedIcon(IconResourceForState(state));
    HICON hIcon = static_cast<HICON>(LoadImageW(g::hInstance, MAKEINTRESOURCEW(iconId),
        IMAGE_ICON, 0, 0, LR_DEFAULTSIZE | LR_SHARED));
    if (!hIcon) hIcon = LoadIconW(g::hInstance, MAKEINTRESOURCEW(ThemedIcon(IDI_DISCONNECTED)));

    NOTIFYICONDATAW nid;
    FillNotifyIconData(nid);
    nid.hIcon = hIcon;

    std::wstring tip = TooltipForState(state);
    wcsncpy_s(nid.szTip, tip.c_str(), _TRUNCATE);

    Shell_NotifyIconW(NIM_MODIFY, &nid);
}

static void RemoveTrayIcon() {
    NOTIFYICONDATAW nid;
    ZeroMemory(&nid, sizeof(nid));
    nid.cbSize   = sizeof(nid);
    nid.hWnd     = g::hWnd;
    nid.uFlags   = NIF_GUID;
    nid.guidItem = kTrayIconGuid;
    Shell_NotifyIconW(NIM_DELETE, &nid);
}

// =============================================================================
// Recompute & dispatch
// =============================================================================

static void Recompute() {
    NetworkState s = ComputeNetworkState();
    if (s != g::currentState) {
        g::currentState = std::move(s);
        UpdateTrayIcon(g::currentState);
    }
}

// =============================================================================
// Context menu
// =============================================================================

// -----------------------------------------------------------------------------
// Wi-Fi network picker.
//
// The native Windows flyout (ms-availablenetworks:) anchors itself to the real
// taskbar, so it does not show up when a replacement shell bar such as RetroBar
// is in use. Instead we list the networks ourselves through the WLAN API and
// connect / disconnect / forget on click.
// -----------------------------------------------------------------------------

constexpr UINT IDM_WIFI_LIST     = 220;   // context-menu entry that opens the picker
constexpr UINT IDM_WIFI_RADIO    = 221;   // turn Wi-Fi on / off
constexpr UINT IDM_WIFI_HIDDEN   = 222;   // connect to a hidden network
constexpr UINT IDM_WIFI_LOCATION = 223;   // open the Location settings page
constexpr UINT IDM_WIFI_BASE     = 5000;  // + index into g_menuEntries
constexpr UINT IDM_FORGET_BASE   = 6000;  // + index into g_forgetEntries
constexpr size_t kMaxNetworks    = 40;
constexpr size_t kMaxForget      = 40;

// Drivers return partial scan results, so a single snapshot flickers. A network
// stays listed until it has been missing from every scan for this long.
constexpr ULONGLONG kWifiStaleMs = 5 * 60 * 1000;

// DOT11_AUTH_ALGO_WPA3_SAE is 9 but is missing from older SDK headers.
constexpr int kAuthWpa3Sae = 9;

static POINT g_lastClick = {};

struct WifiEntry {
    GUID         iface{};
    std::wstring ssid;
    std::wstring ssidHex;          // raw SSID bytes, used in profiles (any encoding)
    std::wstring profile;
    bool         hasProfile = false;
    bool         secure     = false;
    bool         connected  = false;
    ULONG        quality    = 0;
    ULONGLONG    lastSeen   = 0;   // GetTickCount64() of the last scan that saw it
    DOT11_AUTH_ALGORITHM   auth   = DOT11_AUTH_ALGO_80211_OPEN;
    DOT11_CIPHER_ALGORITHM cipher = DOT11_CIPHER_ALGO_NONE;
};

struct ForgetEntry {
    GUID         iface{};
    std::wstring profile;
};

static std::vector<WifiEntry>   g_wifiEntries;    // long-lived cache
static std::vector<WifiEntry>   g_menuEntries;    // what the open menu was built from
static std::vector<ForgetEntry> g_forgetEntries;  // ditto, for the Forget submenu
static bool                     g_accessDenied = false;   // scan refused (Location off?)

// The connection attempt currently in flight (at most one).
struct Attempt {
    bool         active  = false;
    WifiEntry    entry;
    std::wstring profile;          // profile name Windows will report back
    bool         created = false;  // we saved this profile for this attempt
};
static Attempt g_attempt;

static int Msg(const std::wstring& text, UINT type = MB_OK | MB_ICONWARNING) {
    return MessageBoxW(nullptr, text.c_str(), L"Network", type | MB_SETFOREGROUND | MB_TOPMOST);
}

static void OpenWifiSettings() {
    ShellExecuteW(nullptr, L"open", L"ms-settings:network-wifi", nullptr, nullptr, SW_SHOW);
}

static std::wstring SsidToWide(const DOT11_SSID& ssid) {
    if (ssid.uSSIDLength == 0) return L"";
    auto conv = [&](UINT cp, DWORD flags) {
        std::wstring out;
        int n = MultiByteToWideChar(cp, flags, reinterpret_cast<LPCSTR>(ssid.ucSSID),
            static_cast<int>(ssid.uSSIDLength), nullptr, 0);
        if (n > 0) {
            out.assign(n, L'\0');
            MultiByteToWideChar(cp, flags, reinterpret_cast<LPCSTR>(ssid.ucSSID),
                static_cast<int>(ssid.uSSIDLength), out.data(), n);
        }
        return out;
    };
    std::wstring s = conv(CP_UTF8, MB_ERR_INVALID_CHARS);
    if (s.empty()) s = conv(CP_ACP, 0);          // legacy single-byte SSIDs
    return s;
}

static std::wstring BytesToHex(const BYTE* p, size_t n) {
    static const wchar_t* d = L"0123456789ABCDEF";
    std::wstring out;
    for (size_t i = 0; i < n; ++i) { out += d[p[i] >> 4]; out += d[p[i] & 0xF]; }
    return out;
}

static std::wstring XmlEscape(const std::wstring& s) {
    std::wstring o;
    for (wchar_t c : s) {
        switch (c) {
            case L'&':  o += L"&amp;";  break;
            case L'<':  o += L"&lt;";   break;
            case L'>':  o += L"&gt;";   break;
            case L'"':  o += L"&quot;"; break;
            case L'\'': o += L"&apos;"; break;
            default:    o += c;
        }
    }
    return o;
}

// In a menu label '&' marks an accelerator; a literal one must be doubled.
static std::wstring MenuEscape(const std::wstring& s) {
    std::wstring o;
    for (wchar_t c : s) { if (c == L'&') o += L'&'; o += c; }
    return o;
}

static void ScrubString(std::wstring& s) {
    if (!s.empty()) SecureZeroMemory(s.data(), s.size() * sizeof(wchar_t));
    s.clear();
}

// Ask every Wi-Fi adapter for a fresh scan. Asynchronous: the driver reports
// back with a scan-complete notification, and the cache is refreshed then.
static void ScanWifiNow() {
    PWLAN_INTERFACE_INFO_LIST ifList = nullptr;
    if (!EnumWlanInterfaces(&ifList)) return;
    for (DWORD i = 0; i < ifList->dwNumberOfItems; ++i) {
        DWORD rc = WlanScan(g::wlanHandle, &ifList->InterfaceInfo[i].InterfaceGuid,
                            nullptr, nullptr, nullptr);
        if (rc == ERROR_ACCESS_DENIED) g_accessDenied = true;
    }
    WlanFreeMemory(ifList);
}

// Read what the driver currently knows and merge it into the long-lived cache.
static void CollectWifiNetworks() {
    PWLAN_INTERFACE_INFO_LIST ifList = nullptr;
    if (!EnumWlanInterfaces(&ifList)) return;

    std::vector<WifiEntry> snap;
    bool denied = false, anyOk = false;

    for (DWORD i = 0; i < ifList->dwNumberOfItems; ++i) {
        const GUID& guid = ifList->InterfaceInfo[i].InterfaceGuid;

        PWLAN_AVAILABLE_NETWORK_LIST nets = nullptr;
        DWORD rc = WlanGetAvailableNetworkList(g::wlanHandle, &guid, 0, nullptr, &nets);
        if (rc == ERROR_ACCESS_DENIED) denied = true;
        if (rc != ERROR_SUCCESS || !nets) continue;
        anyOk = true;

        for (DWORD n = 0; n < nets->dwNumberOfItems; ++n) {
            const WLAN_AVAILABLE_NETWORK& a = nets->Network[n];
            if (a.dot11BssType != dot11_BSS_type_infrastructure) continue;
            std::wstring ssid = SsidToWide(a.dot11Ssid);
            if (ssid.empty()) continue;           // hidden: see "Other network..."

            WifiEntry e;
            e.iface      = guid;
            e.ssid       = ssid;
            e.ssidHex    = BytesToHex(a.dot11Ssid.ucSSID, a.dot11Ssid.uSSIDLength);
            e.profile    = a.strProfileName;
            e.hasProfile = (a.dwFlags & WLAN_AVAILABLE_NETWORK_HAS_PROFILE) != 0;
            e.connected  = (a.dwFlags & WLAN_AVAILABLE_NETWORK_CONNECTED) != 0;
            e.secure     = a.bSecurityEnabled != FALSE;
            e.quality    = a.wlanSignalQuality;
            e.auth       = a.dot11DefaultAuthAlgorithm;
            e.cipher     = a.dot11DefaultCipherAlgorithm;
            e.lastSeen   = GetTickCount64();

            // Same SSID can appear several times (multiple BSSIDs / bands).
            bool merged = false;
            for (auto& ex : snap) {
                if (ex.ssid != e.ssid) continue;
                merged = true;
                if ((e.connected && !ex.connected) ||
                    (e.connected == ex.connected && e.quality > ex.quality)) ex = e;
                break;
            }
            if (!merged) snap.push_back(std::move(e));
        }
        WlanFreeMemory(nets);
    }
    WlanFreeMemory(ifList);

    if (denied) g_accessDenied = true;
    else if (anyOk) g_accessDenied = false;

    // Merge the snapshot into the long-lived list.
    for (auto& old : g_wifiEntries) old.connected = false;   // re-set from snapshot below
    for (auto& s : snap) {
        auto it = std::find_if(g_wifiEntries.begin(), g_wifiEntries.end(),
            [&](const WifiEntry& x) { return x.ssid == s.ssid; });
        if (it != g_wifiEntries.end()) *it = s; else g_wifiEntries.push_back(s);
    }
    const ULONGLONG now = GetTickCount64();
    g_wifiEntries.erase(std::remove_if(g_wifiEntries.begin(), g_wifiEntries.end(),
        [&](const WifiEntry& x) { return now - x.lastSeen > kWifiStaleMs; }), g_wifiEntries.end());

    std::sort(g_wifiEntries.begin(), g_wifiEntries.end(),
        [](const WifiEntry& a, const WifiEntry& b) {
            if (a.connected != b.connected) return a.connected;
            return a.quality > b.quality;
        });
    if (g_wifiEntries.size() > kMaxNetworks) g_wifiEntries.resize(kMaxNetworks);
}

// Saved profiles we are allowed to delete (group-policy ones are not).
static void CollectProfiles() {
    g_forgetEntries.clear();
    PWLAN_INTERFACE_INFO_LIST ifList = nullptr;
    if (!EnumWlanInterfaces(&ifList)) return;

    for (DWORD i = 0; i < ifList->dwNumberOfItems; ++i) {
        const GUID& guid = ifList->InterfaceInfo[i].InterfaceGuid;
        PWLAN_PROFILE_INFO_LIST list = nullptr;
        if (WlanGetProfileList(g::wlanHandle, &guid, nullptr, &list) != ERROR_SUCCESS || !list)
            continue;
        for (DWORD p = 0; p < list->dwNumberOfItems; ++p) {
            const WLAN_PROFILE_INFO& pi = list->ProfileInfo[p];
            if (pi.dwFlags & WLAN_PROFILE_GROUP_POLICY) continue;
            bool dup = false;
            for (auto& f : g_forgetEntries)
                if (_wcsicmp(f.profile.c_str(), pi.strProfileName) == 0) { dup = true; break; }
            if (!dup) g_forgetEntries.push_back({ guid, pi.strProfileName });
        }
        WlanFreeMemory(list);
    }
    WlanFreeMemory(ifList);

    std::sort(g_forgetEntries.begin(), g_forgetEntries.end(),
        [](const ForgetEntry& a, const ForgetEntry& b) {
            return _wcsicmp(a.profile.c_str(), b.profile.c_str()) < 0;
        });
    if (g_forgetEntries.size() > kMaxForget) g_forgetEntries.resize(kMaxForget);
}

static bool IsConnectedTo(const GUID& iface, const std::wstring& profile) {
    if (!g::wlanHandle) return false;
    DWORD size = 0;
    PVOID data = nullptr;
    WLAN_OPCODE_VALUE_TYPE op = wlan_opcode_value_type_invalid;
    if (WlanQueryInterface(g::wlanHandle, &iface, wlan_intf_opcode_current_connection,
            nullptr, &size, &data, &op) != ERROR_SUCCESS || !data) return false;
    auto* a = reinterpret_cast<WLAN_CONNECTION_ATTRIBUTES*>(data);
    bool yes = a->isState == wlan_interface_state_connected &&
               _wcsicmp(a->strProfileName, profile.c_str()) == 0;
    WlanFreeMemory(data);
    return yes;
}

// --- Radio (Wi-Fi on/off) ----------------------------------------------------

struct RadioInfo {
    bool anyAdapter = false;
    bool swOff      = false;   // switched off in software (Wi-Fi toggle)
    bool hwOff      = false;   // hardware switch or airplane mode
};

static RadioInfo QueryRadio() {
    RadioInfo ri;
    PWLAN_INTERFACE_INFO_LIST ifList = nullptr;
    if (!EnumWlanInterfaces(&ifList)) return ri;
    for (DWORD i = 0; i < ifList->dwNumberOfItems; ++i) {
        ri.anyAdapter = true;
        DWORD size = 0;
        PVOID data = nullptr;
        WLAN_OPCODE_VALUE_TYPE op = wlan_opcode_value_type_invalid;
        if (WlanQueryInterface(g::wlanHandle, &ifList->InterfaceInfo[i].InterfaceGuid,
                wlan_intf_opcode_radio_state, nullptr, &size, &data, &op) != ERROR_SUCCESS || !data)
            continue;
        auto* rs = reinterpret_cast<PWLAN_RADIO_STATE>(data);
        for (DWORD p = 0; p < rs->dwNumberOfPhys; ++p) {
            if (rs->PhyRadioState[p].dot11SoftwareRadioState == dot11_radio_state_off) ri.swOff = true;
            if (rs->PhyRadioState[p].dot11HardwareRadioState == dot11_radio_state_off) ri.hwOff = true;
        }
        WlanFreeMemory(data);
    }
    WlanFreeMemory(ifList);
    return ri;
}

static bool SetRadio(bool on) {
    PWLAN_INTERFACE_INFO_LIST ifList = nullptr;
    if (!EnumWlanInterfaces(&ifList)) return false;
    bool ok = true;
    for (DWORD i = 0; i < ifList->dwNumberOfItems; ++i) {
        const GUID& guid = ifList->InterfaceInfo[i].InterfaceGuid;
        DWORD size = 0;
        PVOID data = nullptr;
        WLAN_OPCODE_VALUE_TYPE op = wlan_opcode_value_type_invalid;
        if (WlanQueryInterface(g::wlanHandle, &guid, wlan_intf_opcode_radio_state,
                nullptr, &size, &data, &op) != ERROR_SUCCESS || !data) { ok = false; continue; }
        auto* rs = reinterpret_cast<PWLAN_RADIO_STATE>(data);
        for (DWORD p = 0; p < rs->dwNumberOfPhys; ++p) {
            WLAN_PHY_RADIO_STATE st = {};
            st.dwPhyIndex = rs->PhyRadioState[p].dwPhyIndex;
            st.dot11SoftwareRadioState = on ? dot11_radio_state_on : dot11_radio_state_off;
            if (WlanSetInterface(g::wlanHandle, &guid, wlan_intf_opcode_radio_state,
                    sizeof(st), &st, nullptr) != ERROR_SUCCESS) ok = false;
        }
        WlanFreeMemory(data);
    }
    WlanFreeMemory(ifList);
    return ok;
}

// --- Password / hidden-network dialog (template built in memory) -------------

constexpr int IDC_DLG_LABEL    = 1001;
constexpr int IDC_DLG_KEY      = 1002;
constexpr int IDC_DLG_SHOW     = 1003;
constexpr int IDC_DLG_SSIDLBL  = 1004;
constexpr int IDC_DLG_SSID     = 1005;

static void DlgAlign(std::vector<BYTE>& b)       { while (b.size() % 4) b.push_back(0); }
static void DlgW(std::vector<BYTE>& b, WORD v)   { b.push_back(v & 0xFF); b.push_back(v >> 8); }
static void DlgDW(std::vector<BYTE>& b, DWORD v) { DlgW(b, LOWORD(v)); DlgW(b, HIWORD(v)); }
static void DlgStr(std::vector<BYTE>& b, const wchar_t* s) { do { DlgW(b, *s); } while (*s++); }
static void DlgItem(std::vector<BYTE>& b, DWORD style, short x, short y, short cx, short cy,
                    WORD id, WORD cls, const wchar_t* text) {
    DlgAlign(b);
    DlgDW(b, style | WS_CHILD | WS_VISIBLE);
    DlgDW(b, 0);
    DlgW(b, x); DlgW(b, y); DlgW(b, cx); DlgW(b, cy); DlgW(b, id);
    DlgW(b, 0xFFFF); DlgW(b, cls);
    DlgStr(b, text);
    DlgW(b, 0);  // no creation data
}

struct PasswordDlgState {
    bool         askSsid = false;   // hidden-network mode: also ask for the SSID
    std::wstring ssid;
    std::wstring key;
};

// WPA passphrase: 8-63 characters, or exactly 64 hex digits (raw key).
static bool IsHex64(const std::wstring& k) {
    if (k.size() != 64) return false;
    for (wchar_t c : k) if (!iswxdigit(c)) return false;
    return true;
}
static bool KeyLengthOk(const std::wstring& k) {
    return (k.size() >= 8 && k.size() <= 63) || IsHex64(k);
}

static INT_PTR CALLBACK PasswordDlgProc(HWND h, UINT msg, WPARAM wParam, LPARAM lParam) {
    switch (msg) {
    case WM_INITDIALOG: {
        SetWindowLongPtrW(h, GWLP_USERDATA, lParam);
        auto* st = reinterpret_cast<PasswordDlgState*>(lParam);
        std::wstring text = st->askSsid
            ? L"Security key (leave empty for an open network):"
            : L"Enter the network security key for \"" + st->ssid + L"\":";
        SetDlgItemTextW(h, IDC_DLG_LABEL, text.c_str());
        SendDlgItemMessageW(h, IDC_DLG_KEY, EM_LIMITTEXT, 64, 0);
        if (st->askSsid) SendDlgItemMessageW(h, IDC_DLG_SSID, EM_LIMITTEXT, 32, 0);
        SetForegroundWindow(h);
        return TRUE;
    }
    case WM_COMMAND:
        switch (LOWORD(wParam)) {
        case IDC_DLG_SHOW: {
            bool show = IsDlgButtonChecked(h, IDC_DLG_SHOW) == BST_CHECKED;
            SendDlgItemMessageW(h, IDC_DLG_KEY, EM_SETPASSWORDCHAR,
                                show ? 0 : static_cast<WPARAM>(L'\x2022'), 0);
            InvalidateRect(GetDlgItem(h, IDC_DLG_KEY), nullptr, TRUE);
            return TRUE;
        }
        case IDOK: {
            auto* st = reinterpret_cast<PasswordDlgState*>(GetWindowLongPtrW(h, GWLP_USERDATA));
            wchar_t kbuf[130] = {};
            GetDlgItemTextW(h, IDC_DLG_KEY, kbuf, 130);
            std::wstring key = kbuf;
            SecureZeroMemory(kbuf, sizeof(kbuf));

            bool ok = true;
            if (st->askSsid) {
                wchar_t sbuf[40] = {};
                GetDlgItemTextW(h, IDC_DLG_SSID, sbuf, 40);
                st->ssid = sbuf;
                if (st->ssid.empty()) ok = false;
                if (!key.empty() && !KeyLengthOk(key)) ok = false;
            } else if (!KeyLengthOk(key)) {
                ok = false;
            }
            if (!ok) {
                ScrubString(key);
                MessageBeep(MB_ICONWARNING);
                return TRUE;               // keep the dialog open
            }
            st->key = key;
            ScrubString(key);
            SetDlgItemTextW(h, IDC_DLG_KEY, L"");   // don't leave it in the control
            EndDialog(h, IDOK);
            return TRUE;
        }
        case IDCANCEL:
            SetDlgItemTextW(h, IDC_DLG_KEY, L"");
            EndDialog(h, IDCANCEL);
            return TRUE;
        }
        break;
    }
    return FALSE;
}

// Returns true when the user confirmed. `st.key` holds the key (caller scrubs it).
static bool RunPasswordDialog(PasswordDlgState& st) {
    std::vector<BYTE> b;
    const short height = st.askSsid ? 112 : 78;
    DlgDW(b, DS_MODALFRAME | DS_SETFONT | DS_CENTER | DS_SETFOREGROUND |
             WS_POPUP | WS_CAPTION | WS_SYSMENU);
    DlgDW(b, WS_EX_TOPMOST);
    DlgW(b, st.askSsid ? 7 : 5);                               // item count
    DlgW(b, 0); DlgW(b, 0); DlgW(b, 200); DlgW(b, height);     // x y cx cy (dialog units)
    DlgW(b, 0);                                                // no menu
    DlgW(b, 0);                                                // default dialog class
    DlgStr(b, st.askSsid ? L"Connect to hidden network" : L"Connect to Wi-Fi");
    DlgW(b, 9);                                                // font size
    DlgStr(b, L"Segoe UI");

    short y = 8;
    if (st.askSsid) {
        DlgItem(b, SS_LEFT, 8, y, 184, 10, IDC_DLG_SSIDLBL, 0x0082, L"Network name (SSID):");
        y += 12;
        DlgItem(b, WS_BORDER | WS_TABSTOP | ES_AUTOHSCROLL, 8, y, 184, 13, IDC_DLG_SSID, 0x0081, L"");
        y += 18;
    }
    DlgItem(b, SS_LEFT, 8, y, 184, 10, IDC_DLG_LABEL, 0x0082, L"");
    y += 14;
    DlgItem(b, WS_BORDER | WS_TABSTOP | ES_AUTOHSCROLL | ES_PASSWORD, 8, y, 184, 13, IDC_DLG_KEY, 0x0081, L"");
    y += 18;
    DlgItem(b, BS_AUTOCHECKBOX | WS_TABSTOP, 8, y, 120, 10, IDC_DLG_SHOW, 0x0080, L"Show password");
    y += 18;
    DlgItem(b, BS_DEFPUSHBUTTON | WS_TABSTOP, 88,  y, 50, 14, IDOK,     0x0080, L"Connect");
    DlgItem(b, BS_PUSHBUTTON | WS_TABSTOP,    142, y, 50, 14, IDCANCEL, 0x0080, L"Cancel");

    INT_PTR r = DialogBoxIndirectParamW(g::hInstance,
        reinterpret_cast<LPCDLGTEMPLATEW>(b.data()), nullptr, PasswordDlgProc,
        reinterpret_cast<LPARAM>(&st));
    return r == IDOK;
}

// --- Profiles and connecting --------------------------------------------------

static std::wstring BuildProfileXml(const std::wstring& name, const std::wstring& ssidHex,
        const wchar_t* auth, const wchar_t* enc, bool sae, bool hiddenNet,
        const std::wstring& key, bool keyIsHex, bool autoConnect) {
    std::wstring xml =
        L"<?xml version=\"1.0\"?>"
        L"<WLANProfile xmlns=\"http://www.microsoft.com/networking/WLAN/profile/v1\">"
        L"<name>" + XmlEscape(name) + L"</name>"
        L"<SSIDConfig><SSID><hex>" + ssidHex + L"</hex><name>" + XmlEscape(name) + L"</name></SSID>";
    if (hiddenNet) xml += L"<nonBroadcast>true</nonBroadcast>";
    xml += L"</SSIDConfig><connectionType>ESS</connectionType><connectionMode>";
    xml += autoConnect ? L"auto" : L"manual";
    xml += L"</connectionMode><MSM><security><authEncryption><authentication>";
    xml += auth;
    xml += L"</authentication><encryption>";
    xml += enc;
    xml += L"</encryption><useOneX>false</useOneX>";
    if (sae) {
        xml += L"<transitionMode xmlns=\"http://www.microsoft.com/networking/WLAN/profile/v4\">"
               L"true</transitionMode>";
    }
    xml += L"</authEncryption>";
    if (!key.empty()) {
        xml += L"<sharedKey><keyType>";
        xml += keyIsHex ? L"networkKey" : L"passPhrase";
        xml += L"</keyType><protected>false</protected><keyMaterial>" + XmlEscape(key) +
               L"</keyMaterial></sharedKey>";
    }
    xml += L"</security></MSM></WLANProfile>";
    return xml;
}

static DWORD ForgetProfile(const GUID& iface, const std::wstring& name) {
    return WlanDeleteProfile(g::wlanHandle, &iface, name.c_str(), nullptr);
}

static void EndAttempt() {
    g_attempt.active = false;
    if (g::hWnd) KillTimer(g::hWnd, kAttemptTimerId);
}

// Abandon the current attempt; a profile we created for it is unverified, so remove it.
static void CancelAttempt() {
    if (g_attempt.active && g_attempt.created && g::wlanHandle)
        ForgetProfile(g_attempt.entry.iface, g_attempt.profile);
    EndAttempt();
}

static void BeginAttempt(const WifiEntry& e, const std::wstring& profile, bool created) {
    CancelAttempt();
    g_attempt.active  = true;
    g_attempt.entry   = e;
    g_attempt.profile = profile;
    g_attempt.created = created;
    SetTimer(g::hWnd, kAttemptTimerId, kAttemptTimeoutMs, nullptr);
}

static void ConnectToWifi(WifiEntry e);

static bool LikelyWrongPassword(ULONG reason) {
    return reason == WLAN_REASON_CODE_MSMSEC_PSK_MISMATCH_SUSPECTED
        || reason == WLAN_REASON_CODE_MSMSEC_KEY_START_TIMEOUT
        || reason == WLAN_REASON_CODE_MSMSEC_KEY_SUCCESS_TIMEOUT;
}

// `reason` == 0 means the attempt simply timed out with no result.
static void ReportConnectFailure(const Attempt& a, ULONG reason) {
    const std::wstring& ssid = a.entry.ssid;
    const bool wrongPw = LikelyWrongPassword(reason);

    std::wstring why;
    if (reason == 0) {
        why = L"The connection timed out.";
    } else {
        wchar_t buf[256] = {};
        WlanReasonCodeToString(reason, 256, buf, nullptr);
        why = buf;
    }

    if (a.created) {
        // First-time connection: the profile we saved is unverified, drop it.
        if (g::wlanHandle) ForgetProfile(a.entry.iface, a.profile);
        std::wstring text = L"Could not connect to \"" + ssid + L"\".\n\n";
        text += wrongPw ? L"The password is probably wrong." : why;
        Msg(text);
        return;
    }

    if (wrongPw && a.entry.hasProfile) {
        std::wstring text = L"Could not connect to \"" + ssid + L"\".\n\n"
            L"The saved password may be out of date (was it changed on the router?).\n\n"
            L"Forget the saved network and enter the password again?";
        if (Msg(text, MB_YESNO | MB_ICONQUESTION) == IDYES) {
            DWORD rc = g::wlanHandle ? ForgetProfile(a.entry.iface, a.entry.profile) : ERROR_INVALID_HANDLE;
            if (rc == ERROR_SUCCESS) {
                WifiEntry e = a.entry;
                e.hasProfile = false;
                e.profile.clear();
                for (auto& c : g_wifiEntries) if (c.ssid == e.ssid) { c.hasProfile = false; c.profile.clear(); }
                ConnectToWifi(e);   // prompts for the password again
            } else if (rc == ERROR_ACCESS_DENIED) {
                Msg(L"This saved network is shared with all users and can only be removed by an "
                    L"administrator. Remove it from Windows Settings instead.");
                OpenWifiSettings();
            } else {
                Msg(L"Could not remove the saved network.");
            }
        }
        return;
    }
    Msg(L"Could not connect to \"" + ssid + L"\".\n\n" + why);
}

static void HandleWifiResult(const WifiResult& r) {
    if (!g_attempt.active || _wcsicmp(r.profile.c_str(), g_attempt.profile.c_str()) != 0)
        return;                       // not about the network we are connecting to
    Attempt a = g_attempt;
    EndAttempt();
    if (!r.success) ReportConnectFailure(a, r.reason);
}

static void HandleAttemptTimeout() {
    if (!g_attempt.active) return;
    Attempt a = g_attempt;
    EndAttempt();
    if (IsConnectedTo(a.entry.iface, a.profile)) return;   // it did work, just slowly
    ReportConnectFailure(a, 0);
}

static void StartConnectProfile(const WifiEntry& e, const std::wstring& profile, bool created) {
    BeginAttempt(e, profile, created);
    WLAN_CONNECTION_PARAMETERS p = {};
    p.wlanConnectionMode = wlan_connection_mode_profile;
    p.strProfile         = profile.c_str();
    p.dot11BssType       = dot11_BSS_type_infrastructure;
    DWORD rc = WlanConnect(g::wlanHandle, &e.iface, &p, nullptr);
    if (rc != ERROR_SUCCESS) {
        Attempt a = g_attempt;
        EndAttempt();
        if (a.created) ForgetProfile(e.iface, profile);
        wchar_t buf[96];
        swprintf_s(buf, L"Windows refused the connection request (error %lu).", rc);
        Msg(buf);
    }
}

static void ConnectToWifi(WifiEntry e) {
    if (!g::wlanHandle) { OpenWifiSettings(); return; }

    if (e.connected) {                         // click on the connected network = disconnect
        CancelAttempt();
        WlanDisconnect(g::wlanHandle, &e.iface, nullptr);
        return;
    }
    if (e.hasProfile) {
        StartConnectProfile(e, e.profile, false);
        return;
    }
    if (!e.secure) {
        // Open network: connect through a temporary profile (nothing is saved).
        std::wstring xml = BuildProfileXml(e.ssid, e.ssidHex, L"open", L"none",
                                           false, false, L"", false, false);
        BeginAttempt(e, e.ssid, false);
        WLAN_CONNECTION_PARAMETERS p = {};
        p.wlanConnectionMode = wlan_connection_mode_temporary_profile;
        p.strProfile         = xml.c_str();
        p.dot11BssType       = dot11_BSS_type_infrastructure;
        DWORD rc = WlanConnect(g::wlanHandle, &e.iface, &p, nullptr);
        if (rc != ERROR_SUCCESS) {
            EndAttempt();
            wchar_t buf[96];
            swprintf_s(buf, L"Windows refused the connection request (error %lu).", rc);
            Msg(buf);
        }
        return;
    }

    // Secured network with no saved profile: ask for the key, save a profile,
    // connect. Only personal (PSK / SAE) networks can be handled this way;
    // enterprise (802.1X), WEP and OWE go to Windows Settings.
    const bool sae = (static_cast<int>(e.auth) == kAuthWpa3Sae);
    const bool psk = (e.auth == DOT11_AUTH_ALGO_RSNA_PSK || e.auth == DOT11_AUTH_ALGO_WPA_PSK);
    if (!sae && !psk) { OpenWifiSettings(); return; }

    PasswordDlgState st;
    st.ssid = e.ssid;
    if (!RunPasswordDialog(st)) { ScrubString(st.key); return; }

    const wchar_t* authName =
        sae ? L"WPA3SAE" : (e.auth == DOT11_AUTH_ALGO_WPA_PSK ? L"WPAPSK" : L"WPA2PSK");
    const wchar_t* encName =
        (!sae && e.cipher == DOT11_CIPHER_ALGO_TKIP) ? L"TKIP" : L"AES";
    std::wstring xml = BuildProfileXml(e.ssid, e.ssidHex, authName, encName, sae, false,
                                       st.key, IsHex64(st.key), true);
    ScrubString(st.key);

    DWORD reason = 0;
    DWORD rc = WlanSetProfile(g::wlanHandle, &e.iface, WLAN_PROFILE_USER, xml.c_str(),
                              nullptr, TRUE, nullptr, &reason);
    ScrubString(xml);
    if (rc != ERROR_SUCCESS) {
        wchar_t buf[160] = {};
        WlanReasonCodeToString(reason, 160, buf, nullptr);
        Msg(std::wstring(L"Could not save the Wi-Fi profile.\n\n") + buf);
        return;
    }
    StartConnectProfile(e, e.ssid, true);
}

// Connect to a network that does not broadcast its name.
static void ConnectToHiddenNetwork() {
    PWLAN_INTERFACE_INFO_LIST ifList = nullptr;
    if (!EnumWlanInterfaces(&ifList) || ifList->dwNumberOfItems == 0) {
        if (ifList) WlanFreeMemory(ifList);
        Msg(L"No Wi-Fi adapter found.");
        return;
    }
    GUID iface = ifList->InterfaceInfo[0].InterfaceGuid;
    WlanFreeMemory(ifList);

    PasswordDlgState st;
    st.askSsid = true;
    if (!RunPasswordDialog(st)) { ScrubString(st.key); return; }

    // SSID on the wire is UTF-8.
    std::string utf8;
    int n = WideCharToMultiByte(CP_UTF8, 0, st.ssid.c_str(), -1, nullptr, 0, nullptr, nullptr);
    if (n > 1) {
        utf8.assign(n - 1, '\0');
        WideCharToMultiByte(CP_UTF8, 0, st.ssid.c_str(), -1, utf8.data(), n, nullptr, nullptr);
    }
    if (utf8.empty() || utf8.size() > 32) {
        ScrubString(st.key);
        Msg(L"The network name must be 1 to 32 bytes long.");
        return;
    }

    WifiEntry e;
    e.iface   = iface;
    e.ssid    = st.ssid;
    e.ssidHex = BytesToHex(reinterpret_cast<const BYTE*>(utf8.data()), utf8.size());
    e.secure  = !st.key.empty();

    std::wstring xml = e.secure
        ? BuildProfileXml(e.ssid, e.ssidHex, L"WPA2PSK", L"AES", false, true,
                          st.key, IsHex64(st.key), true)
        : BuildProfileXml(e.ssid, e.ssidHex, L"open", L"none", false, true, L"", false, true);
    ScrubString(st.key);

    DWORD reason = 0;
    DWORD rc = WlanSetProfile(g::wlanHandle, &iface, WLAN_PROFILE_USER, xml.c_str(),
                              nullptr, TRUE, nullptr, &reason);
    ScrubString(xml);
    if (rc != ERROR_SUCCESS) {
        wchar_t buf[160] = {};
        WlanReasonCodeToString(reason, 160, buf, nullptr);
        Msg(std::wstring(L"Could not save the Wi-Fi profile.\n\n") + buf);
        return;
    }
    StartConnectProfile(e, e.ssid, true);
}

static void ForgetWifi(const ForgetEntry& f) {
    std::wstring text = L"Forget the saved network \"" + f.profile + L"\"?";
    if (IsConnectedTo(f.iface, f.profile)) text += L"\n\nYou are connected to it right now.";
    if (Msg(text, MB_YESNO | MB_ICONQUESTION) != IDYES) return;

    DWORD rc = ForgetProfile(f.iface, f.profile);
    if (rc == ERROR_SUCCESS) {
        for (auto& c : g_wifiEntries)
            if (_wcsicmp(c.profile.c_str(), f.profile.c_str()) == 0) { c.hasProfile = false; c.profile.clear(); }
    } else if (rc == ERROR_ACCESS_DENIED) {
        Msg(L"This saved network is shared with all users and can only be removed by an "
            L"administrator. Remove it from Windows Settings instead.");
        OpenWifiSettings();
    } else {
        wchar_t buf[96];
        swprintf_s(buf, L"Could not remove the saved network (error %lu).", rc);
        Msg(buf);
    }
}

static void ToggleRadio() {
    RadioInfo ri = QueryRadio();
    if (ri.hwOff) {
        ShellExecuteW(nullptr, L"open", L"ms-settings:network-airplanemode",
                      nullptr, nullptr, SW_SHOW);
        return;
    }
    if (!SetRadio(ri.swOff)) {        // swOff -> turn on; otherwise turn off
        Msg(L"Windows would not change the Wi-Fi radio. Use Settings instead.");
        OpenWifiSettings();
    }
}

// --- The menu ----------------------------------------------------------------

static void ShowWifiMenu(POINT pt) {
    const RadioInfo ri = QueryRadio();   // also (re)opens the WLAN handle if needed
    CollectWifiNetworks();   // cached list, merged with whatever the driver has now
    ScanWifiNow();           // refresh in the background for the next time
    CollectProfiles();
    g_menuEntries = g_wifiEntries;   // frozen copy: command IDs index into this

    HMENU menu = CreatePopupMenu();
    if (!menu) return;

    if (!ri.anyAdapter) {
        AppendMenuW(menu, MF_STRING | MF_GRAYED, 0, L"No Wi-Fi adapter found");
    } else if (ri.hwOff) {
        AppendMenuW(menu, MF_STRING | MF_GRAYED, 0, L"Wi-Fi is off (airplane mode / hardware switch)");
        AppendMenuW(menu, MF_STRING, IDM_WIFI_RADIO, L"Airplane mode settings...");
    } else if (ri.swOff) {
        AppendMenuW(menu, MF_STRING | MF_GRAYED, 0, L"Wi-Fi is off");
        AppendMenuW(menu, MF_STRING, IDM_WIFI_RADIO, L"Turn Wi-Fi &on");
    } else {
        if (g_attempt.active) {
            std::wstring t = L"Connecting to " + MenuEscape(g_attempt.entry.ssid) + L"...";
            AppendMenuW(menu, MF_STRING | MF_GRAYED, 0, t.c_str());
            AppendMenuW(menu, MF_SEPARATOR, 0, nullptr);
        }
        if (g_menuEntries.empty()) {
            AppendMenuW(menu, MF_STRING | MF_GRAYED, 0,
                g_accessDenied ? L"Windows is blocking the network list (Location is off?)"
                               : L"No Wi-Fi networks found");
        }
        for (size_t i = 0; i < g_menuEntries.size(); ++i) {
            const WifiEntry& e = g_menuEntries[i];
            std::wstring label = MenuEscape(e.ssid);
            wchar_t extra[64];
            if (e.connected)
                swprintf_s(extra, L"\tDisconnect");
            else
                swprintf_s(extra, L"\t%lu%%%s", e.quality,
                           (e.secure && !e.hasProfile) ? L"  (password)" : L"");
            label += extra;
            UINT flags = MF_STRING | (e.connected ? MF_CHECKED : 0);
            AppendMenuW(menu, flags, IDM_WIFI_BASE + static_cast<UINT>(i), label.c_str());
        }
        if (g_menuEntries.empty() || g_accessDenied)
            AppendMenuW(menu, MF_STRING, IDM_WIFI_LOCATION, L"Location settings...");

        AppendMenuW(menu, MF_SEPARATOR, 0, nullptr);
        AppendMenuW(menu, MF_STRING, IDM_WIFI_HIDDEN, L"&Hidden network...");

        if (!g_forgetEntries.empty()) {
            HMENU forget = CreatePopupMenu();
            if (forget) {
                for (size_t i = 0; i < g_forgetEntries.size(); ++i) {
                    std::wstring l = MenuEscape(g_forgetEntries[i].profile);
                    AppendMenuW(forget, MF_STRING, IDM_FORGET_BASE + static_cast<UINT>(i), l.c_str());
                }
                AppendMenuW(menu, MF_POPUP, reinterpret_cast<UINT_PTR>(forget), L"&Forget network");
            }
        }
        AppendMenuW(menu, MF_STRING, IDM_WIFI_RADIO, L"Turn Wi-Fi o&ff");
    }
    AppendMenuW(menu, MF_SEPARATOR, 0, nullptr);
    AppendMenuW(menu, MF_STRING, IDM_OPEN_NETWORK_SETTINGS, L"Network &settings");
    AppendMenuW(menu, MF_STRING, IDM_OPEN_NCPA,             L"Network &connections");

    // Open upwards when the bar is at the bottom of the screen, downwards at the top.
    UINT align = TPM_BOTTOMALIGN;
    MONITORINFO mi = { sizeof(mi) };
    if (GetMonitorInfoW(MonitorFromPoint(pt, MONITOR_DEFAULTTONEAREST), &mi) &&
        pt.y < (mi.rcMonitor.top + mi.rcMonitor.bottom) / 2) {
        align = TPM_TOPALIGN;
    }

    SetForegroundWindow(g::hWnd);
    TrackPopupMenu(menu, TPM_RIGHTBUTTON | align, pt.x, pt.y, 0, g::hWnd, nullptr);
    PostMessageW(g::hWnd, WM_NULL, 0, 0);
    DestroyMenu(menu);
}

static void ShowContextMenu(POINT pt) {
    HMENU menu = CreatePopupMenu();
    if (!menu) return;
    AppendMenuW(menu, MF_STRING, IDM_WIFI_LIST, L"Wi-Fi &networks...");
    SetMenuDefaultItem(menu, IDM_WIFI_LIST, FALSE);
    AppendMenuW(menu, MF_SEPARATOR, 0, nullptr);
    AppendMenuW(menu, MF_STRING, IDM_OPEN_NETWORK_SETTINGS, L"Network &settings");
    AppendMenuW(menu, MF_STRING, IDM_OPEN_NCPA,             L"Network &connections");
    AppendMenuW(menu, MF_SEPARATOR, 0, nullptr);
    AppendMenuW(menu, MF_STRING, IDM_REFRESH,               L"&Refresh");

    HMENU themeMenu = CreatePopupMenu();
    if (themeMenu) {
        AppendMenuW(themeMenu, MF_STRING, IDM_THEME_AUTO,  L"&Auto");
        AppendMenuW(themeMenu, MF_STRING, IDM_THEME_LIGHT, L"&Light");
        AppendMenuW(themeMenu, MF_STRING, IDM_THEME_DARK,  L"&Dark");
        // ThemePref (Auto=0, Light=1, Dark=2) maps onto the contiguous IDM IDs.
        CheckMenuRadioItem(themeMenu, IDM_THEME_AUTO, IDM_THEME_DARK,
            IDM_THEME_AUTO + static_cast<UINT>(g::themePref), MF_BYCOMMAND);
        AppendMenuW(menu, MF_POPUP,
            reinterpret_cast<UINT_PTR>(themeMenu), L"&Icon theme");
    }

    AppendMenuW(menu, MF_SEPARATOR, 0, nullptr);
    AppendMenuW(menu, MF_STRING, IDM_EXIT,                  L"E&xit");

    SetForegroundWindow(g::hWnd);
    TrackPopupMenu(menu, TPM_RIGHTBUTTON,
                   pt.x, pt.y, 0, g::hWnd, nullptr);
    PostMessageW(g::hWnd, WM_NULL, 0, 0);
    DestroyMenu(menu);
}

// =============================================================================
// Window procedure
// =============================================================================

static LRESULT CALLBACK WndProc(HWND hWnd, UINT msg, WPARAM wParam, LPARAM lParam) {
    if (msg == g::taskbarCreatedMsg && g::taskbarCreatedMsg != 0) {
        // Explorer restarted; re-add our icon.
        AddTrayIcon();
        UpdateTrayIcon(g::currentState);
        return 0;
    }

    switch (msg) {
    case WM_RECOMPUTE:
        Recompute();
        return 0;

    case WM_WIFI_SCAN_DONE:
        CollectWifiNetworks();
        return 0;

    case WM_WIFI_RESULT: {
        auto* r = reinterpret_cast<WifiResult*>(lParam);
        if (r) { HandleWifiResult(*r); delete r; }
        return 0;
    }

    case WM_TIMER:
        if (wParam == kAttemptTimerId) HandleAttemptTimeout();
        return 0;

    case WM_POWERBROADCAST:
        // After sleep the WLAN handle can be stale: reopen it and refresh.
        if (wParam == PBT_APMRESUMEAUTOMATIC || wParam == PBT_APMRESUMESUSPEND) {
            ShutdownWlan();
            InitWlan();
            ScanWifiNow();
            Recompute();
        }
        return TRUE;

    case WM_SETTINGCHANGE:
        // Broadcast when the user toggles Windows light/dark mode. Only the
        // taskbar theme matters, and only when we're auto-detecting.
        if (g::themePref == ThemePref::Auto && lParam
            && CompareStringOrdinal(reinterpret_cast<LPCWSTR>(lParam), -1,
                   L"ImmersiveColorSet", -1, TRUE) == CSTR_EQUAL) {
            UpdateTrayIcon(g::currentState);
        }
        return 0;

    case WM_TRAY_CALLBACK: {
        // NOTIFYICON_VERSION_4 packs the event in LOWORD(lParam) and the screen
        // position of the click in wParam.
        UINT event = LOWORD(lParam);
        switch (event) {
        case NIN_SELECT:
        case NIN_KEYSELECT:
        case WM_LBUTTONUP: {
            POINT pt = { GET_X_LPARAM(wParam), GET_Y_LPARAM(wParam) };
            if (pt.x == 0 && pt.y == 0) GetCursorPos(&pt);
            g_lastClick = pt;
            ShowWifiMenu(pt);
            break;
        }
        case WM_CONTEXTMENU:
        case WM_RBUTTONUP: {
            POINT pt = { GET_X_LPARAM(wParam), GET_Y_LPARAM(wParam) };
            if (pt.x == 0 && pt.y == 0) GetCursorPos(&pt);
            g_lastClick = pt;
            ShowContextMenu(pt);
            break;
        }
        default:
            break;
        }
        return 0;
    }

    case WM_COMMAND:
        if (LOWORD(wParam) >= IDM_WIFI_BASE &&
            LOWORD(wParam) < IDM_WIFI_BASE + g_menuEntries.size()) {
            ConnectToWifi(g_menuEntries[LOWORD(wParam) - IDM_WIFI_BASE]);
            return 0;
        }
        if (LOWORD(wParam) >= IDM_FORGET_BASE &&
            LOWORD(wParam) < IDM_FORGET_BASE + g_forgetEntries.size()) {
            ForgetWifi(g_forgetEntries[LOWORD(wParam) - IDM_FORGET_BASE]);
            return 0;
        }
        switch (LOWORD(wParam)) {
        case IDM_WIFI_LIST:
            ShowWifiMenu(g_lastClick);
            break;
        case IDM_WIFI_RADIO:
            ToggleRadio();
            break;
        case IDM_WIFI_HIDDEN:
            ConnectToHiddenNetwork();
            break;
        case IDM_WIFI_LOCATION:
            ShellExecuteW(nullptr, L"open", L"ms-settings:privacy-location",
                          nullptr, nullptr, SW_SHOW);
            break;
        case IDM_OPEN_NETWORK_SETTINGS:
            ShellExecuteW(nullptr, L"open", L"ms-settings:network",
                          nullptr, nullptr, SW_SHOW);
            break;
        case IDM_OPEN_NCPA:
            ShellExecuteW(nullptr, nullptr, L"ncpa.cpl", nullptr, nullptr, SW_SHOW);
            break;
        case IDM_REFRESH:
            Recompute();
            break;
        case IDM_THEME_AUTO:
        case IDM_THEME_LIGHT:
        case IDM_THEME_DARK:
            g::themePref = static_cast<ThemePref>(LOWORD(wParam) - IDM_THEME_AUTO);
            SaveThemePref();
            UpdateTrayIcon(g::currentState);  // apply immediately; state unchanged
            break;
        case IDM_EXIT:
            RemoveTrayIcon();
            DestroyWindow(g::hWnd);
            break;
        }
        return 0;

    case WM_DESTROY:
        PostQuitMessage(0);
        return 0;
    }

    return DefWindowProcW(hWnd, msg, wParam, lParam);
}

// =============================================================================
// Subsystem init / teardown
// =============================================================================

static bool InitNlm() {
    if (FAILED(CoCreateInstance(CLSID_NetworkListManager, nullptr, CLSCTX_ALL,
            IID_INetworkListManager, reinterpret_cast<void**>(&g::nlm)))) {
        return false;
    }
    IConnectionPointContainer* cpc = nullptr;
    if (FAILED(g::nlm->QueryInterface(IID_IConnectionPointContainer,
            reinterpret_cast<void**>(&cpc)))) {
        return false;
    }
    HRESULT hr = cpc->FindConnectionPoint(IID_INetworkListManagerEvents,
                                          &g::nlmConnPoint);
    cpc->Release();
    if (FAILED(hr)) return false;

    auto* sink = new NlmEventSink();
    hr = g::nlmConnPoint->Advise(sink, &g::nlmCookie);
    sink->Release();  // ConnectionPoint holds the surviving reference.
    return SUCCEEDED(hr);
}

static void ShutdownNlm() {
    if (g::nlmConnPoint && g::nlmCookie) {
        g::nlmConnPoint->Unadvise(g::nlmCookie);
        g::nlmCookie = 0;
    }
    if (g::nlmConnPoint) { g::nlmConnPoint->Release(); g::nlmConnPoint = nullptr; }
    if (g::nlm)          { g::nlm->Release();          g::nlm          = nullptr; }
}

static bool InitWlan() {
    DWORD negotiatedVersion = 0;
    if (WlanOpenHandle(2, nullptr, &negotiatedVersion, &g::wlanHandle) != ERROR_SUCCESS) {
        g::wlanHandle = nullptr;
        return false;  // WLAN service may be stopped or no adapter present.
    }
    WlanRegisterNotification(g::wlanHandle, WLAN_NOTIFICATION_SOURCE_ALL, TRUE,
        WlanNotificationCallback, nullptr, nullptr, nullptr);
    return true;
}

static void ShutdownWlan() {
    if (g::wlanHandle) {
        WlanRegisterNotification(g::wlanHandle, WLAN_NOTIFICATION_SOURCE_NONE,
            TRUE, nullptr, nullptr, nullptr, nullptr);
        WlanCloseHandle(g::wlanHandle, nullptr);
        g::wlanHandle = nullptr;
    }
}

static bool InitIpChange() {
    return NotifyIpInterfaceChange(AF_UNSPEC, IpInterfaceChangeCallback,
        nullptr, FALSE, &g::ipChangeHandle) == NO_ERROR;
}

static void ShutdownIpChange() {
    if (g::ipChangeHandle) {
        CancelMibChangeNotify2(g::ipChangeHandle);
        g::ipChangeHandle = nullptr;
    }
}

// =============================================================================
// Entry point
// =============================================================================

int WINAPI wWinMain(HINSTANCE hInstance, HINSTANCE, LPWSTR, int) {
    g::hInstance = hInstance;

    // Single-instance guard.
    HANDLE mutex = CreateMutexW(nullptr, FALSE, kAppMutexName);
    if (!mutex || GetLastError() == ERROR_ALREADY_EXISTS) {
        if (mutex) CloseHandle(mutex);
        return 0;
    }

    // STA: NLM connection points + window message loop.
    if (FAILED(CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE))) {
        CloseHandle(mutex);
        return 1;
    }

    SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);

    g::taskbarCreatedMsg = RegisterWindowMessageW(L"TaskbarCreated");

    WNDCLASSEXW wc = {};
    wc.cbSize        = sizeof(wc);
    wc.lpfnWndProc   = WndProc;
    wc.hInstance     = hInstance;
    wc.lpszClassName = kWindowClassName;
    if (!RegisterClassExW(&wc)) {
        CoUninitialize();
        CloseHandle(mutex);
        return 1;
    }

    // Message-only window — never visible, never receives input focus.
    g::hWnd = CreateWindowExW(0, kWindowClassName, L"", 0,
        0, 0, 0, 0, nullptr, nullptr, hInstance, nullptr);
    if (!g::hWnd) {
        CoUninitialize();
        CloseHandle(mutex);
        return 1;
    }

    InitNlm();
    InitWlan();
    InitIpChange();
    ScanWifiNow();
    RegisterSuspendResumeNotification(g::hWnd, DEVICE_NOTIFY_WINDOW_HANDLE);

    LoadThemePref();

    AddTrayIcon();
    Recompute();  // Seed initial state.

    MSG msg;
    while (GetMessageW(&msg, nullptr, 0, 0)) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }

    ShutdownIpChange();
    ShutdownWlan();
    ShutdownNlm();
    CoUninitialize();
    ReleaseMutex(mutex);
    CloseHandle(mutex);
    return static_cast<int>(msg.wParam);
}
