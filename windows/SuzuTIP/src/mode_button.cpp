#include "text_service.h"
#include "mode_button.h"
#include "guids.h"
#include "mode_id.h"

#include <olectl.h>
#include <cstdint>

namespace suzu::win::tip {
namespace {
using Microsoft::WRL::ComPtr;

// TrayWndProc handles WM_NCCREATE itself. The window can have an empty title.
// Accept only the server next to this installation's tip/<arch> directory.
HWND FindTrayHost() noexcept {
  HWND tray = FindWindowW(L"SuzuServerTrayHostWindow", nullptr);
  DWORD pid = 0;
  if (!tray || !GetWindowThreadProcessId(tray, &pid) || !pid) return nullptr;
  HANDLE process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
  if (!process) return nullptr;
  wchar_t image[MAX_PATH * 4]{};
  DWORD size = _countof(image);
  BOOL ok = QueryFullProcessImageNameW(process, 0, image, &size);
  CloseHandle(process);
  if (!ok) return nullptr;

  HMODULE module = nullptr;
  if (!GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS |
                              GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                          reinterpret_cast<LPCWSTR>(&FindTrayHost), &module)) return nullptr;
  wchar_t path[MAX_PATH * 4]{};
  DWORD n = GetModuleFileNameW(module, path, _countof(path));
  if (!n || n >= _countof(path)) return nullptr;
  for (int i = 0; i < 3; ++i) {
    wchar_t* slash = wcsrchr(path, L'\\');
    if (!slash) return nullptr;
    *slash = 0;
  }
  constexpr wchar_t suffix[] = L"\\SuzuServer.exe";
  if (wcslen(path) + _countof(suffix) > _countof(path)) return nullptr;
  wcscat_s(path, suffix);
  if (CompareStringOrdinal(path, -1, image, -1, TRUE) != CSTR_EQUAL) return nullptr;
  DWORD owner = 0;
  return GetWindowThreadProcessId(tray, &owner) && owner == pid ? tray : nullptr;
}

// Draw white on black, then use the grayscale coverage as straight alpha.
HICON ModeIcon(bool ascii) {
  HWND taskbar = FindWindowW(L"Shell_TrayWnd", nullptr);
  UINT dpi = taskbar ? GetDpiForWindow(taskbar) : GetDpiForSystem();
  int n = MulDiv(16, dpi ? dpi : 96, 96);
  if (n < 16 || n > 256) n = 16;
  DWORD light = 0, bytes = sizeof(light);
  RegGetValueW(HKEY_CURRENT_USER,
      L"Software\\Microsoft\\Windows\\CurrentVersion\\Themes\\Personalize",
      L"SystemUsesLightTheme", RRF_RT_REG_DWORD, nullptr, &light, &bytes);
  HIGHCONTRASTW hc{sizeof(hc)};
  COLORREF ink = light ? RGB(20,20,20) : RGB(255,255,255);
  if (SystemParametersInfoW(SPI_GETHIGHCONTRAST, sizeof(hc), &hc, 0) &&
      (hc.dwFlags & HCF_HIGHCONTRASTON)) ink = GetSysColor(COLOR_WINDOWTEXT);
  BITMAPINFO bi{};
  bi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
  bi.bmiHeader.biWidth = n;
  bi.bmiHeader.biHeight = -n;
  bi.bmiHeader.biPlanes = 1;
  bi.bmiHeader.biBitCount = 32;
  void* bits = nullptr;
  HDC dc = CreateCompatibleDC(nullptr);
  if (!dc) return nullptr;
  HBITMAP color = CreateDIBSection(dc, &bi, DIB_RGB_COLORS, &bits, nullptr, 0);
  HBITMAP mask = CreateBitmap(n, n, 1, 1, nullptr);
  HFONT font = CreateFontW(-n, 0, 0, 0, FW_MEDIUM, FALSE, FALSE, FALSE, DEFAULT_CHARSET,
      OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, ANTIALIASED_QUALITY, DEFAULT_PITCH, L"Microsoft YaHei UI");
  HICON icon = nullptr;
  if (color && bits && mask && font) {
    auto oldBitmap = SelectObject(dc, mask);
    PatBlt(dc, 0, 0, n, n, BLACKNESS);
    SelectObject(dc, color);
    PatBlt(dc, 0, 0, n, n, BLACKNESS);
    auto oldFont = SelectObject(dc, font);
    SetTextColor(dc, RGB(255,255,255));
    SetBkMode(dc, TRANSPARENT);
    RECT bounds{0, 0, n, n};
    DrawTextW(dc, ascii ? L"英" : L"中", 1, &bounds,
              DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX);
    GdiFlush();
    SelectObject(dc, oldFont);
    SelectObject(dc, oldBitmap);
    auto pixels = static_cast<uint32_t*>(bits);
    const uint32_t rgb = (GetRValue(ink) << 16) | (GetGValue(ink) << 8) | GetBValue(ink);
    for (int i = 0; i < n*n; ++i) {
      uint32_t alpha = pixels[i] & 255u;
      pixels[i] = alpha ? (alpha << 24) | rgb : 0;
    }
    ICONINFO ii{TRUE, 0, 0, mask, color};
    icon = CreateIconIndirect(&ii);
  }
  if (font) DeleteObject(font);
  if (mask) DeleteObject(mask);
  if (color) DeleteObject(color);
  DeleteDC(dc);
  return icon;
}
}  // namespace

bool ModeButton::Attach(ITfThreadMgr* thread) {
  ComPtr<ITfLangBarItemMgr> mgr;
  if (FAILED(thread->QueryInterface(IID_PPV_ARGS(&mgr)))) return false;
  if (FAILED(mgr->AddItem(this))) return false;
  manager_ = mgr;
  return true;
}

void ModeButton::Detach() {
  owner_ = nullptr;
  if (manager_) manager_->RemoveItem(this);
  manager_.Reset();
  sink_.Reset();
}

void ModeButton::Update(bool ascii) {
  if (ascii_ == ascii) return;
  ascii_ = ascii;
  auto sink = sink_;
  if (sink) sink->OnUpdate(TF_LBI_ICON | TF_LBI_TEXT | TF_LBI_TOOLTIP);
}

STDMETHODIMP ModeButton::QueryInterface(REFIID iid, void** out) {
  if (!out) return E_POINTER;
  *out = nullptr;
  if (iid == IID_IUnknown || iid == __uuidof(ITfLangBarItem) || iid == __uuidof(ITfLangBarItemButton))
    *out = static_cast<ITfLangBarItemButton*>(this);
  else if (iid == __uuidof(ITfSource)) *out = static_cast<ITfSource*>(this);
  else return E_NOINTERFACE;
  AddRef();
  return S_OK;
}

STDMETHODIMP_(ULONG) ModeButton::Release() {
  LONG count = InterlockedDecrement(&refs_);
  if (!count) delete this;
  return count;
}

STDMETHODIMP ModeButton::GetInfo(TF_LANGBARITEMINFO* info) {
  if (!info) return E_POINTER;
  *info = {};
  info->clsidService = kClsidSuzuTextService;
  info->guidItem = kInputModeItem;
  info->dwStyle = TF_LBI_STYLE_BTN_BUTTON | TF_LBI_STYLE_SHOWNINTRAY;
  wcscpy_s(info->szDescription, L"Suzu 输入模式");
  return S_OK;
}

STDMETHODIMP ModeButton::GetStatus(DWORD* status) {
  if (!status) return E_POINTER;
  *status = owner_ ? 0 : TF_LBI_STATUS_DISABLED;
  return S_OK;
}

STDMETHODIMP ModeButton::GetText(BSTR* text) {
  if (!text) return E_POINTER;
  *text = SysAllocString(ascii_ ? L"英" : L"中");
  return *text ? S_OK : E_OUTOFMEMORY;
}

STDMETHODIMP ModeButton::GetTooltipString(BSTR* text) {
  if (!text) return E_POINTER;
  *text = SysAllocString(ascii_ ? L"Suzu 英文 · 单击切换中文，右键打开菜单"
                                : L"Suzu 中文 · 单击切换英文，右键打开菜单");
  return *text ? S_OK : E_OUTOFMEMORY;
}

STDMETHODIMP ModeButton::GetIcon(HICON* icon) {
  if (!icon) return E_POINTER;
  *icon = ModeIcon(ascii_);
  return *icon ? S_OK : E_FAIL;
}

STDMETHODIMP ModeButton::OnClick(TfLBIClick click, POINT, const RECT*) {
  if (!owner_) return S_FALSE;
  if (click == TF_LBI_CLK_RIGHT) {
    // Suzu 4.0 tray callback. No pointers or text cross process boundaries.
    HWND tray = FindTrayHost();
    return tray && PostMessageW(tray, WM_APP + 101, 0, WM_CONTEXTMENU) ? S_OK : S_FALSE;
  }
  if (click != TF_LBI_CLK_LEFT) return S_FALSE;
  ComPtr<TextService> service(owner_);
  return service->ToggleInputMode();
}

STDMETHODIMP ModeButton::AdviseSink(REFIID iid, IUnknown* obj, DWORD* cookie) {
  if (!cookie || !obj) return E_POINTER;
  *cookie = TF_INVALID_COOKIE;
  if (iid != __uuidof(ITfLangBarItemSink)) return CONNECT_E_CANNOTCONNECT;
  if (sink_) return CONNECT_E_ADVISELIMIT;
  HRESULT hr = obj->QueryInterface(IID_PPV_ARGS(&sink_));
  if (SUCCEEDED(hr)) *cookie = 1;
  return hr;
}

STDMETHODIMP ModeButton::UnadviseSink(DWORD cookie) {
  if (cookie != 1 || !sink_) return CONNECT_E_NOCONNECTION;
  sink_.Reset();
  return S_OK;
}
}  // namespace suzu::win::tip
