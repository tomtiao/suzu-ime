#include "core_api.h"
#include "guids.h"
#include "mode_id.h"
#include "shell_version.h"
#include <ctfutb.h>
#include <shellapi.h>
#include <wrl/client.h>
#include <cstdio>

using Microsoft::WRL::ComPtr;
using namespace suzu::win::tip;
#define CHECK(expr) do { if (!(expr)) { std::fprintf(stderr, "line %d: %s\n", __LINE__, #expr); return 1; } } while (0)

// Exercise the real TSF item manager without registering the DLL or changing profiles.
int wmain(int argc, wchar_t** argv) {
  CHECK(argc == 3);
  CHECK(SUCCEEDED(CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED)));
  HICON brand = nullptr;
  CHECK(ExtractIconExW(argv[2], 0, nullptr, &brand, 1) == 1 && brand);
  DestroyIcon(brand);
  HMODULE core = LoadLibraryW(argv[1]);
  CHECK(core);
  auto get = reinterpret_cast<SuzuTipCoreGetApiFn>(GetProcAddress(core, kSuzuTipCoreGetApiName));
  CHECK(get);
  SuzuTipShellInfo shell{sizeof(shell), kSuzuTipCoreAbi, SUZU_TIP_SHELL_VERSION};
  SuzuTipCoreApi api{sizeof(api)};
  CHECK(SUCCEEDED(get(&shell, &api)) && api.create);
  {
    ComPtr<ITfThreadMgr> thread;
    CHECK(SUCCEEDED(CoCreateInstance(CLSID_TF_ThreadMgr, nullptr, CLSCTX_INPROC_SERVER, IID_PPV_ARGS(&thread))));
    TfClientId id = TF_CLIENTID_NULL;
    CHECK(SUCCEEDED(thread->Activate(&id)));
    ComPtr<ITfLangBarItemMgr> mgr;
    CHECK(SUCCEEDED(thread.As(&mgr)));
    ComPtr<ITfTextInputProcessorEx> service;
    CHECK(SUCCEEDED(api.create(&service)));
    for (int i = 0; i < 2; ++i) {
      CHECK(SUCCEEDED(service->ActivateEx(thread.Get(), id, 0)));
      ComPtr<ITfLangBarItem> item;
      CHECK(SUCCEEDED(mgr->GetItem(kInputModeItem, &item)) && item);
      TF_LANGBARITEMINFO info{};
      CHECK(SUCCEEDED(item->GetInfo(&info)) && info.clsidService == kClsidSuzuTextService);
      ComPtr<ITfLangBarItemButton> button;
      CHECK(SUCCEEDED(item.As(&button)));
      HICON mode = nullptr;
      CHECK(SUCCEEDED(button->GetIcon(&mode)) && mode);
      DestroyIcon(mode);
      CHECK(SUCCEEDED(service->Deactivate()));
      CHECK(button->OnClick(TF_LBI_CLK_LEFT, POINT{}, nullptr) == S_FALSE);
      item.Reset();
      mgr->GetItem(kInputModeItem, &item);
      CHECK(!item);
    }
    thread->Deactivate();
  }
  CoUninitialize();
  return 0;
}
