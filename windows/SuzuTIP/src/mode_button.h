#pragma once

#include <windows.h>
#include <msctf.h>
#include <ctfutb.h>
#include <wrl/client.h>

namespace suzu::win::tip {
class TextService;

class ModeButton final : public ITfLangBarItemButton, public ITfSource {
 public:
  explicit ModeButton(TextService* owner) : owner_(owner) {}
  bool Attach(ITfThreadMgr* thread);
  void Detach();
  void Update(bool ascii);

  STDMETHODIMP QueryInterface(REFIID iid, void** out) override;
  STDMETHODIMP_(ULONG) AddRef() override { return InterlockedIncrement(&refs_); }
  STDMETHODIMP_(ULONG) Release() override;
  STDMETHODIMP GetInfo(TF_LANGBARITEMINFO* info) override;
  STDMETHODIMP GetStatus(DWORD* status) override;
  STDMETHODIMP Show(BOOL) override { return E_NOTIMPL; }
  STDMETHODIMP GetTooltipString(BSTR* text) override;
  STDMETHODIMP OnClick(TfLBIClick click, POINT, const RECT*) override;
  STDMETHODIMP InitMenu(ITfMenu*) override { return E_NOTIMPL; }
  STDMETHODIMP OnMenuSelect(UINT) override { return E_NOTIMPL; }
  STDMETHODIMP GetIcon(HICON* icon) override;
  STDMETHODIMP GetText(BSTR* text) override;
  STDMETHODIMP AdviseSink(REFIID iid, IUnknown* obj, DWORD* cookie) override;
  STDMETHODIMP UnadviseSink(DWORD cookie) override;

 private:
  LONG refs_ = 1;
  TextService* owner_;  // TSF 同一线程，Deactivate 先断开，再移除按钮。
  bool ascii_ = false;
  Microsoft::WRL::ComPtr<ITfLangBarItemMgr> manager_;
  Microsoft::WRL::ComPtr<ITfLangBarItemSink> sink_;
};
}  // namespace suzu::win::tip
