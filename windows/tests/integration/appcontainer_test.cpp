#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <sddl.h>
#include <aclapi.h>
#include <userenv.h>

#include <suzu/win/protocol/frame.h>
#include <suzu/win/transport/pipe_client.h>
#include <suzu/win/transport/pipe_endpoint.h>
#include <suzu/win/transport/pipe_server.h>
#include <atomic>
#include <cstdarg>
#include <cstdio>
#include <cstring>
#include <string>
#include <thread>
#include <vector>
#include "ac_session.h"
#ifdef SUZU_TEST_RENDER
#include "render_service.h"
#include "ac_render.h"
#endif


namespace {

using suzu::win::transport::GetCurrentUserSid;
using suzu::win::transport::GetCurrentSessionId;
using suzu::win::transport::PipeClient;
using suzu::win::transport::PipeConnection;
using suzu::win::transport::PipeServer;
using suzu::win::transport::TransportStatus;
int g_failures = 0;

void Expect(bool cond, const char* expr, int line) {
  if (!cond) {
    std::fprintf(stderr, "FAIL line %d: %s\n", line, expr);
    std::fflush(stderr);
    ++g_failures;
  }
}

#define EXPECT(expr) Expect((expr), #expr, __LINE__)

void Log(const char* fmt, ...) {
  va_list args;
  va_start(args, fmt);
  std::vprintf(fmt, args);
  va_end(args);
  std::putchar('\n');
  std::fflush(stdout);
}

HANDLE OpenPipeWithRetry(const std::wstring& name, DWORD mask, DWORD timeout_ms) {
  const ULONGLONG deadline = GetTickCount64() + timeout_ms;
  for (;;) {
    const HANDLE h = CreateFileW(name.c_str(), mask, 0, nullptr, OPEN_EXISTING,
                                 FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION,
                                 nullptr);
    if (h != INVALID_HANDLE_VALUE) return h;
    if (GetLastError() != ERROR_PIPE_BUSY) return h;
    const ULONGLONG now = GetTickCount64();
    if (now >= deadline) return h;
    // BUSY：等内核在实例释放时唤醒，再重试。
    WaitNamedPipeW(name.c_str(), static_cast<DWORD>(deadline - now));
  }
}

bool GetPipeOwnerSid(HANDLE pipe, std::wstring& out_sid) {
  PSID owner = nullptr;
  PSECURITY_DESCRIPTOR sd = nullptr;
  if (GetSecurityInfo(pipe, SE_KERNEL_OBJECT, OWNER_SECURITY_INFORMATION, &owner,
                      nullptr, nullptr, nullptr, &sd) != ERROR_SUCCESS ||
      owner == nullptr) {
    if (sd != nullptr) LocalFree(sd);
    return false;
  }
  LPWSTR str = nullptr;
  const bool ok = ConvertSidToStringSidW(owner, &str) != FALSE;
  if (ok) {
    out_sid.assign(str);
    LocalFree(str);
  }
  LocalFree(sd);
  return ok;
}
HANDLE CreateAdditionalInstance(const std::wstring& name) {
  return CreateNamedPipeW(name.c_str(), PIPE_ACCESS_DUPLEX,
                          PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                          PIPE_UNLIMITED_INSTANCES, 65536, 65536, 0, nullptr);
}

bool TestTokenIsAppContainer(HANDLE token) {
  DWORD is_container = 0;
  DWORD len = 0;
  const bool tok_ok =
      GetTokenInformation(token, TokenIsAppContainer, &is_container,
                          static_cast<DWORD>(sizeof(is_container)), &len) != FALSE;
  Log("[TestTokenIsAppContainer] TokenIsAppContainer: ok=%d value=%lu", tok_ok ? 1 : 0,
      static_cast<unsigned long>(is_container));
  EXPECT(tok_ok && is_container != 0);
  return tok_ok && is_container != 0;
}

void EchoHandler(PipeConnection& conn) {
  while (!conn.IsStopRequested()) {
    suzu::win::protocol::Frame frame;
    if (conn.RecvFrame(frame, INFINITE) != TransportStatus::kOk) break;
    if (conn.SendFrame(frame.header.message_type, frame.header.request_id, frame.payload, 250) !=
        TransportStatus::kOk) {
      break;
    }
  }
}

int RunChild(const std::wstring& pipe) {
  HANDLE token = nullptr;
  if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) return 1;
  const bool sandboxed = TestTokenIsAppContainer(token);
  CloseHandle(token);
  if (!sandboxed) return 1;
  EXPECT(!suzu::win::tip::CanAutoLaunchServer());

  PipeClient control;
  EXPECT(control.Connect(pipe + L".Control", 3000) == TransportStatus::kAccessDenied);
  HANDLE extra = CreateAdditionalInstance(pipe);
  const DWORD error = GetLastError();
  EXPECT(extra == INVALID_HANDLE_VALUE && error == ERROR_ACCESS_DENIED);
  if (extra != INVALID_HANDLE_VALUE) CloseHandle(extra);

  // 独立连接只验证读权限，不向输入会话服务发送探测帧。
  HANDLE probe = OpenPipeWithRetry(pipe + L".Probe", GENERIC_READ | GENERIC_WRITE, 5000);
  EXPECT(probe != INVALID_HANDLE_VALUE);
  if (probe != INVALID_HANDLE_VALUE) {
    std::wstring user, owner;
    EXPECT(GetCurrentUserSid(user) && GetPipeOwnerSid(probe, owner) && owner == user);
    CloseHandle(probe);
  }
  EXPECT(RunAcSessionClient(pipe));
#ifdef SUZU_TEST_RENDER
  EXPECT(RunAcRenderClient(pipe));
#endif
  return g_failures;
}

struct ChildRunResult {
  bool launched = false;
  DWORD launch_error = 0;
  bool timed_out = false;
  DWORD exit_code = 0;
  std::string output;
};

ChildRunResult LaunchAndRunChild(const std::wstring& exe_path, const std::wstring& args,
                                 PSID package_sid, const std::wstring& working_dir) {
  ChildRunResult result;
  HANDLE read_pipe = nullptr;
  HANDLE write_pipe = nullptr;
  if (!CreatePipe(&read_pipe, &write_pipe, nullptr, 0)) {
    result.launch_error = GetLastError();
    return result;
  }
  if (!SetHandleInformation(write_pipe, HANDLE_FLAG_INHERIT, TRUE)) {
    result.launch_error = GetLastError();
    CloseHandle(read_pipe);
    CloseHandle(write_pipe);
    return result;
  }

  const DWORD attr_count = 1;
  SIZE_T attr_len = 0;
  LPPROC_THREAD_ATTRIBUTE_LIST attr_list = nullptr;
  if (InitializeProcThreadAttributeList(nullptr, attr_count, 0, &attr_len) == FALSE) {
    if (GetLastError() != ERROR_INSUFFICIENT_BUFFER) {
      result.launch_error = GetLastError();
      CloseHandle(read_pipe);
      CloseHandle(write_pipe);
      return result;
    }
  }
  attr_list = static_cast<LPPROC_THREAD_ATTRIBUTE_LIST>(
      HeapAlloc(GetProcessHeap(), 0, static_cast<DWORD>(attr_len == 0 ? 1 : attr_len)));
  if (attr_list == nullptr ||
      InitializeProcThreadAttributeList(attr_list, attr_count, 0, &attr_len) == FALSE) {
    result.launch_error = GetLastError();
    if (attr_list != nullptr) HeapFree(GetProcessHeap(), 0, attr_list);
    CloseHandle(read_pipe);
    CloseHandle(write_pipe);
    return result;
  }

  SECURITY_CAPABILITIES caps{};
  caps.CapabilityCount = 0;
  caps.Capabilities = nullptr;
  caps.AppContainerSid = package_sid;
  caps.Reserved = 0;
  if (UpdateProcThreadAttribute(attr_list, 0, PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES, &caps,
                                sizeof(caps), nullptr, nullptr) == FALSE) {
    result.launch_error = GetLastError();
    DeleteProcThreadAttributeList(attr_list);
    HeapFree(GetProcessHeap(), 0, attr_list);
    CloseHandle(read_pipe);
    CloseHandle(write_pipe);
    return result;
  }

  STARTUPINFOEXW si{};
  si.StartupInfo.cb = sizeof(si);
  si.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
  si.StartupInfo.hStdInput = GetStdHandle(STD_INPUT_HANDLE);
  si.StartupInfo.hStdOutput = write_pipe;
  si.StartupInfo.hStdError = write_pipe;
  si.lpAttributeList = attr_list;

  PROCESS_INFORMATION pi{};
  std::wstring cmdline = L"\"" + exe_path + L"\"" + args;
  // 工作目录经 lpCurrentDirectory 传入已授权的临时目录，避免 AppContainer 初始化 cwd 失败（0xC0000022）。
  const BOOL created = CreateProcessW(exe_path.c_str(), cmdline.data(), nullptr,
                                      nullptr, TRUE, EXTENDED_STARTUPINFO_PRESENT, nullptr,
                                      working_dir.c_str(), &si.StartupInfo, &pi);
  result.launch_error = created ? ERROR_SUCCESS : GetLastError();
  DeleteProcThreadAttributeList(attr_list);
  HeapFree(GetProcessHeap(), 0, attr_list);
  CloseHandle(write_pipe);
  if (created == FALSE) {
    CloseHandle(read_pipe);
    return result;
  }
  result.launched = true;
  CloseHandle(pi.hThread);

  std::string output;
  std::thread reader([&]() {
    char buf[4096];
    DWORD got = 0;
    while (ReadFile(read_pipe, buf, sizeof(buf), &got, nullptr) != FALSE && got != 0) {
      output.append(buf, got);
    }
    CloseHandle(read_pipe);
  });

  const DWORD wait = WaitForSingleObject(pi.hProcess, 30000);
  result.timed_out = (wait != WAIT_OBJECT_0);
  if (result.timed_out) {
    Log("  子进程 30 秒未退出，强制终止");
    TerminateProcess(pi.hProcess, 0x8001);
  }
  reader.join();
  if (GetExitCodeProcess(pi.hProcess, &result.exit_code) == FALSE) result.exit_code = 0xFFFFFFFF;
  CloseHandle(pi.hProcess);
  result.output = std::move(output);
  return result;
}

int RunParent() {
  Log("=== AppContainer IPC 集成测试（父进程 pid=%lu） ===",
      static_cast<unsigned long>(GetCurrentProcessId()));
  std::wstring user_sid;
  Expect(GetCurrentUserSid(user_sid), "GetCurrentUserSid", __LINE__);
  Log("  user sid=%S session=%lu", user_sid.c_str(),
      static_cast<unsigned long>(GetCurrentSessionId()));
  const auto id = std::to_wstring(GetCurrentProcessId()) + L"." + std::to_wstring(GetTickCount64());
  const std::wstring profile = L"Suzu.AC.IpcTest." + id;
  PSID package_sid = nullptr;
  HRESULT hr = CreateAppContainerProfile(profile.c_str(), L"Suzu AppContainer IPC Test",
                                         L"AppContainer IPC integration test", nullptr, 0,
                                         &package_sid);
  Log("  CreateAppContainerProfile hr=0x%08lX", static_cast<unsigned long>(hr));
  if (FAILED(hr)) return 1;
  LPWSTR pkg_sid_str = nullptr;
  Expect(ConvertSidToStringSidW(package_sid, &pkg_sid_str) != FALSE, "ConvertSidToStringSidW",
         __LINE__);
  Log("  package sid=%S", pkg_sid_str != nullptr ? pkg_sid_str : L"(none)");

  // 临时目录：只复制本测试 exe，只授予本次 package SID 读/执行（RX），不动构建目录 ACL。
  wchar_t temp_buf[1024]{};
  const DWORD temp_len = GetTempPathW(static_cast<DWORD>(sizeof(temp_buf) / sizeof(temp_buf[0])),
                                      temp_buf);
  Expect(temp_len != 0 && temp_len < sizeof(temp_buf) / sizeof(temp_buf[0]), "GetTempPathW",
         __LINE__);
  std::wstring temp_dir = g_failures ? L"" : temp_buf;
  if (!temp_dir.empty() && temp_dir.back() != L'\\') temp_dir.push_back(L'\\');
  const std::wstring test_dir = temp_dir + L"suzu-actest-" + id;
  if (g_failures || !CreateDirectoryW(test_dir.c_str(), nullptr)) {
    if (pkg_sid_str) LocalFree(pkg_sid_str);
    DeleteAppContainerProfile(profile.c_str());
    FreeSid(package_sid);
    return 1;
  }
  wchar_t self_buf[32768];
  const DWORD self_len = GetModuleFileNameW(nullptr, self_buf,
                                            static_cast<DWORD>(sizeof(self_buf) /
                                                               sizeof(self_buf[0])));
  Expect(self_len != 0 && self_len < sizeof(self_buf) / sizeof(self_buf[0]), "GetModuleFileNameW",
         __LINE__);
  const std::wstring self_exe(self_buf, g_failures ? 0 : self_len);
  const std::wstring temp_exe = test_dir + L"\\appcontainer_test.exe";
  Expect(CopyFileW(self_exe.c_str(), temp_exe.c_str(), TRUE) != FALSE, "CopyFileW", __LINE__);

  const std::wstring dacl_sddl =
      L"D:(A;;GA;;;" + user_sid + L")(A;;0x1200a9;;;" +
      (pkg_sid_str != nullptr ? pkg_sid_str : L"") + L")";
  PSECURITY_DESCRIPTOR dacl_sd = nullptr;
  Expect(ConvertStringSecurityDescriptorToSecurityDescriptorW(dacl_sddl.c_str(),
                                                              SDDL_REVISION_1, &dacl_sd, nullptr) !=
             FALSE,
         "temp DACL SD", __LINE__);
  if (dacl_sd != nullptr) {
    Expect(SetFileSecurityW(test_dir.c_str(), DACL_SECURITY_INFORMATION, dacl_sd) != FALSE,
           "SetFileSecurityW(dir)", __LINE__);
    Expect(SetFileSecurityW(temp_exe.c_str(), DACL_SECURITY_INFORMATION, dacl_sd) != FALSE,
           "SetFileSecurityW(exe)", __LINE__);
  }
  Log("  temp dir=%S（仅授予本次 package SID RX）", test_dir.c_str());

  const std::wstring pipe = L"\\\\.\\pipe\\Suzu.Test.AC." + id;
  PipeServer input(8), control(8), probe(8);
  input.SetAllowSandboxedClients(true);
  probe.SetAllowSandboxedClients(true);
  HANDLE ready[] = {CreateEventW(nullptr, TRUE, FALSE, nullptr),
                    CreateEventW(nullptr, TRUE, FALSE, nullptr),
                    CreateEventW(nullptr, TRUE, FALSE, nullptr)};
  std::thread input_thread([&] {
    input.Run(pipe, HandleAcSession, [&] { SetEvent(ready[0]); });
  });
  std::thread control_thread([&] {
    control.Run(pipe + L".Control", EchoHandler, [&] { SetEvent(ready[1]); });
  });
  std::thread probe_thread([&] {
    probe.Run(pipe + L".Probe", EchoHandler, [&] { SetEvent(ready[2]); });
  });
#ifdef SUZU_TEST_RENDER
  PipeServer render(8);
  render.SetAllowSandboxedClients(true);
  std::thread render_thread([&] {
    suzu::win::server::RunRenderService(render, pipe, test_dir, test_dir + L"\\prefs.json");
  });
#endif
  EXPECT(WaitForMultipleObjects(3, ready, TRUE, 5000) == WAIT_OBJECT_0);
  if (!g_failures) {
    HANDLE extra = CreateAdditionalInstance(pipe);
    EXPECT(extra != INVALID_HANDLE_VALUE);
    if (extra != INVALID_HANDLE_VALUE) CloseHandle(extra);
    const auto child = LaunchAndRunChild(temp_exe, L" --child " + pipe, package_sid, test_dir);
    Log("Child launch error=%lu timeout=%d exit=%lu", child.launch_error, child.timed_out,
        child.exit_code);
    std::fwrite(child.output.data(), 1, child.output.size(), stdout);
    EXPECT(child.launched && !child.timed_out && child.exit_code == 0);
    EXPECT(AcSessionScriptCompleted());
  }
  input.RequestStop();
  control.RequestStop();
  probe.RequestStop();
  input_thread.join();
  control_thread.join();
  probe_thread.join();
#ifdef SUZU_TEST_RENDER
  render.RequestStop();
  render_thread.join();
#endif
  for (HANDLE event : ready) CloseHandle(event);
  if (pkg_sid_str != nullptr) LocalFree(pkg_sid_str);
  if (dacl_sd != nullptr) LocalFree(dacl_sd);
  EXPECT(SUCCEEDED(DeleteAppContainerProfile(profile.c_str())));
  FreeSid(package_sid);
  EXPECT(DeleteFileW(temp_exe.c_str()) != FALSE);
  EXPECT(RemoveDirectoryW(test_dir.c_str()) != FALSE);
  return g_failures;
}
}  // namespace

int wmain(int argc, wchar_t** argv) {
  if (argc == 3 && std::wstring(argv[1]) == L"--child") return RunChild(argv[2]);
  return argc == 1 ? RunParent() : 2;
}
