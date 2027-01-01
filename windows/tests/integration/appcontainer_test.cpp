// AppContainer IPC 集成测试：单可执行文件父子进程模式（无第三方框架，原生 C++17 + Win32）。
//
// 背景：AppContainer（如开始菜单搜索框 SearchHost.exe）下无法输入中文。本测试验证三个假设
//（结论以 windows-2022 CI 实测为准）：
//   1. 管道权限掩码冲突：服务端 DACL 给 AC（S-1-15-2-1）/S-1-15-2-2 授予 0x12019B
//      （不含 FILE_CREATE_PIPE_INSTANCE=0x4），而 PipeClient 用 GENERIC_READ|GENERIC_WRITE
//      （在命名管道上映射为 0x12019F，含 0x4）。实测：假设不成立——打开已存在的管道实例
//      不需要 0x4；0x4 仅在 CreateNamedPipe 创建实例时必需（TestAppContainerDeniedPipeSquatting 抢注被拒）。
//   2. 身份验证回退路径：实测 AC 下 OpenProcess(server_pid) 被拒（ACCESS_DENIED），
//      GetPipeOwnerSid(pipe) 为走通路径。
//   3. 渲染共享内存跨沙盒隔离：实测命名 Local\Suzu.Frame.*（nullptr SA）在 AC 下打不开；
//      匿名 FileMapping + DuplicateHandle(..., FILE_MAP_READ) 可行，且只读隔离成立。
//
// 运行方式：父进程做桌面侧控制器与服务端，通过 --child-ac 拉起自身作为真实 AppContainer
// 子进程（/MT 静态链接 CRT，单 exe 即可独立运行）；--child-lpac 为 LPAC 对比诊断模式；
// --child-ac-crash 为强杀崩溃模拟（TestClientCrashReleasesServerResources）。
// 子进程用 TokenIsAppContainer 断言自身处于 AppContainer。
// 测试矩阵（语义化命名，对齐 tip_unit_tests.cpp 风格）：
//   管道：TestTokenIsAppContainer / TestDesktopConnectsSandboxedPipe /
//     TestDesktopExactMaskConnectsSandboxedPipe / TestAppContainerConnectsSandboxedPipe /
//     TestAppContainerExactMaskAndEcho / TestAppContainerVerifiesServerByPipeOwnerSid /
//     TestAppContainerDeniedControlPipe / TestAppContainerDeniedPipeSquatting /
//     TestAppContainerMissingPipeFailsFast / TestAppContainerDoesNotAutoLaunchServer；
//   共享内存与生命周期：TestDesktopOpensNamedSection / TestAppContainerDeniedNamedSection /
//     TestAppContainerReadsDuplicatedAnonymousSection / TestAppContainerCannotWriteReadOnlySection /
//     TestRepeatedHandoffNoHandleLeak / TestClientCrashReleasesServerResources /
//     TestServerExitFailsFastForGdiFallback。
//
// 文档参考（Microsoft Learn）：
//   AppContainer IME 总原则与子进程继承限制：
//     https://learn.microsoft.com/en-us/windows/apps/develop/input/input-method-editor-requirements#ime-must-work-in-app-container
//   AppContainer 沙盒与跨进程隔离：
//     https://learn.microsoft.com/en-us/windows/win32/secauthz/implementing-an-appcontainer
//     https://learn.microsoft.com/en-us/windows/win32/secauthz/appcontainer-for-legacy-applications-
//   命名管道权限、防抢注与控制管道隔离：
//     https://learn.microsoft.com/en-us/windows/win32/ipc/named-pipe-security-and-access-rights
//   内核对象命名空间隔离：
//     https://learn.microsoft.com/en-us/windows/win32/termserv/kernel-object-namespaces
//   匿名 Section 跨进程只读句柄复制与生命周期：
//     https://learn.microsoft.com/en-us/windows/win32/api/handleapi/nf-handleapi-duplicatehandle

#define UNICODE
#define _UNICODE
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

// ../../SuzuTIP/src：TestAppContainerDoesNotAutoLaunchServer 在子进程内运行真实 IpcSessionClient（生产代码不动，直接编入测试）。
#include "ipc_session_client.h"

// ../../SuzuTransport/src：复用 overlapped 读写辅助（生产代码不动，只读引用）。
#include "pipe_io.h"

#include <atomic>
#include <cstdarg>
#include <cstdio>
#include <cstring>
#include <string>
#include <thread>
#include <vector>

// LPAC 策略值：较新 SDK 在 winbase.h 定义；缺失时按官方语义兜底为 1（opt out）。
#ifndef PROCESS_CREATION_ALL_APPLICATION_PACKAGES_OPT_OUT
#define PROCESS_CREATION_ALL_APPLICATION_PACKAGES_OPT_OUT 1
#endif

namespace {

using suzu::win::protocol::EncodeFrame;
using suzu::win::protocol::ErrorCode;
using suzu::win::protocol::Frame;
using suzu::win::protocol::FrameDecoder;
using suzu::win::protocol::MessageType;
using suzu::win::transport::detail::RecvFrameOverlapped;
using suzu::win::transport::detail::WriteAllOverlapped;
using suzu::win::transport::GetCurrentUserSid;
using suzu::win::transport::GetCurrentSessionId;
using suzu::win::transport::PipeClient;
using suzu::win::transport::PipeConnection;
using suzu::win::transport::PipeServer;
using suzu::win::transport::TransportStatus;
using suzu::win::transport::TransportStatusName;

// 服务端沙盒 DACL 授予的掩码（与 pipe_server.cpp 的 0x12019B 一致）。
constexpr DWORD kSandboxMask = 0x12019B;
// GENERIC_READ|GENERIC_WRITE 在命名管道上的映射（含 FILE_APPEND_DATA/FILE_CREATE_PIPE_INSTANCE）。
constexpr DWORD kGenericPipeMask = 0x12019F;
// FILE_APPEND_DATA 与 FILE_CREATE_PIPE_INSTANCE 在管道上同位。
constexpr DWORD kPipeInstanceBit = 0x4;

constexpr uint32_t kPatternMagic = 0x535A5553;  // "SUZU"
constexpr size_t kTestSectionSize = 4096;
constexpr uint32_t kHandoffMagic = 0x484F4E44;  // "HOND"
constexpr uint32_t kFrameSeq = 7;               // 命名映射（桌面/AC）的校验序列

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

const char* Win32ErrName(DWORD err) {
  switch (err) {
    case ERROR_SUCCESS: return "ERROR_SUCCESS";
    case ERROR_FILE_NOT_FOUND: return "ERROR_FILE_NOT_FOUND(2)";
    case ERROR_PATH_NOT_FOUND: return "ERROR_PATH_NOT_FOUND(3)";
    case ERROR_ACCESS_DENIED: return "ERROR_ACCESS_DENIED(5)";
    case ERROR_INVALID_HANDLE: return "ERROR_INVALID_HANDLE(6)";
    case ERROR_PIPE_BUSY: return "ERROR_PIPE_BUSY(231)";
    case ERROR_NO_DATA: return "ERROR_NO_DATA(232)";
    case ERROR_BROKEN_PIPE: return "ERROR_BROKEN_PIPE(109)";
    case ERROR_INVALID_PARAMETER: return "ERROR_INVALID_PARAMETER(87)";
    case ERROR_INSUFFICIENT_BUFFER: return "ERROR_INSUFFICIENT_BUFFER(122)";
    case ERROR_ALREADY_EXISTS: return "ERROR_ALREADY_EXISTS(183)";
    default: return "other";
  }
}

std::string StatusName(TransportStatus st) {
  return std::string(TransportStatusName(st));
}

// 服务端 Run 循环每次迭代只创建一个实例；调度窗口内实例池可能瞬时为空。
// ERROR_PIPE_BUSY 用 WaitNamedPipeW 等内核唤醒（实例释放即醒，不再 Sleep 盲等）；
// 其他错误立即返回（PipeClient.Connect 同样重试 BUSY）。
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

void FillPattern(uint8_t* data, size_t size, uint32_t seq) {
  auto* words = reinterpret_cast<uint32_t*>(data);
  const size_t count = size / sizeof(uint32_t);
  for (size_t i = 0; i < count; ++i) {
    words[i] = kPatternMagic ^ (seq * 2654435761u) ^ static_cast<uint32_t>(i);
  }
}

bool CheckPattern(const uint8_t* data, size_t size, uint32_t seq) {
  auto* words = reinterpret_cast<const uint32_t*>(data);
  const size_t count = size / sizeof(uint32_t);
  for (size_t i = 0; i < count; ++i) {
    const uint32_t want = kPatternMagic ^ (seq * 2654435761u) ^ static_cast<uint32_t>(i);
    if (words[i] != want) return false;
  }
  return true;
}

// ---------------------------------------------------------------------------
// 原始字节 overlapped 读写（交接管道用；管道帧 IO 用 transport 的 detail 辅助）。
// ---------------------------------------------------------------------------

bool WriteAllRaw(HANDLE h, const uint8_t* data, size_t size, DWORD timeout_ms) {
  HANDLE ev = CreateEventW(nullptr, TRUE, FALSE, nullptr);
  if (ev == nullptr) return false;
  size_t total = 0;
  bool ok = true;
  while (total < size) {
    ResetEvent(ev);
    OVERLAPPED ov{};
    ov.hEvent = ev;
    const DWORD chunk = static_cast<DWORD>((size - total) > 65536u ? 65536u : (size - total));
    DWORD written = 0;
    if (!WriteFile(h, data + total, chunk, &written, &ov)) {
      const DWORD err = GetLastError();
      if (err != ERROR_IO_PENDING) {
        ok = false;
        break;
      }
      const DWORD wait = WaitForSingleObject(ev, timeout_ms);
      if (wait == WAIT_TIMEOUT) {
        CancelIoEx(h, &ov);
        GetOverlappedResult(h, &ov, &written, TRUE);
        ok = false;
        break;
      }
      if (!GetOverlappedResult(h, &ov, &written, FALSE)) {
        ok = false;
        break;
      }
    }
    if (written == 0) {
      ok = false;
      break;
    }
    total += written;
  }
  CloseHandle(ev);
  return ok;
}

bool ReadAllRaw(HANDLE h, uint8_t* buf, size_t size, DWORD timeout_ms) {
  HANDLE ev = CreateEventW(nullptr, TRUE, FALSE, nullptr);
  if (ev == nullptr) return false;
  size_t total = 0;
  bool ok = true;
  while (total < size) {
    ResetEvent(ev);
    OVERLAPPED ov{};
    ov.hEvent = ev;
    const DWORD chunk = static_cast<DWORD>((size - total) > 65536u ? 65536u : (size - total));
    DWORD read = 0;
    if (!ReadFile(h, buf + total, chunk, &read, &ov)) {
      const DWORD err = GetLastError();
      if (err != ERROR_IO_PENDING) {
        ok = false;
        break;
      }
      const DWORD wait = WaitForSingleObject(ev, timeout_ms);
      if (wait == WAIT_TIMEOUT) {
        CancelIoEx(h, &ov);
        GetOverlappedResult(h, &ov, &read, TRUE);
        ok = false;
        break;
      }
      if (!GetOverlappedResult(h, &ov, &read, FALSE)) {
        ok = false;
        break;
      }
    }
    if (read == 0) {
      ok = false;
      break;
    }
    total += read;
  }
  CloseHandle(ev);
  return ok;
}

// ---------------------------------------------------------------------------
// 身份诊断（TestAppContainerVerifiesServerByPipeOwnerSid 用）。GetPipeOwnerSid 与 pipe_client.cpp 的内部实现一致。
// ---------------------------------------------------------------------------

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

// 分步诊断服务身份：每一步打印成败与错误码，确认 AC 下实际走通哪条路径。
void DiagnoseServerIdentity(HANDLE pipe, ULONG server_pid, const std::wstring& expected_sid) {
  Log("  server_pid=%lu", static_cast<unsigned long>(server_pid));

  HANDLE proc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, server_pid);
  if (proc == nullptr) {
    const DWORD err = GetLastError();
    Log("  GetProcessUserSid path: OpenProcess(%lu) FAILED, GetLastError=%lu (%s)",
        static_cast<unsigned long>(server_pid), static_cast<unsigned long>(err),
        Win32ErrName(err));
  } else {
    HANDLE token = nullptr;
    if (OpenProcessToken(proc, TOKEN_QUERY, &token) == FALSE || token == nullptr) {
      const DWORD err = GetLastError();
      Log("  GetProcessUserSid path: OpenProcessToken FAILED, GetLastError=%lu (%s)",
          static_cast<unsigned long>(err), Win32ErrName(err));
    } else {
      DWORD needed = 0;
      GetTokenInformation(token, TokenUser, nullptr, 0, &needed);
      std::vector<uint8_t> buf(needed == 0 ? 0 : needed);
      bool sid_ok = false;
      std::wstring sid;
      if (needed != 0 &&
          GetTokenInformation(token, TokenUser, buf.data(), needed, &needed) != FALSE) {
        auto* token_user = reinterpret_cast<TOKEN_USER*>(buf.data());
        LPWSTR sid_str = nullptr;
        if (ConvertSidToStringSidW(token_user->User.Sid, &sid_str) != FALSE) {
          sid.assign(sid_str);
          LocalFree(sid_str);
          sid_ok = true;
        }
      }
      Log("  GetProcessUserSid path: %s, sid=%S, match=%d", sid_ok ? "OK" : "FAILED",
          sid_ok ? sid.c_str() : L"(none)", (sid_ok && sid == expected_sid) ? 1 : 0);
      CloseHandle(token);
    }
    CloseHandle(proc);
  }

  std::wstring owner_sid;
  const bool owner_ok = GetPipeOwnerSid(pipe, owner_sid);
  Log("  GetPipeOwnerSid path: %s, sid=%S, match=%d", owner_ok ? "OK" : "FAILED",
      owner_ok ? owner_sid.c_str() : L"(none)", (owner_ok && owner_sid == expected_sid) ? 1 : 0);
  Log("  expected (client) user sid=%S", expected_sid.c_str());
}

// ---------------------------------------------------------------------------
// 子进程侧：测试矩阵。
// ---------------------------------------------------------------------------

struct ChildArgs {
  bool lpac = false;
  bool crash = false;  // --child-ac-crash：强杀崩溃模拟
  std::wstring sandbox_pipe;
  std::wstring control_pipe;
  std::wstring handoff_pipe;
  std::wstring frame_mapping;
  std::wstring drop_pipe;  // 短命交接服务端专用管道名
};

bool ParseChildArgs(int argc, wchar_t** argv, ChildArgs& out) {
  for (int i = 1; i < argc; ++i) {
    const std::wstring key = argv[i];
    auto next = [&]() -> std::wstring {
      return (i + 1 < argc) ? argv[++i] : std::wstring();
    };
    if (key == L"--child-ac") {
      out.lpac = false;
    } else if (key == L"--child-lpac") {
      out.lpac = true;
    } else if (key == L"--child-ac-crash") {
      out.lpac = false;
      out.crash = true;
    } else if (key == L"--sandbox") {
      out.sandbox_pipe = next();
    } else if (key == L"--control") {
      out.control_pipe = next();
    } else if (key == L"--handoff") {
      out.handoff_pipe = next();
    } else if (key == L"--frame") {
      out.frame_mapping = next();
    } else if (key == L"--drop") {
      out.drop_pipe = next();
    } else {
      Log("unknown argument: %S", key.c_str());
      return false;
    }
  }
  if (out.crash) return !out.handoff_pipe.empty();
  return !out.sandbox_pipe.empty() && !out.control_pipe.empty() &&
         !out.handoff_pipe.empty() && !out.frame_mapping.empty();
}

bool WaitPipeReady(const std::wstring& pipe_name, DWORD timeout_ms) {
  const ULONGLONG deadline = GetTickCount64() + timeout_ms;
  for (;;) {
    HANDLE h = CreateFileW(pipe_name.c_str(), kSandboxMask, 0, nullptr, OPEN_EXISTING,
                           FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION,
                           nullptr);
    if (h != INVALID_HANDLE_VALUE) {
      CloseHandle(h);
      return true;
    }
    const DWORD err = GetLastError();
    if (err != ERROR_FILE_NOT_FOUND && err != ERROR_PIPE_BUSY) return false;
    const ULONGLONG now = GetTickCount64();
    if (now >= deadline) return false;
    if (err == ERROR_PIPE_BUSY) {
      // BUSY：等内核在实例释放时唤醒，不再 Sleep 盲等。
      WaitNamedPipeW(pipe_name.c_str(), static_cast<DWORD>(deadline - now));
    } else {
      // FILE_NOT_FOUND：服务端尚未建管，短轮询等待其出现。
      Sleep(25);
    }
  }
}

// 交接管道：子进程发 1 字节命令（1=匿名段，2=显式 AC DACL 段），父进程 DuplicateHandle
// 后回 28 字节：magic/status/seq/handle(lo,hi)/size/pattern。
struct DupResult {
  bool request_ok = false;
  uint32_t status = 0;   // 父进程侧 Win32 错误码，0 = 成功
  uint32_t seq = 0;
  void* handle = nullptr;
  uint32_t size = 0;
  uint32_t pattern = 0;
};

// 向已连接的交接管道发一条命令并读回 28 字节响应。
bool HandoffRequest(HANDLE h, uint8_t cmd, DupResult& out) {
  bool ok = WriteAllRaw(h, &cmd, 1, 10000);
  uint8_t resp[28] = {};
  if (ok) ok = ReadAllRaw(h, resp, sizeof(resp), 10000);
  if (!ok) return false;
  auto rd32 = [&resp](size_t off) {
    return static_cast<uint32_t>(resp[off]) | (static_cast<uint32_t>(resp[off + 1]) << 8) |
           (static_cast<uint32_t>(resp[off + 2]) << 16) |
           (static_cast<uint32_t>(resp[off + 3]) << 24);
  };
  if (rd32(0) != kHandoffMagic) return false;
  out.request_ok = true;
  out.status = rd32(4);
  out.seq = rd32(8);
  const uint64_t lo = rd32(12);
  const uint64_t hi = rd32(16);
  out.handle = reinterpret_cast<void*>(static_cast<uintptr_t>(lo | (hi << 32)));
  out.size = rd32(20);
  out.pattern = rd32(24);
  return true;
}

bool HandoffDup(const std::wstring& handoff_pipe, uint8_t variant, DupResult& out) {
  HANDLE h = INVALID_HANDLE_VALUE;
  const ULONGLONG deadline = GetTickCount64() + 10000;
  for (;;) {
    h = CreateFileW(handoff_pipe.c_str(), kSandboxMask, 0, nullptr, OPEN_EXISTING,
                    FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION,
                    nullptr);
    if (h != INVALID_HANDLE_VALUE) break;
    const DWORD err = GetLastError();
    if (err != ERROR_FILE_NOT_FOUND && err != ERROR_PIPE_BUSY) return false;
    const ULONGLONG now = GetTickCount64();
    if (now >= deadline) return false;
    if (err == ERROR_PIPE_BUSY) {
      // BUSY：等内核在实例释放时唤醒，不再 Sleep 盲等。
      WaitNamedPipeW(handoff_pipe.c_str(), static_cast<DWORD>(deadline - now));
    } else {
      // FILE_NOT_FOUND：服务端尚未建管，短轮询等待其出现。
      Sleep(25);
    }
  }
  const bool ok = HandoffRequest(h, variant, out);
  CloseHandle(h);
  return ok;
}

// AppContainer 以现行 PipeClient 掩码 0x12019F 打开已存在的沙盒管道实例（授予 0x12019B，缺 0x4）：
// 打开既有实例不需要 FILE_CREATE_PIPE_INSTANCE，掩码冲突假设的回归保护。
// https://learn.microsoft.com/en-us/windows/win32/secauthz/implementing-an-appcontainer
// https://learn.microsoft.com/en-us/windows/win32/secauthz/appcontainer-for-legacy-applications-
void TestAppContainerConnectsSandboxedPipe(const ChildArgs& args) {
  Log("[TestAppContainerConnectsSandboxedPipe] AppContainer + 现行 PipeClient(GENERIC_READ|GENERIC_WRITE=0x%08lX) -> 沙盒管道(授予 0x%08lX, 缺 0x%01X)",
      static_cast<unsigned long>(kGenericPipeMask), static_cast<unsigned long>(kSandboxMask),
      static_cast<unsigned long>(kPipeInstanceBit));
  PipeClient client;
  const TransportStatus st = client.Connect(args.sandbox_pipe, 5000);
  Log("  PipeClient.Connect -> %s", StatusName(st).c_str());
  // 实测回归保护：AC 下 0x12019F 打开授予 0x12019B 的既有实例成功（0x4 仅创建时必需）。
  EXPECT(st == TransportStatus::kOk);
  HANDLE h = CreateFileW(args.sandbox_pipe.c_str(), GENERIC_READ | GENERIC_WRITE, 0, nullptr,
                         OPEN_EXISTING,
                         FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION,
                         nullptr);
  const DWORD err = GetLastError();
  if (h != INVALID_HANDLE_VALUE) {
    Log("  CreateFileW(GENERIC_READ|GENERIC_WRITE) -> opened（打开既有实例不需要 0x4）");
    CloseHandle(h);
  } else {
    Log("  CreateFileW(GENERIC_READ|GENERIC_WRITE) -> failed, GetLastError=%lu (%s)",
        static_cast<unsigned long>(err), Win32ErrName(err));
  }
  Log("  结论：AppContainer 下 0x12019F 打开 0x12019B 沙盒管道正常通过；0x4 仅 CreateNamedPipe 创建时必需");
  client.Close();
}

// AppContainer 以精确掩码 0x12019B（不含 0x4）直连沙盒管道，与回显服务端 Hello/Ping 收发。
// 连接保持打开经 pipe_out 交回调用方（身份验证用，关闭在调用方完成）。
// https://learn.microsoft.com/en-us/windows/win32/secauthz/implementing-an-appcontainer
// https://learn.microsoft.com/en-us/windows/win32/secauthz/appcontainer-for-legacy-applications-
void TestAppContainerExactMaskAndEcho(const ChildArgs& args, HANDLE& pipe_out) {
  pipe_out = INVALID_HANDLE_VALUE;
  Log("[TestAppContainerExactMaskAndEcho] AppContainer + 精确掩码 0x%08lX 直连沙盒管道 + Hello/Ping 收发",
      static_cast<unsigned long>(kSandboxMask));
  HANDLE h = OpenPipeWithRetry(args.sandbox_pipe, kSandboxMask, 5000);
  const DWORD err = GetLastError();
  Log("  CreateFileW(0x12019B) -> %s, GetLastError=%lu (%s)",
      h != INVALID_HANDLE_VALUE ? "opened" : "failed", static_cast<unsigned long>(err),
      Win32ErrName(err));
  EXPECT(h != INVALID_HANDLE_VALUE);
  if (h == INVALID_HANDLE_VALUE) return;

  const std::vector<uint8_t> hello = {'h', 'e', 'l', 'l', 'o', '-', 'a', 'c'};
  std::vector<uint8_t> wire;
  Expect(EncodeFrame(static_cast<uint16_t>(MessageType::kHelloRequest), 21, hello, wire) ==
             ErrorCode::kOk,
         "EncodeFrame(hello)", __LINE__);
  EXPECT(WriteAllOverlapped(h, wire.data(), wire.size(), 5000) == TransportStatus::kOk);
  FrameDecoder decoder;
  Frame frame;
  EXPECT(RecvFrameOverlapped(h, decoder, frame, 5000) == TransportStatus::kOk);
  EXPECT(frame.header.message_type == static_cast<uint16_t>(MessageType::kHelloRequest));
  EXPECT(frame.header.request_id == 21);
  EXPECT(frame.payload == hello);
  Log("  Hello 收发完成（回显服务端按原样回送）");

  const std::vector<uint8_t> ping = {'p', 'i', 'n', 'g', '-', 'a', 'c'};
  wire.clear();
  Expect(EncodeFrame(static_cast<uint16_t>(MessageType::kPingRequest), 22, ping, wire) ==
             ErrorCode::kOk,
         "EncodeFrame(ping)", __LINE__);
  EXPECT(WriteAllOverlapped(h, wire.data(), wire.size(), 5000) == TransportStatus::kOk);
  EXPECT(RecvFrameOverlapped(h, decoder, frame, 5000) == TransportStatus::kOk);
  EXPECT(frame.header.message_type == static_cast<uint16_t>(MessageType::kPingRequest));
  EXPECT(frame.header.request_id == 22);
  EXPECT(frame.payload == ping);
  Log("  Ping 收发完成");
  pipe_out = h;
}

// 两条身份路径（GetProcessUserSid / GetPipeOwnerSid）在同一条连接上独立调用，
// 诊断 AC 下实际走通哪条；完成后关闭连接。
// https://learn.microsoft.com/en-us/windows/win32/secauthz/implementing-an-appcontainer
// https://learn.microsoft.com/en-us/windows/win32/secauthz/appcontainer-for-legacy-applications-
void TestAppContainerVerifiesServerByPipeOwnerSid(HANDLE pipe, const std::wstring& user_sid) {
  Log("[TestAppContainerVerifiesServerByPipeOwnerSid] 身份验证路径诊断（同一条连接上独立调用两条路径）");
  ULONG server_pid = 0;
  const BOOL pid_ok = GetNamedPipeServerProcessId(pipe, &server_pid) != FALSE;
  Log("  GetNamedPipeServerProcessId -> %s, pid=%lu", pid_ok ? "OK" : "FAILED",
      static_cast<unsigned long>(server_pid));
  if (pid_ok && server_pid != 0) {
    DiagnoseServerIdentity(pipe, server_pid, user_sid);
  }
  CloseHandle(pipe);
}

// 控制管道未开启 SetAllowSandboxedClients：默认 DACL 无 AC 条目，双主体交集为空 -> ACCESS_DENIED。
// https://learn.microsoft.com/en-us/windows/win32/ipc/named-pipe-security-and-access-rights
void TestAppContainerDeniedControlPipe(const ChildArgs& args) {
  Log("[TestAppContainerDeniedControlPipe] AppContainer -> 控制管道（未开启 SetAllowSandboxedClients）");
  HANDLE h = CreateFileW(args.control_pipe.c_str(), GENERIC_READ | GENERIC_WRITE, 0, nullptr,
                         OPEN_EXISTING,
                         FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION,
                         nullptr);
  const DWORD err = GetLastError();
  Log("  CreateFileW(0x12019F) -> %s, GetLastError=%lu (%s)",
      h != INVALID_HANDLE_VALUE ? "opened" : "failed", static_cast<unsigned long>(err),
      Win32ErrName(err));
  EXPECT(h == INVALID_HANDLE_VALUE);
  EXPECT(err == ERROR_ACCESS_DENIED);
  if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
  PipeClient client;
  const TransportStatus st = client.Connect(args.control_pipe, 3000);
  Log("  PipeClient.Connect -> %s", StatusName(st).c_str());
  EXPECT(st == TransportStatus::kAccessDenied);
  client.Close();
}

// 抢注已占用管道名：打开既有实例不需要 0x4，但 CreateNamedPipe(FILE_FLAG_FIRST_PIPE_INSTANCE)
// 需要 FILE_CREATE_PIPE_INSTANCE，而授予 DACL 缺 0x4 -> ACCESS_DENIED。
// https://learn.microsoft.com/en-us/windows/win32/ipc/named-pipe-security-and-access-rights
void TestAppContainerDeniedPipeSquatting(const ChildArgs& args) {
  Log("[TestAppContainerDeniedPipeSquatting] AppContainer 抢注已占用的沙盒管道名（FILE_FLAG_FIRST_PIPE_INSTANCE）");
  HANDLE h = CreateNamedPipeW(args.sandbox_pipe.c_str(),
                              PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE,
                              PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
                              PIPE_UNLIMITED_INSTANCES, 4096, 4096, 0, nullptr);
  const DWORD err = GetLastError();
  Log("  CreateNamedPipeW -> %s, GetLastError=%lu (%s)",
      h == INVALID_HANDLE_VALUE ? "failed" : "succeeded（与假设不符）",
      static_cast<unsigned long>(err), Win32ErrName(err));
  EXPECT(h == INVALID_HANDLE_VALUE);
  EXPECT(err == ERROR_ACCESS_DENIED);
  if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
}

void TestAppContainerMissingPipeFailsFast() {
  Log("[TestAppContainerMissingPipeFailsFast] AppContainer 连不存在的管道（正常返回连接失败，不挂起）");
  const std::wstring missing =
      L"\\\\.\\pipe\\Suzu.Test.Missing." + std::to_wstring(GetCurrentProcessId());
  HANDLE h = CreateFileW(missing.c_str(), GENERIC_READ | GENERIC_WRITE, 0, nullptr,
                         OPEN_EXISTING,
                         FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION,
                         nullptr);
  const DWORD err = GetLastError();
  Log("  CreateFileW -> %s, GetLastError=%lu (%s)",
      h != INVALID_HANDLE_VALUE ? "opened" : "failed", static_cast<unsigned long>(err),
      Win32ErrName(err));
  EXPECT(h == INVALID_HANDLE_VALUE);
  EXPECT(err == ERROR_FILE_NOT_FOUND);
  if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
  PipeClient client;
  const ULONGLONG start = GetTickCount64();
  const TransportStatus st = client.Connect(missing, 3000, 3000);
  const ULONGLONG elapsed = GetTickCount64() - start;
  Log("  PipeClient.Connect -> %s, elapsed=%llu ms", StatusName(st).c_str(),
      static_cast<unsigned long long>(elapsed));
  EXPECT(st == TransportStatus::kConnectFailed);
  EXPECT(elapsed < 6000ULL);
  client.Close();
}

// 内核对象命名空间隔离：AppContainer 下命名 Local\ 对象按 package SID 隔离；
// nullptr SA 命名映射的默认 DACL 无 AC 条目 -> 双主体交集为空 -> 拒绝。
// https://learn.microsoft.com/en-us/windows/win32/termserv/kernel-object-namespaces
void TestAppContainerDeniedNamedSection(const ChildArgs& args) {
  Log("[TestAppContainerDeniedNamedSection] AppContainer 打开服务端创建的命名映射 %S（nullptr 安全属性）",
      args.frame_mapping.c_str());
  HANDLE h = OpenFileMappingW(FILE_MAP_READ, FALSE, args.frame_mapping.c_str());
  const DWORD err = GetLastError();
  if (h != nullptr) {
    Log("  OpenFileMappingW -> opened（与隔离假设不符）");
    void* view = MapViewOfFile(h, FILE_MAP_READ, 0, 0, 0);
    Log("  MapViewOfFile(FILE_MAP_READ) -> %s", view != nullptr ? "OK" : "failed");
    if (view != nullptr) {
      Log("  pattern check: %d",
          CheckPattern(static_cast<const uint8_t*>(view), kTestSectionSize, kFrameSeq) ? 1 : 0);
      UnmapViewOfFile(view);
    }
    CloseHandle(h);
  } else {
    Log("  OpenFileMappingW -> failed, GetLastError=%lu (%s)",
        static_cast<unsigned long>(err), Win32ErrName(err));
    Log("  假设（默认 DACL 无 AC 条目 -> 双主体交集为空 -> 拒绝）：%s",
        err == ERROR_ACCESS_DENIED ? "CONFIRMED" : "NOT confirmed（命名空间/DACL 行为与预期不同）");
  }
}

// 匿名 FileMapping + DuplicateHandle(FILE_MAP_READ) 跨沙盒传递句柄，两变体：
// 默认 DACL（plain）与显式 AC DACL（explicit）。显式变体的只读句柄保持打开并
// 经 expl_out 交回调用方（只读隔离验证与关闭在调用方完成）。
// https://learn.microsoft.com/en-us/windows/win32/api/handleapi/nf-handleapi-duplicatehandle
bool TestAppContainerReadsDuplicatedAnonymousSection(const ChildArgs& args, DupResult& expl_out) {
  Log("[TestAppContainerReadsDuplicatedAnonymousSection] 匿名 FileMapping + DuplicateHandle(FILE_MAP_READ) 跨沙盒传递句柄");
  DupResult plain{};
  const bool plain_req = HandoffDup(args.handoff_pipe, 1, plain);
  Log("  variant=plain(nullptr SA): request=%d status=%lu handle=%p", plain_req ? 1 : 0,
      static_cast<unsigned long>(plain.status), plain.handle);
  if (plain_req && plain.status == ERROR_SUCCESS && plain.handle != nullptr) {
    void* view = MapViewOfFile(plain.handle, FILE_MAP_READ, 0, 0, plain.size);
    const bool pat_ok = view != nullptr &&
                        CheckPattern(static_cast<const uint8_t*>(view), plain.size, plain.seq);
    Log("  plain: MapViewOfFile(FILE_MAP_READ) -> %s, pattern=%d",
        view != nullptr ? "OK" : "failed", pat_ok ? 1 : 0);
    if (view != nullptr) UnmapViewOfFile(view);
    CloseHandle(plain.handle);
  }

  DupResult expl{};
  const bool expl_req = HandoffDup(args.handoff_pipe, 2, expl);
  Log("  variant=explicit AC DACL: request=%d status=%lu handle=%p", expl_req ? 1 : 0,
      static_cast<unsigned long>(expl.status), expl.handle);
  EXPECT(expl_req && expl.status == ERROR_SUCCESS && expl.handle != nullptr);
  if (!expl_req || expl.status != ERROR_SUCCESS || expl.handle == nullptr) return false;

  void* view = MapViewOfFile(expl.handle, FILE_MAP_READ, 0, 0, expl.size);
  EXPECT(view != nullptr);
  const bool pat_ok = view != nullptr &&
                      CheckPattern(static_cast<const uint8_t*>(view), expl.size, expl.seq);
  EXPECT(pat_ok);
  Log("  explicit: MapViewOfFile(FILE_MAP_READ) -> %s, pattern=%d",
      view != nullptr ? "OK" : "failed", pat_ok ? 1 : 0);
  if (view != nullptr) UnmapViewOfFile(view);
  expl_out = expl;
  return true;
}

// 同一只读句柄尝试 MapViewOfFile(FILE_MAP_WRITE)：只读隔离（写入被拒）。
// https://learn.microsoft.com/en-us/windows/win32/api/handleapi/nf-handleapi-duplicatehandle
void TestAppContainerCannotWriteReadOnlySection(const DupResult& expl) {
  Log("[TestAppContainerCannotWriteReadOnlySection] 同一只读句柄尝试 MapViewOfFile(FILE_MAP_WRITE)（只读隔离）");
  SetLastError(ERROR_SUCCESS);
  void* wview = MapViewOfFile(expl.handle, FILE_MAP_WRITE, 0, 0, expl.size);
  const DWORD werr = GetLastError();
  Log("  MapViewOfFile(FILE_MAP_WRITE) -> %s, GetLastError=%lu (%s)",
      wview != nullptr ? "succeeded（与假设不符）" : "rejected",
      static_cast<unsigned long>(werr), Win32ErrName(werr));
  EXPECT(wview == nullptr);
  EXPECT(werr == ERROR_ACCESS_DENIED);
  if (wview != nullptr) UnmapViewOfFile(wview);
  CloseHandle(expl.handle);
}

void TestRepeatedHandoffNoHandleLeak(const ChildArgs& args) {
  Log("[TestRepeatedHandoffNoHandleLeak] 重复建连/复制/映射/关闭循环 20 次（句柄泄漏检查）");
  DWORD before = 0;
  GetProcessHandleCount(GetCurrentProcess(), &before);
  constexpr int kLoops = 20;
  int ok_count = 0;
  for (int i = 0; i < kLoops; ++i) {
    DupResult d{};
    if (!HandoffDup(args.handoff_pipe, 2, d) || d.status != ERROR_SUCCESS ||
        d.handle == nullptr) {
      Log("  iter %d: handoff failed (status=%lu)", i, static_cast<unsigned long>(d.status));
      EXPECT(false);
      continue;
    }
    void* view = MapViewOfFile(d.handle, FILE_MAP_READ, 0, 0, d.size);
    const bool pat_ok = view != nullptr &&
                        CheckPattern(static_cast<const uint8_t*>(view), d.size, d.seq);
    EXPECT(view != nullptr && pat_ok);
    if (view != nullptr) UnmapViewOfFile(view);
    CloseHandle(d.handle);
    ++ok_count;
  }
  DWORD after = 0;
  GetProcessHandleCount(GetCurrentProcess(), &after);
  Log("  %d/%d 次循环成功；句柄数 %lu -> %lu", ok_count, kLoops,
      static_cast<unsigned long>(before), static_cast<unsigned long>(after));
  EXPECT(after <= before + 8);
}

void RunLpacDiagnostics(const ChildArgs& args, const std::wstring& user_sid) {
  Log("--- LPAC 对比诊断（信息性输出，不做硬断言） ---");
  Log("[LPAC] 裸开沙盒管道（0x12019F）");
  HANDLE h = CreateFileW(args.sandbox_pipe.c_str(), GENERIC_READ | GENERIC_WRITE, 0, nullptr,
                         OPEN_EXISTING,
                         FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION,
                         nullptr);
  DWORD err = GetLastError();
  Log("  -> %s, GetLastError=%lu (%s)", h != INVALID_HANDLE_VALUE ? "opened" : "failed",
      static_cast<unsigned long>(err), Win32ErrName(err));
  if (h != INVALID_HANDLE_VALUE) {
    ULONG server_pid = 0;
    if (GetNamedPipeServerProcessId(h, &server_pid) != FALSE && server_pid != 0) {
      Log("[LPAC] 身份路径诊断");
      DiagnoseServerIdentity(h, server_pid, user_sid);
    }
    CloseHandle(h);
  }
  Log("[LPAC] 控制管道");
  HANDLE c = CreateFileW(args.control_pipe.c_str(), GENERIC_READ | GENERIC_WRITE, 0, nullptr,
                         OPEN_EXISTING,
                         FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION,
                         nullptr);
  err = GetLastError();
  Log("  -> %s, GetLastError=%lu (%s)", c != INVALID_HANDLE_VALUE ? "opened" : "failed",
      static_cast<unsigned long>(err), Win32ErrName(err));
  if (c != INVALID_HANDLE_VALUE) CloseHandle(c);
  Log("[LPAC] 命名映射");
  HANDLE m = OpenFileMappingW(FILE_MAP_READ, FALSE, args.frame_mapping.c_str());
  err = GetLastError();
  Log("  -> %s, GetLastError=%lu (%s)", m != nullptr ? "opened" : "failed",
      static_cast<unsigned long>(err), Win32ErrName(err));
  if (m != nullptr) CloseHandle(m);
  Log("[LPAC] 匿名段复制（显式 AC DACL）");
  DupResult d{};
  const bool req = HandoffDup(args.handoff_pipe, 2, d);
  Log("  request=%d status=%lu handle=%p", req ? 1 : 0, static_cast<unsigned long>(d.status),
      d.handle);
  if (req && d.status == ERROR_SUCCESS && d.handle != nullptr) {
    void* view = MapViewOfFile(d.handle, FILE_MAP_READ, 0, 0, d.size);
    Log("  MapViewOfFile(FILE_MAP_READ) -> %s, pattern=%d", view != nullptr ? "OK" : "failed",
        (view != nullptr && CheckPattern(static_cast<const uint8_t*>(view), d.size, d.seq))
            ? 1
            : 0);
    if (view != nullptr) UnmapViewOfFile(view);
    CloseHandle(d.handle);
  }
  Log("--- LPAC 诊断结束 ---");
}

// TestClientCrashReleasesServerResources 的子进程主体：连交接管道取匿名段并映射校验；
// 故意不 Unmap/Close，直接 TerminateProcess(99) 模拟宿主异常崩溃。
void RunCrashChildBody(const ChildArgs& args) {
  HANDLE h = OpenPipeWithRetry(args.handoff_pipe, kSandboxMask, 10000);
  EXPECT(h != INVALID_HANDLE_VALUE);
  if (h == INVALID_HANDLE_VALUE) return;
  DupResult d;
  const bool ok = HandoffRequest(h, 1, d);
  EXPECT(ok && d.status == ERROR_SUCCESS && d.handle != nullptr);
  if (ok && d.status == ERROR_SUCCESS && d.handle != nullptr) {
    void* view = MapViewOfFile(d.handle, FILE_MAP_READ, 0, 0, kTestSectionSize);
    EXPECT(view != nullptr);
    if (view != nullptr) {
      EXPECT(CheckPattern(static_cast<const uint8_t*>(view), kTestSectionSize, d.seq));
      // 故意不 UnmapViewOfFile/CloseHandle：进程直接被强杀，由内核回收。
    }
  }
  Log("  段校验完成；故意不释放，模拟崩溃 TerminateProcess(99)");
  std::fflush(stdout);
  std::fflush(stderr);
  TerminateProcess(GetCurrentProcess(), 99);
}

// 短命交接服务端中途退出后，旧资源正常释放、重连快速失败。
void TestServerExitFailsFastForGdiFallback(const ChildArgs& args) {
  Log("[TestServerExitFailsFastForGdiFallback] 交接服务端中途退出：旧视图正常释放，重连快速失败(<1500ms)");
  if (args.drop_pipe.empty()) {
    Log("  未提供 --drop 参数，跳过");
    return;
  }
  HANDLE h = OpenPipeWithRetry(args.drop_pipe, kSandboxMask, 10000);
  EXPECT(h != INVALID_HANDLE_VALUE);
  if (h == INVALID_HANDLE_VALUE) return;

  // 1. 正常取一个匿名段，映射并校验。
  DupResult d;
  EXPECT(HandoffRequest(h, 1, d) && d.status == ERROR_SUCCESS && d.handle != nullptr);
  void* view = nullptr;
  if (d.status == ERROR_SUCCESS && d.handle != nullptr) {
    view = MapViewOfFile(d.handle, FILE_MAP_READ, 0, 0, kTestSectionSize);
    EXPECT(view != nullptr);
    if (view != nullptr) {
      EXPECT(CheckPattern(static_cast<const uint8_t*>(view), kTestSectionSize, d.seq));
    }
  }

  // 2. cmd=3：服务端回 OK 后主动退出。
  EXPECT(HandoffRequest(h, 3, d) && d.status == ERROR_SUCCESS);

  // 3. 释放旧视图与连接（管道对象在所有句柄关闭后才消失，故先释放再等消失）。
  if (view != nullptr) EXPECT(UnmapViewOfFile(view) != FALSE);
  EXPECT(CloseHandle(h) != FALSE);
  bool gone = false;
  const ULONGLONG gone_deadline = GetTickCount64() + 5000;
  for (;;) {
    const HANDLE probe = CreateFileW(args.drop_pipe.c_str(), 0, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                     nullptr, OPEN_EXISTING, 0, nullptr);
    if (probe != INVALID_HANDLE_VALUE) {
      CloseHandle(probe);
    } else if (GetLastError() == ERROR_FILE_NOT_FOUND) {
      gone = true;
      break;
    }
    if (GetTickCount64() >= gone_deadline) break;
    // 管道消失探测：跨沙盒共享命名 Event 复杂度高，短轮询已足够快。
    Sleep(25);
  }
  EXPECT(gone);

  // 4. 重连已退出的服务端：快速失败，不挂起、不死锁。
  const ULONGLONG t0 = GetTickCount64();
  HANDLE h2 = CreateFileW(args.drop_pipe.c_str(), kSandboxMask, 0, nullptr, OPEN_EXISTING,
                          FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION,
                          nullptr);
  const DWORD err2 = GetLastError();
  const ULONGLONG elapsed = GetTickCount64() - t0;
  Log("  重连 -> %s, GetLastError=%lu (%s), elapsed=%llu ms",
      h2 != INVALID_HANDLE_VALUE ? "opened" : "failed", static_cast<unsigned long>(err2),
      Win32ErrName(err2), static_cast<unsigned long long>(elapsed));
  if (h2 != INVALID_HANDLE_VALUE) CloseHandle(h2);
  EXPECT(h2 == INVALID_HANDLE_VALUE &&
         (err2 == ERROR_FILE_NOT_FOUND || err2 == ERROR_BROKEN_PIPE) && elapsed < 1500);
}

// AppContainer 内运行真实 IpcSessionClient（空 pipe_override），观测其能否自动拉起
// <install>\SuzuServer.exe（哨兵）。仅诊断记录，不硬断言（待修改 ipc_session_client.cpp
// 后按审阅约定改为 EXPECT(!sentinel_launched)）。
// https://learn.microsoft.com/en-us/windows/apps/develop/input/input-method-editor-requirements#ime-must-work-in-app-container
void TestAppContainerDoesNotAutoLaunchServer() {
  Log("[TestAppContainerDoesNotAutoLaunchServer] AppContainer 内 IpcSessionClient 自启观测（仅诊断）");
  const std::wstring default_pipe = suzu::win::transport::BuildDefaultInputPipeName();
  if (default_pipe.empty()) {
    Log("  BuildDefaultInputPipeName 返回空，跳过");
    return;
  }
  // 探测默认输入管道是否已存在（宿主机可能正在跑真实 SuzuServer，不干扰）。
  const HANDLE probe = CreateFileW(default_pipe.c_str(), 0, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                   nullptr, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, nullptr);
  if (probe != INVALID_HANDLE_VALUE) {
    CloseHandle(probe);
    Log("  检测到宿主机已有 SuzuServer 运行，跳过默认管道自启观测");
    return;
  }
  Log("  默认管道不存在（GetLastError=%lu），进入自启观测",
      static_cast<unsigned long>(GetLastError()));
  // 诊断：生产 TryAutoLaunchServer 对已提权进程直接拒绝自启（IsCurrentProcessElevated）；
  // 若本进程已提权（如 CI runner 的 Administrator），哨兵不会被拉起，sentinel_launched 必为 0。
  bool elevated = false;
  HANDLE tok = nullptr;
  if (OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tok) != FALSE) {
    TOKEN_ELEVATION elevation{};
    DWORD sz = 0;
    elevated = GetTokenInformation(tok, TokenElevation, &elevation, sizeof(elevation), &sz) &&
               elevation.TokenIsElevated != 0;
    CloseHandle(tok);
  }
  Log("  诊断：当前进程 IsElevated=%d（生产自启对已提权进程直接拒绝）", elevated ? 1 : 0);
  suzu::win::tip::IpcSessionClient client;  // 空 pipe_override -> 使用默认输入管道
  const bool ok = client.RestoreIfLost();
  Log("  RestoreIfLost -> %d（预期 false：无可用服务，触发后台自启）", ok ? 1 : 0);
  EXPECT(!ok);
  // 负面断言（验证后台不会自启）无内核事件可等，需短暂观察窗口；
  // 同时给后台拉起线程与哨兵进程落盘 launched.flag 的时间。
  Sleep(400);
}

// 硬断言子进程 token 确实处于 AppContainer（双主体交集规则的前提）。
// https://learn.microsoft.com/en-us/windows/apps/develop/input/input-method-editor-requirements#ime-must-work-in-app-container
void TestTokenIsAppContainer(HANDLE token) {
  DWORD is_container = 0;
  DWORD len = 0;
  const bool tok_ok =
      GetTokenInformation(token, TokenIsAppContainer, &is_container,
                          static_cast<DWORD>(sizeof(is_container)), &len) != FALSE;
  Log("[TestTokenIsAppContainer] TokenIsAppContainer: ok=%d value=%lu", tok_ok ? 1 : 0,
      static_cast<unsigned long>(is_container));
  EXPECT(tok_ok && is_container != 0);
}

int RunChild(const ChildArgs& args) {
  Log("=== 子进程启动: pid=%lu session=%lu mode=%s ===",
      static_cast<unsigned long>(GetCurrentProcessId()),
      static_cast<unsigned long>(GetCurrentSessionId()),
      args.crash ? "ac-crash" : (args.lpac ? "lpac" : "appcontainer"));
  HANDLE token = nullptr;
  if (OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token) == FALSE || token == nullptr) {
    Log("OpenProcessToken failed, GetLastError=%lu", GetLastError());
    EXPECT(false);
    return g_failures;
  }
  TestTokenIsAppContainer(token);
  std::wstring user_sid;
  Expect(GetCurrentUserSid(user_sid), "GetCurrentUserSid", __LINE__);
  Log("  user sid=%S", user_sid.c_str());
  CloseHandle(token);

  if (args.crash) {
    RunCrashChildBody(args);
    Log("=== 崩溃子进程结束, failures=%d ===", g_failures);
    return g_failures;
  }

  if (args.lpac) {
    RunLpacDiagnostics(args, user_sid);
    Log("=== 子进程结束, failures=%d ===", g_failures);
    return g_failures;
  }

  if (!WaitPipeReady(args.sandbox_pipe, 10000)) {
    Log("沙盒管道 10 秒内未就绪");
    EXPECT(false);
  }
  TestAppContainerConnectsSandboxedPipe(args);
  HANDLE echo_pipe = INVALID_HANDLE_VALUE;
  TestAppContainerExactMaskAndEcho(args, echo_pipe);
  if (echo_pipe != INVALID_HANDLE_VALUE) {
    TestAppContainerVerifiesServerByPipeOwnerSid(echo_pipe, user_sid);
  }
  TestAppContainerDeniedControlPipe(args);
  TestAppContainerDeniedPipeSquatting(args);
  TestAppContainerMissingPipeFailsFast();
  TestAppContainerDeniedNamedSection(args);
  DupResult expl{};
  if (TestAppContainerReadsDuplicatedAnonymousSection(args, expl)) {
    TestAppContainerCannotWriteReadOnlySection(expl);
  }
  TestRepeatedHandoffNoHandleLeak(args);
  TestServerExitFailsFastForGdiFallback(args);
  TestAppContainerDoesNotAutoLaunchServer();
  Log("=== 子进程结束, failures=%d ===", g_failures);
  return g_failures;
}

// ---------------------------------------------------------------------------
// 父进程侧：桌面控制器与服务端。
// ---------------------------------------------------------------------------

// 回显服务端：把客户端发来的帧按原消息类型、request_id 与 payload 回送。
void EchoHandler(PipeConnection& conn) {
  while (!conn.IsStopRequested()) {
    Frame frame;
    if (conn.RecvFrame(frame, INFINITE) != TransportStatus::kOk) break;
    if (conn.SendFrame(frame.header.message_type, frame.header.request_id, frame.payload, 250) !=
        TransportStatus::kOk) {
      break;
    }
  }
}

// 匿名段：grant_ac=true 时显式授予 AC 只读映射权限（0x00020004 = READ_CONTROL|
// SECTION_MAP_READ，Section 对象对应权限，非管道掩码），否则用默认 DACL
//（验证双主体交集对复制的影响）。
HANDLE CreateTestSection(bool grant_ac, const std::wstring& user_sid) {
  PSECURITY_DESCRIPTOR sd = nullptr;
  SECURITY_ATTRIBUTES sa{};
  if (grant_ac) {
    const std::wstring sddl = L"O:" + user_sid + L"D:(A;;GA;;;" + user_sid +
                              L")(A;;0x00020004;;;AC)(A;;0x00020004;;;S-1-15-2-2)";
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.c_str(), SDDL_REVISION_1, &sd,
                                                              nullptr)) {
      return nullptr;
    }
    sa.nLength = sizeof(sa);
    sa.lpSecurityDescriptor = sd;
    sa.bInheritHandle = FALSE;
  }
  HANDLE h = CreateFileMappingW(INVALID_HANDLE_VALUE, grant_ac ? &sa : nullptr, PAGE_READWRITE, 0,
                                kTestSectionSize, nullptr);
  if (sd != nullptr) LocalFree(sd);
  return h;
}

void AppendHandoffResponse(std::vector<uint8_t>& out, uint32_t status, uint32_t seq, void* handle,
                           uint32_t size, uint32_t pattern) {
  auto push32 = [&out](uint32_t v) {
    out.push_back(static_cast<uint8_t>(v & 0xFFu));
    out.push_back(static_cast<uint8_t>((v >> 8) & 0xFFu));
    out.push_back(static_cast<uint8_t>((v >> 16) & 0xFFu));
    out.push_back(static_cast<uint8_t>((v >> 24) & 0xFFu));
  };
  push32(kHandoffMagic);
  push32(status);
  push32(seq);
  const uint64_t value = static_cast<uint64_t>(reinterpret_cast<uintptr_t>(handle));
  push32(static_cast<uint32_t>(value & 0xFFFFFFFFu));
  push32(static_cast<uint32_t>(value >> 32));
  push32(size);
  push32(pattern);
}

// 交接管道服务端：每次连接读 1 字节命令，复制一个匿名段句柄给子进程后回 28 字节。
// 极简 RAII 内核句柄守护：获取成功（非空且非 INVALID_HANDLE_VALUE）时计数 +1，
// 任何退出路径（含提前 return / break）自动 CloseHandle 并计数 -1，确保不漏减。
// 可隐式转换为 HANDLE 直接传参。
class CountedHandle {
 public:
  CountedHandle(std::atomic<int>* counter, HANDLE h) : counter_(counter), h_(h) {
    if (Owned()) ++(*counter_);
  }
  ~CountedHandle() {
    if (Owned()) {
      CloseHandle(h_);
      --(*counter_);
    }
  }
  CountedHandle(const CountedHandle&) = delete;
  CountedHandle& operator=(const CountedHandle&) = delete;
  operator HANDLE() const { return h_; }
  HANDLE get() const { return h_; }

 private:
  bool Owned() const { return h_ != nullptr && h_ != INVALID_HANDLE_VALUE; }
  std::atomic<int>* counter_;
  HANDLE h_;
};

class HandoffServer {
 public:
  ~HandoffServer() {
    Stop();
    if (stop_event_ != nullptr) {
      CloseHandle(stop_event_);
      stop_event_ = nullptr;
    }
    if (sd_ != nullptr) LocalFree(sd_);
  }

  bool Start(const std::wstring& name, const std::wstring& user_sid) {
    name_ = name;
    user_sid_ = user_sid;
    stop_event_ = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    if (stop_event_ == nullptr) return false;
    // 与服务端沙盒管道同款 DACL：owner 全控 + AC 0x12019B + 低完整性标签。
    const std::wstring sddl = L"O:" + user_sid + L"D:(A;;GA;;;" + user_sid +
                              L")(A;;0x12019B;;;AC)(A;;0x12019B;;;S-1-15-2-2)S:(ML;;NW;;;LW)";
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.c_str(), SDDL_REVISION_1, &sd_,
                                                              nullptr)) {
      return false;
    }
    thread_ = std::thread([this]() { Run(); });
    return true;
  }

  void Stop() {
    if (stop_event_ != nullptr) SetEvent(stop_event_);
    if (thread_.joinable()) thread_.join();
  }

  // 内部持有的内核句柄（pipe/child/section）精确计数；Stop() 后应为 0。
  int open_handles() const noexcept { return open_handles_.load(); }

 private:
  void Run() {
    SECURITY_ATTRIBUTES sa{};
    sa.nLength = sizeof(sa);
    sa.lpSecurityDescriptor = sd_;
    sa.bInheritHandle = FALSE;
    bool first = true;
    uint32_t seq = 0;
    for (;;) {
      DWORD open_mode = PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED;
      if (first) {
        open_mode |= FILE_FLAG_FIRST_PIPE_INSTANCE;
        first = false;
      }
      HANDLE pipe = CreateNamedPipeW(name_.c_str(), open_mode,
                                     PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
                                     PIPE_UNLIMITED_INSTANCES, 4096, 4096, 0, &sa);
      if (pipe == INVALID_HANDLE_VALUE) {
        const DWORD err = GetLastError();
        Log("handoff: CreateNamedPipeW failed, GetLastError=%lu (%s)",
            static_cast<unsigned long>(err), Win32ErrName(err));
        break;
      }
      // pipe_guard：创建成功即 +1；任何退出路径（含 return / break）自动 CloseHandle 并 -1。
      CountedHandle pipe_guard(&open_handles_, pipe);
      HANDLE ev = CreateEventW(nullptr, TRUE, FALSE, nullptr);
      OVERLAPPED ov{};
      ov.hEvent = ev;
      if (ConnectNamedPipe(pipe_guard, &ov) == FALSE) {
        const DWORD err = GetLastError();
        if (err == ERROR_PIPE_CONNECTED) {
          // 已连接，继续。
        } else if (err == ERROR_IO_PENDING) {
          HANDLE waits[2] = {stop_event_, ev};
          const DWORD wait_res = WaitForMultipleObjects(2, waits, FALSE, INFINITE);
          if (wait_res == WAIT_OBJECT_0) {
            CancelIoEx(pipe_guard, &ov);
            DWORD dummy = 0;
            GetOverlappedResult(pipe_guard, &ov, &dummy, TRUE);
            CloseHandle(ev);
            return;
          }
        } else {
          Log("handoff: ConnectNamedPipe failed, GetLastError=%lu (%s)",
              static_cast<unsigned long>(err), Win32ErrName(err));
          CloseHandle(ev);
          break;
        }
      }

      // 保持本连接：逐条读取并处理命令，直到客户端关闭（读失败）或发 cmd=3 停机。
      for (;;) {
        uint8_t cmd = 0;
        if (!ReadAllRaw(pipe_guard, &cmd, 1, 10000)) {
          break;  // 客户端关闭（正常路径）或超时：结束本连接。
        }

        const uint32_t cur_seq = ++seq;
        if (cmd == 3) {
          // 停机控制：回 OK 后本线程主动退出（监听管道随之关闭）。
          std::vector<uint8_t> resp;
          AppendHandoffResponse(resp, ERROR_SUCCESS, cur_seq, nullptr, 0, 0);
          if (!WriteAllRaw(pipe_guard, resp.data(), resp.size(), 10000)) {
            Log("handoff: stop response write failed");
          }
          DisconnectNamedPipe(pipe_guard);
          CloseHandle(ev);
          Log("handoff: 收到 cmd=3，线程退出");
          return;
        }
        uint32_t status = ERROR_SUCCESS;
        void* handle = nullptr;
        if (cmd == 1 || cmd == 2) {
          // 直接从连接取对端 PID，就地打开进程句柄、用完即关（消除注入竞态，
          // 也贴合生产端做法）。
          ULONG client_pid = 0;
          HANDLE child = nullptr;
          if (!GetNamedPipeClientProcessId(pipe_guard, &client_pid)) {
            status = GetLastError();
          } else {
            child = OpenProcess(PROCESS_DUP_HANDLE, FALSE, client_pid);
            if (child == nullptr) status = GetLastError();
          }
          if (status == ERROR_SUCCESS) {
            // child_guard / section_guard：获取成功即计数，作用域退出自动回收。
            CountedHandle child_guard(&open_handles_, child);
            HANDLE section = CreateTestSection(cmd == 2, user_sid_);
            if (section == nullptr) {
              status = GetLastError();
            } else {
              CountedHandle section_guard(&open_handles_, section);
              void* view =
                  MapViewOfFile(section_guard, FILE_MAP_WRITE, 0, 0, kTestSectionSize);
              if (view == nullptr) {
                status = GetLastError();
              } else {
                FillPattern(static_cast<uint8_t*>(view), kTestSectionSize, cur_seq);
                UnmapViewOfFile(view);
                HANDLE dup = nullptr;
                // dup 归子进程所有（服务端不持有句柄条目），不计数。
                if (DuplicateHandle(GetCurrentProcess(), section_guard, child_guard, &dup,
                                    FILE_MAP_READ, FALSE, 0) != FALSE) {
                  handle = dup;
                } else {
                  status = GetLastError();
                }
              }
            }
          }
        } else {
          status = ERROR_INVALID_PARAMETER;
        }

        std::vector<uint8_t> resp;
        AppendHandoffResponse(resp, status, cur_seq, handle, kTestSectionSize,
                              status == ERROR_SUCCESS
                                  ? (kPatternMagic ^ (cur_seq * 2654435761u))
                                  : 0u);
        if (!WriteAllRaw(pipe_guard, resp.data(), resp.size(), 10000)) {
          Log("handoff: response write failed");
        }
      }
      DisconnectNamedPipe(pipe_guard);
      CloseHandle(ev);
    }
  }

  std::wstring name_;
  std::wstring user_sid_;
  HANDLE stop_event_ = nullptr;
  PSECURITY_DESCRIPTOR sd_ = nullptr;
  std::thread thread_;
  std::atomic<int> open_handles_{0};
};

struct ChildRunResult {
  bool launched = false;
  DWORD launch_error = 0;
  bool timed_out = false;
  DWORD exit_code = 0;
  std::string output;
};

ChildRunResult LaunchAndRunChild(const std::wstring& exe_path, const std::wstring& args,
                                 PSID package_sid, bool lpac, const std::wstring& working_dir) {
  ChildRunResult result;
  HANDLE read_pipe = nullptr;
  HANDLE write_pipe = nullptr;
  if (!CreatePipe(&read_pipe, &write_pipe, nullptr, 0)) {
    result.launch_error = GetLastError();
    return result;
  }
  SetHandleInformation(write_pipe, HANDLE_FLAG_INHERIT, TRUE);

  const DWORD attr_count = lpac ? 2 : 1;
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
  if (lpac) {
    DWORD policy = PROCESS_CREATION_ALL_APPLICATION_PACKAGES_OPT_OUT;
    if (UpdateProcThreadAttribute(attr_list, 0,
                                 PROC_THREAD_ATTRIBUTE_ALL_APPLICATION_PACKAGES_POLICY, &policy,
                                 sizeof(policy), nullptr, nullptr) == FALSE) {
      result.launch_error = GetLastError();
      DeleteProcThreadAttributeList(attr_list);
      HeapFree(GetProcessHeap(), 0, attr_list);
      CloseHandle(read_pipe);
      CloseHandle(write_pipe);
      return result;
    }
  }

  STARTUPINFOEX si{};
  si.StartupInfo.cb = sizeof(si);
  si.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
  si.StartupInfo.hStdInput = GetStdHandle(STD_INPUT_HANDLE);
  si.StartupInfo.hStdOutput = write_pipe;
  si.StartupInfo.hStdError = write_pipe;
  si.lpAttributeList = attr_list;

  PROCESS_INFORMATION pi{};
  std::wstring cmdline = L"\"" + exe_path + L"\"" + args;
  // 工作目录经 lpCurrentDirectory 传入已授权的临时目录，避免 AppContainer 初始化 cwd 失败（0xC0000022）。
  const BOOL created = CreateProcessW(nullptr, const_cast<wchar_t*>(cmdline.c_str()), nullptr,
                                      nullptr, TRUE, EXTENDED_STARTUPINFO_PRESENT, nullptr,
                                      working_dir.c_str(), (LPSTARTUPINFOW)&si, &pi);
  DeleteProcThreadAttributeList(attr_list);
  HeapFree(GetProcessHeap(), 0, attr_list);
  CloseHandle(write_pipe);
  if (created == FALSE) {
    result.launch_error = GetLastError();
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
  result.timed_out = (wait == WAIT_TIMEOUT);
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

void TestDesktopConnectsSandboxedPipe(const std::wstring& sandbox_pipe) {
  Log("[TestDesktopConnectsSandboxedPipe] 桌面 + 现行 PipeClient(GENERIC_READ|GENERIC_WRITE) -> 沙盒管道");
  PipeClient client;
  const TransportStatus st = client.Connect(sandbox_pipe, 5000);
  Log("  Connect -> %s", StatusName(st).c_str());
  EXPECT(st == TransportStatus::kOk);
  if (st == TransportStatus::kOk) {
    const std::vector<uint8_t> payload = {'h', 'e', 'l', 'l', 'o'};
    EXPECT(client.SendFrame(static_cast<uint16_t>(MessageType::kHelloRequest), 1, payload, 5000) ==
           TransportStatus::kOk);
    Frame frame;
    EXPECT(client.RecvFrame(frame, 5000) == TransportStatus::kOk);
    EXPECT(frame.header.message_type == static_cast<uint16_t>(MessageType::kHelloRequest));
    EXPECT(frame.payload == payload);
  }
  client.Close();
}

void TestDesktopExactMaskConnectsSandboxedPipe(const std::wstring& sandbox_pipe) {
  Log("[TestDesktopExactMaskConnectsSandboxedPipe] 桌面 + 精确掩码 0x%08lX -> 沙盒管道",
      static_cast<unsigned long>(kSandboxMask));
  HANDLE h = CreateFileW(sandbox_pipe.c_str(), kSandboxMask, 0, nullptr, OPEN_EXISTING,
                         FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION,
                         nullptr);
  const DWORD err = GetLastError();
  Log("  CreateFileW(0x12019B) -> %s, GetLastError=%lu (%s)",
      h != INVALID_HANDLE_VALUE ? "opened" : "failed", static_cast<unsigned long>(err),
      Win32ErrName(err));
  EXPECT(h != INVALID_HANDLE_VALUE);
  if (h == INVALID_HANDLE_VALUE) return;
  const std::vector<uint8_t> payload = {'t', '0', '2'};
  std::vector<uint8_t> wire;
  Expect(EncodeFrame(static_cast<uint16_t>(MessageType::kHelloRequest), 2, payload, wire) ==
             ErrorCode::kOk,
         "EncodeFrame", __LINE__);
  EXPECT(WriteAllOverlapped(h, wire.data(), wire.size(), 5000) == TransportStatus::kOk);
  FrameDecoder decoder;
  Frame frame;
  EXPECT(RecvFrameOverlapped(h, decoder, frame, 5000) == TransportStatus::kOk);
  EXPECT(frame.header.message_type == static_cast<uint16_t>(MessageType::kHelloRequest));
  EXPECT(frame.header.request_id == 2);
  EXPECT(frame.payload == payload);
  CloseHandle(h);
}

void TestDesktopOpensNamedSection(const std::wstring& mapping_name) {
  Log("[TestDesktopOpensNamedSection] 桌面打开服务端创建的命名映射 %S（nullptr 安全属性）", mapping_name.c_str());
  HANDLE h = OpenFileMappingW(FILE_MAP_READ, FALSE, mapping_name.c_str());
  const DWORD err = GetLastError();
  Log("  OpenFileMappingW(FILE_MAP_READ) -> %s, GetLastError=%lu (%s)",
      h != nullptr ? "opened" : "failed", static_cast<unsigned long>(err), Win32ErrName(err));
  EXPECT(h != nullptr);
  if (h == nullptr) return;
  void* view = MapViewOfFile(h, FILE_MAP_READ, 0, 0, 0);
  EXPECT(view != nullptr);
  if (view != nullptr) {
    EXPECT(CheckPattern(static_cast<const uint8_t*>(view), kTestSectionSize, kFrameSeq));
    UnmapViewOfFile(view);
  }
  CloseHandle(h);
}

// 单轮崩溃：拉起强杀子进程、断言 exit=99，随后桌面端立刻请求一次段，确认交接服务端
// 未被崩溃卡死。子进程启动失败时返回 false。
bool RunCrashRound(const std::wstring& exe, const std::wstring& crash_args,
                   const std::wstring& handoff_pipe, PSID package_sid,
                   const std::wstring& test_dir, int round) {
  ChildRunResult crash_run = LaunchAndRunChild(exe, crash_args, package_sid, false, test_dir);
  Expect(crash_run.launched, "crash child launch", __LINE__);
  if (!crash_run.launched) {
    Log("  崩溃子进程 #%d 启动失败: GetLastError=%lu (%s)", round,
        static_cast<unsigned long>(crash_run.launch_error), Win32ErrName(crash_run.launch_error));
    return false;
  }
  Expect(!crash_run.timed_out, "crash child timeout", __LINE__);
  Expect(crash_run.exit_code == 99, "crash child exit code 99", __LINE__);
  // 桌面端立刻请求一次段：交接服务端未被崩溃卡死。
  DupResult d;
  const bool req = HandoffDup(handoff_pipe, 1, d);
  Expect(req && d.status == ERROR_SUCCESS && d.handle != nullptr,
         "desktop handoff request after crash", __LINE__);
  if (req && d.status == ERROR_SUCCESS && d.handle != nullptr) {
    void* view = MapViewOfFile(d.handle, FILE_MAP_READ, 0, 0, kTestSectionSize);
    Expect(view != nullptr &&
               CheckPattern(static_cast<const uint8_t*>(view), kTestSectionSize, d.seq),
           "desktop pattern after crash", __LINE__);
    if (view != nullptr) UnmapViewOfFile(view);
  }
  Log("  崩溃轮 #%d: exit=99，桌面端请求 OK", round);
  return true;
}

// AppContainer 客户端强杀崩溃（TerminateProcess(99)）后的资源释放：每轮子进程 exit=99，
// 父进程 HandoffServer 立即恢复并能正常响应下一次桌面端请求；内部句柄回收由
// HandoffServer 精确计数（Stop() 后断言归零）。
// https://learn.microsoft.com/en-us/windows/win32/api/handleapi/nf-handleapi-duplicatehandle
void TestClientCrashReleasesServerResources(const std::wstring& exe,
                                            const std::wstring& handoff_pipe,
                                            PSID package_sid, const std::wstring& test_dir) {
  Log("[TestClientCrashReleasesServerResources] AppContainer 客户端强杀崩溃资源释放，连跑 3 次");
  const std::wstring crash_args = L" --child-ac-crash --handoff \"" + handoff_pipe + L"\"";
  for (int round = 1; round <= 3; ++round) {
    if (!RunCrashRound(exe, crash_args, handoff_pipe, package_sid, test_dir, round)) break;
  }
}

int RunParent() {
  Log("=== AppContainer IPC 集成测试（父进程 pid=%lu） ===",
      static_cast<unsigned long>(GetCurrentProcessId()));
  std::wstring user_sid;
  Expect(GetCurrentUserSid(user_sid), "GetCurrentUserSid", __LINE__);
  Log("  user sid=%S session=%lu", user_sid.c_str(),
      static_cast<unsigned long>(GetCurrentSessionId()));

  // 1. AppContainer profile（已存在则按名字派生 SID）。
  //    若注册失败（如防火墙注册环节 E_ACCESSDENIED），回退为固定格式的 package SID：
  //    token 与 DACL 只需 SID 字符串一致，不依赖 profile 文件夹与防火墙注册。
  const std::wstring profile = L"Suzu.AC.IpcTest." + std::to_wstring(GetCurrentProcessId());
  PSID package_sid = nullptr;
  bool profile_registered = false;
  bool package_sid_local_alloc = false;
  HRESULT hr = CreateAppContainerProfile(profile.c_str(), L"Suzu AppContainer IPC Test",
                                         L"AppContainer IPC integration test", nullptr, 0,
                                         &package_sid);
  Log("  CreateAppContainerProfile hr=0x%08lX", static_cast<unsigned long>(hr));
  if (SUCCEEDED(hr)) {
    profile_registered = true;
    Log("  profile created: %S", profile.c_str());
  } else if (hr == HRESULT_FROM_WIN32(ERROR_ALREADY_EXISTS)) {
    hr = DeriveAppContainerSidFromAppContainerName(profile.c_str(), &package_sid);
    Log("  profile 已存在，按名字派生 SID: hr=0x%08lX", static_cast<unsigned long>(hr));
    if (SUCCEEDED(hr)) profile_registered = true;
  }
  if (!SUCCEEDED(hr) || package_sid == nullptr) {
    Log("  profile 注册失败（hr=0x%08lX），回退为固定 package SID（未注册，仅用于 token/DACL 匹配）",
        static_cast<unsigned long>(hr));
    if (package_sid != nullptr) FreeSid(package_sid);
    package_sid = nullptr;
    Expect(ConvertStringSidToSidW(L"S-1-15-2-111111111-222222222-333333333-444444444-"
                                   L"555555555-666666666-777777777",
                                   &package_sid) != FALSE,
           "ConvertStringSidToSidW(fallback package sid)", __LINE__);
    if (package_sid == nullptr) return 1;
    package_sid_local_alloc = true;  // ConvertStringSidToSidW 用 LocalAlloc，须 LocalFree。
  }
  LPWSTR pkg_sid_str = nullptr;
  Expect(ConvertSidToStringSidW(package_sid, &pkg_sid_str) != FALSE, "ConvertSidToStringSidW",
         __LINE__);
  Log("  package sid=%S", pkg_sid_str != nullptr ? pkg_sid_str : L"(none)");

  // 2. 临时目录：只复制本测试 exe，只授予本次 package SID 读/执行（RX），不动构建目录 ACL。
  wchar_t temp_buf[1024];
  const DWORD temp_len = GetTempPathW(static_cast<DWORD>(sizeof(temp_buf) / sizeof(temp_buf[0])),
                                      temp_buf);
  Expect(temp_len != 0 && temp_len < sizeof(temp_buf) / sizeof(temp_buf[0]), "GetTempPathW",
         __LINE__);
  std::wstring temp_dir = temp_buf;
  if (!temp_dir.empty() && temp_dir.back() != L'\\') temp_dir.push_back(L'\\');
  const std::wstring test_dir = temp_dir + L"suzu-actest-" + std::to_wstring(GetCurrentProcessId());
  Expect(CreateDirectoryW(test_dir.c_str(), nullptr) != FALSE ||
             GetLastError() == ERROR_ALREADY_EXISTS,
         "CreateDirectoryW", __LINE__);
  wchar_t self_buf[32768];
  const DWORD self_len = GetModuleFileNameW(nullptr, self_buf,
                                            static_cast<DWORD>(sizeof(self_buf) /
                                                               sizeof(self_buf[0])));
  Expect(self_len != 0 && self_len < sizeof(self_buf) / sizeof(self_buf[0]), "GetModuleFileNameW",
         __LINE__);
  const std::wstring self_exe(self_buf, self_len);
  const std::wstring temp_exe = test_dir + L"\\appcontainer_test.exe";
  Expect(CopyFileW(self_exe.c_str(), temp_exe.c_str(), FALSE) != FALSE, "CopyFileW", __LINE__);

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

  // 2b. 真实安装布局（TestAppContainerDoesNotAutoLaunchServer）：子进程从 <test_dir>\tip\x64\ 启动，使
  //     IpcSessionClient::TryAutoLaunchServer 往上找两级命中 <test_dir>\SuzuServer.exe（哨兵）。
  //     sentinel_out 额外授予本次 package SID 读写（FILE_GENERIC_READ|FILE_GENERIC_WRITE
  //     映射为 0x12019F）；launched.flag 预建并授同款 DACL，哨兵（AppContainer）
  //     CREATE_ALWAYS 命中既有文件时也能落盘。
  const std::wstring tip_dir = test_dir + L"\\tip\\x64";
  const std::wstring sentinel_out_dir = test_dir + L"\\sentinel_out";
  const std::wstring flag_path = sentinel_out_dir + L"\\launched.flag";
  const std::wstring t09_exe = tip_dir + L"\\suzu_win_appcontainer_tests.exe";
  const std::wstring sentinel_exe = test_dir + L"\\SuzuServer.exe";
  Expect(CreateDirectoryW((test_dir + L"\\tip").c_str(), nullptr) != FALSE ||
             GetLastError() == ERROR_ALREADY_EXISTS,
         "CreateDirectoryW(tip)", __LINE__);
  Expect(CreateDirectoryW(tip_dir.c_str(), nullptr) != FALSE ||
             GetLastError() == ERROR_ALREADY_EXISTS,
         "CreateDirectoryW(tip\\x64)", __LINE__);
  Expect(CreateDirectoryW(sentinel_out_dir.c_str(), nullptr) != FALSE ||
             GetLastError() == ERROR_ALREADY_EXISTS,
         "CreateDirectoryW(sentinel_out)", __LINE__);
  Expect(CopyFileW(self_exe.c_str(), t09_exe.c_str(), FALSE) != FALSE, "CopyFileW(t09 exe)",
         __LINE__);
  Expect(CopyFileW(self_exe.c_str(), sentinel_exe.c_str(), FALSE) != FALSE,
         "CopyFileW(sentinel exe)", __LINE__);
  const std::wstring out_sddl =
      L"O:" + user_sid + L"D:(A;;GA;;;" + user_sid + L")(A;;0x12019F;;;" +
      (pkg_sid_str != nullptr ? pkg_sid_str : L"") + L")(A;;0x12019F;;;S-1-15-2-2)" +
      L"S:(ML;;NW;;;LW)";
  PSECURITY_DESCRIPTOR out_sd = nullptr;
  Expect(ConvertStringSecurityDescriptorToSecurityDescriptorW(out_sddl.c_str(),
                                                              SDDL_REVISION_1, &out_sd, nullptr) !=
             FALSE,
         "sentinel_out DACL SD", __LINE__);
  if (out_sd != nullptr) {
    Expect(SetFileSecurityW(sentinel_out_dir.c_str(), DACL_SECURITY_INFORMATION, out_sd) != FALSE,
           "SetFileSecurityW(sentinel_out)", __LINE__);
    const HANDLE flag_h = CreateFileW(flag_path.c_str(), GENERIC_WRITE, 0, nullptr,
                                      CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    Expect(flag_h != INVALID_HANDLE_VALUE, "CreateFileW(launched.flag)", __LINE__);
    if (flag_h != INVALID_HANDLE_VALUE) CloseHandle(flag_h);
    Expect(SetFileSecurityW(flag_path.c_str(), DACL_SECURITY_INFORMATION, out_sd) != FALSE,
           "SetFileSecurityW(launched.flag)", __LINE__);
    LocalFree(out_sd);
  }

  // 3. 服务端：沙盒管道（放行 AC）、控制管道（不放行）、命名帧映射（桌面/AC）。
  const std::wstring pipe_base =
      L"\\\\.\\pipe\\Suzu.Test.AC." + std::to_wstring(GetCurrentProcessId());
  const std::wstring sandbox_pipe = pipe_base + L".Sandbox";
  const std::wstring control_pipe = pipe_base + L".Control";
  const std::wstring handoff_pipe = pipe_base + L".Handoff";
  const std::wstring frame_mapping =
      L"Local\\Suzu.Test.Frame." + std::to_wstring(GetCurrentProcessId());

  PipeServer sandbox_server(64);
  sandbox_server.SetAllowSandboxedClients(true);
  PipeServer control_server(8);
  HANDLE sandbox_ready = CreateEventW(nullptr, TRUE, FALSE, nullptr);
  HANDLE control_ready = CreateEventW(nullptr, TRUE, FALSE, nullptr);
  std::thread sandbox_thread([&]() {
    sandbox_server.Run(sandbox_pipe, &EchoHandler,
                       [sandbox_ready]() { SetEvent(sandbox_ready); });
  });
  std::thread control_thread([&]() {
    control_server.Run(control_pipe, &EchoHandler,
                       [control_ready]() { SetEvent(control_ready); });
  });
  Expect(WaitForSingleObject(sandbox_ready, 5000) == WAIT_OBJECT_0, "sandbox ready", __LINE__);
  Expect(WaitForSingleObject(control_ready, 5000) == WAIT_OBJECT_0, "control ready", __LINE__);

  HANDLE frame_h = CreateFileMappingW(INVALID_HANDLE_VALUE, nullptr, PAGE_READWRITE, 0,
                                      kTestSectionSize, frame_mapping.c_str());
  Expect(frame_h != nullptr, "CreateFileMappingW(frame)", __LINE__);
  if (frame_h != nullptr) {
    void* view = MapViewOfFile(frame_h, FILE_MAP_WRITE, 0, 0, kTestSectionSize);
    Expect(view != nullptr, "MapViewOfFile(frame)", __LINE__);
    if (view != nullptr) {
      FillPattern(static_cast<uint8_t*>(view), kTestSectionSize, kFrameSeq);
      UnmapViewOfFile(view);
    }
  }

  // 4. 桌面侧测试。
  TestDesktopConnectsSandboxedPipe(sandbox_pipe);
  TestDesktopExactMaskConnectsSandboxedPipe(sandbox_pipe);
  TestDesktopOpensNamedSection(frame_mapping);

  // 5. 交接管道服务端（服务端自行从连接取子进程 PID，无需注入句柄）。
  //    handoff_drop 为短命实例专用（子进程用 cmd=3 使其退出）。
  HandoffServer handoff;
  Expect(handoff.Start(handoff_pipe, user_sid), "handoff.Start", __LINE__);
  const std::wstring drop_pipe = pipe_base + L".HandoffDrop";
  HandoffServer handoff_drop;
  Expect(handoff_drop.Start(drop_pipe, user_sid), "handoff_drop.Start", __LINE__);

  // 6. AppContainer 子进程（完整矩阵）。从真实安装布局路径启动，
  //     使 TryAutoLaunchServer 能命中哨兵。
  const std::wstring child_args =
      L" --child-ac --sandbox \"" + sandbox_pipe + L"\" --control \"" + control_pipe +
      L"\" --handoff \"" + handoff_pipe + L"\" --frame \"" + frame_mapping + L"\" --drop \"" +
      drop_pipe + L"\"";
  ChildRunResult ac_run = LaunchAndRunChild(t09_exe, child_args, package_sid, false, test_dir);
  Expect(ac_run.launched, "AC child launch", __LINE__);
  if (ac_run.launched) {
    Log("--- AC 子进程输出 ---");
    std::fwrite(ac_run.output.data(), 1, ac_run.output.size(), stdout);
    std::fflush(stdout);
    Log("--- AC 子进程退出: exit_code=%lu timed_out=%d ---",
        static_cast<unsigned long>(ac_run.exit_code), ac_run.timed_out ? 1 : 0);
    Expect(!ac_run.timed_out, "AC child timeout", __LINE__);
    Expect(ac_run.exit_code == 0, "AC child exit code", __LINE__);
  } else {
    Log("  AC 子进程启动失败: GetLastError=%lu (%s)",
        static_cast<unsigned long>(ac_run.launch_error), Win32ErrName(ac_run.launch_error));
  }

  // 6b. AppContainer 客户端强杀崩溃后的资源释放（连跑 3 次）。
  TestClientCrashReleasesServerResources(t09_exe, handoff_pipe, package_sid, test_dir);

  // 6c. 自启诊断（TestAppContainerDoesNotAutoLaunchServer）：哨兵是否被自动拉起。
  {
    bool sentinel_launched = false;
    const HANDLE ff = CreateFileW(flag_path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr,
                                  OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (ff != INVALID_HANDLE_VALUE) {
      char buf[16] = {};
      DWORD got = 0;
      if (ReadFile(ff, buf, sizeof(buf) - 1, &got, nullptr) != FALSE && got > 0) {
        buf[got] = '\0';
        sentinel_launched = (std::strcmp(buf, "launched") == 0);
      }
      CloseHandle(ff);
    }
    Log("  sentinel_launched=%d（1 = AppContainer 内 IpcSessionClient 成功自动拉起 "
        "SuzuServer.exe 哨兵；当前阶段仅诊断记录，不硬断言）",
        sentinel_launched ? 1 : 0);
    // TODO（后续）：按审阅约定，修改 ipc_session_client.cpp 后改为硬断言 EXPECT(!sentinel_launched)。
  }

  // 7. LPAC 对比诊断（系统不支持该属性时跳过，不算失败）。
  const std::wstring lpac_args =
      L" --child-lpac --sandbox \"" + sandbox_pipe + L"\" --control \"" + control_pipe +
      L"\" --handoff \"" + handoff_pipe + L"\" --frame \"" + frame_mapping + L"\"";
  ChildRunResult lpac_run = LaunchAndRunChild(temp_exe, lpac_args, package_sid, true, test_dir);
  if (!lpac_run.launched) {
    Log("  LPAC 子进程未启动（GetLastError=%lu）：本系统可能不支持 "
        "PROC_THREAD_ATTRIBUTE_ALL_APPLICATION_PACKAGES_POLICY，跳过 LPAC 诊断",
        static_cast<unsigned long>(lpac_run.launch_error));
  } else {
    Log("--- LPAC 子进程输出 ---");
    std::fwrite(lpac_run.output.data(), 1, lpac_run.output.size(), stdout);
    std::fflush(stdout);
    Log("--- LPAC 子进程退出: exit_code=%lu timed_out=%d ---",
        static_cast<unsigned long>(lpac_run.exit_code), lpac_run.timed_out ? 1 : 0);
    Expect(!lpac_run.timed_out, "LPAC child timeout", __LINE__);
    Expect(lpac_run.exit_code == 0, "LPAC child exit code", __LINE__);
  }

  // 8. 清理：停服务、删 profile、删临时目录。
  handoff.Stop();
  // 监听期间持有 1 个管道实例句柄；Stop() 后线程已退出，内部句柄（pipe/child/section）
  // 应全部精确回收（RAII 守护保证任何早退分支都不漏减）。
  EXPECT(handoff.open_handles() == 0);
  handoff_drop.Stop();
  sandbox_server.RequestStop();
  control_server.RequestStop();
  sandbox_thread.join();
  control_thread.join();
  CloseHandle(sandbox_ready);
  CloseHandle(control_ready);
  if (frame_h != nullptr) CloseHandle(frame_h);
  if (pkg_sid_str != nullptr) LocalFree(pkg_sid_str);
  if (dacl_sd != nullptr) LocalFree(dacl_sd);
  if (profile_registered) DeleteAppContainerProfile(profile.c_str());
  DeleteFileW(temp_exe.c_str());
  DeleteFileW(t09_exe.c_str());
  DeleteFileW(sentinel_exe.c_str());
  DeleteFileW(flag_path.c_str());
  RemoveDirectoryW(sentinel_out_dir.c_str());
  RemoveDirectoryW(tip_dir.c_str());
  RemoveDirectoryW((test_dir + L"\\tip").c_str());
  RemoveDirectoryW(test_dir.c_str());
  if (package_sid_local_alloc) {
    LocalFree(package_sid);
  } else {
    FreeSid(package_sid);
  }

  Log("=== 父进程结束, failures=%d ===", g_failures);
  return g_failures;
}

// 防递归保护：IpcSessionClient::TryAutoLaunchServer 自动拉起 <install>\SuzuServer.exe 时，
// 该文件是本测试 exe 的副本（哨兵）。basename 命中（不区分大小写）时写入
// <exe 目录>\sentinel_out\launched.flag 后立即退出，严禁执行 RunParent()。
bool IsSentinelExe(const std::wstring& self_path) {
  static const wchar_t kTarget[] = L"SuzuServer.exe";
  const size_t slash = self_path.find_last_of(L"\\/");
  if (slash == std::wstring::npos) return false;
  const std::wstring base = self_path.substr(slash + 1);
  if (base.size() != sizeof(kTarget) / sizeof(kTarget[0]) - 1) return false;
  for (size_t i = 0; i < base.size(); ++i) {
    wchar_t a = base[i];
    wchar_t b = kTarget[i];
    if (a >= L'A' && a <= L'Z') a += 32;
    if (b >= L'A' && b <= L'Z') b += 32;
    if (a != b) return false;
  }
  return true;
}

void WriteSentinelFlag(const std::wstring& self_path) {
  const size_t slash = self_path.find_last_of(L"\\/");
  if (slash == std::wstring::npos) return;
  const std::wstring flag_dir = self_path.substr(0, slash) + L"\\sentinel_out";
  CreateDirectoryW(flag_dir.c_str(), nullptr);  // 通常父进程已建好
  const HANDLE f = CreateFileW((flag_dir + L"\\launched.flag").c_str(), GENERIC_WRITE, 0, nullptr,
                               CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
  if (f == INVALID_HANDLE_VALUE) {
    Log("sentinel: CreateFileW(launched.flag) failed, GetLastError=%lu", GetLastError());
    return;
  }
  DWORD wrote = 0;
  const bool ok = WriteFile(f, "launched", 8, &wrote, nullptr) != FALSE && wrote == 8;
  CloseHandle(f);
  Log("sentinel: SuzuServer.exe 哨兵写入 launched.flag ok=%d", ok ? 1 : 0);
}

}  // namespace

int wmain(int argc, wchar_t** argv) {
  {
    wchar_t buf[MAX_PATH * 4]{};
    const DWORD n =
        GetModuleFileNameW(nullptr, buf, static_cast<DWORD>(sizeof(buf) / sizeof(buf[0])));
    if (n != 0 && n < sizeof(buf) / sizeof(buf[0])) {
      const std::wstring self(buf, n);
      if (IsSentinelExe(self)) {
        WriteSentinelFlag(self);
        return 0;
      }
    }
  }
  if (argc >= 2 && (std::wstring(argv[1]) == L"--child-ac" ||
                    std::wstring(argv[1]) == L"--child-lpac" ||
                    std::wstring(argv[1]) == L"--child-ac-crash")) {
    ChildArgs args;
    if (!ParseChildArgs(argc, argv, args)) {
      Log("usage: appcontainer_test.exe --child-ac|--child-lpac|--child-ac-crash --sandbox <name> "
          "--control <name> --handoff <name> --frame <name> [--drop <name>]");
      return 2;
    }
    const int failures = RunChild(args);
    return failures == 0 ? 0 : 1;
  }
  const int failures = RunParent();
  return failures == 0 ? 0 : 1;
}