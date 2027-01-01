#pragma once

#include <windows.h>

#include <atomic>
#include <cstdint>
#include <cstdio>
#include <string>
#include <vector>

#include <suzu/win/transport/pipe_server.h>

#include "ipc_session_client.h"

namespace ac_session_test {

inline constexpr char kAppId[] = "suzu.test.appcontainer";
inline constexpr char kFirstServer[] = "ac-session-first";
inline constexpr char kSecondServer[] = "ac-session-second";
inline constexpr uint32_t kFocusGeneration = 2;
inline constexpr uint32_t kIoTimeoutMs = 5000;
inline std::atomic<unsigned> connections{0};
inline std::atomic<bool> dropped_key{false};
inline std::atomic<bool> recovered_key{false};

inline bool Check(bool condition, const char* step) {
  if (!condition) {
    std::fprintf(stderr, "AppContainer input session failed: %s\n", step);
    std::fflush(stderr);
  }
  return condition;
}

}  // namespace ac_session_test

inline void HandleAcSession(suzu::win::transport::PipeConnection& conn) {
  using namespace ac_session_test;
  using namespace suzu::win::protocol;
  using suzu::win::transport::TransportStatus;

  Frame request;
  auto receive = [&](MessageType type) {
    return conn.RecvFrame(request, kIoTimeoutMs) == TransportStatus::kOk &&
           request.header.message_type == static_cast<uint16_t>(type);
  };
  auto reply = [&](MessageType type, const std::vector<uint8_t>& payload) {
    return conn.SendFrame(static_cast<uint16_t>(type), request.header.request_id,
                          payload, kIoTimeoutMs) == TransportStatus::kOk;
  };

  // A readiness probe may close before sending a request.
  if (!receive(MessageType::kHelloRequest)) return;
  const unsigned connection = ++connections;
  if (connection > 2) return;
  const bool recovering = connection == 2;
  const uint64_t session_id = recovering ? 202 : 101;
  HelloRequest hello;
  HelloResponse negotiated;
  ServerVersionPolicy policy;
  policy.min_minor = policy.max_minor = kProtocolMinorV1;
  policy.input_capabilities = kCapInputSession;
  const char* server_id = recovering ? kSecondServer : kFirstServer;
  std::vector<uint8_t> payload;
  if (!Check(DecodeHelloRequest(request.payload, hello) == ErrorCode::kOk &&
                 hello.channel == ChannelKind::kInput &&
                 NegotiateHello(hello, policy, server_id, negotiated) == ErrorCode::kOk &&
                 EncodeHelloResponse(negotiated, payload) == ErrorCode::kOk &&
                 reply(MessageType::kHelloResponse, payload),
             "server Hello")) return;
  if (!Check(receive(MessageType::kCreateSessionRequest) && request.payload.empty() &&
                 EncodeCreateSessionResponse({session_id}, payload) == ErrorCode::kOk &&
                 reply(MessageType::kCreateSessionResponse, payload),
             "server CreateSession")) return;

  ActivateSessionRequest activation;
  if (!Check(receive(MessageType::kActivateSessionRequest) &&
                 DecodeActivateSessionRequest(request.payload, activation) == ErrorCode::kOk &&
                 activation.session_id == session_id &&
                 activation.focus_gen == kFocusGeneration && activation.secure_input &&
                 activation.app_id == kAppId,
             "server ActivateSession")) return;
  SnapshotResponse snapshot;
  snapshot.session_id = session_id;
  snapshot.focus_gen = activation.focus_gen;
  if (!Check(EncodeSnapshotResponse(snapshot, payload) == ErrorCode::kOk &&
                 reply(MessageType::kSnapshotResponse, payload),
             "server activation reply")) return;

  auto receive_key = [&](int32_t code, uint32_t sequence) {
    ProcessKeyRequest key;
    return receive(MessageType::kProcessKeyRequest) &&
           DecodeProcessKeyRequest(request.payload, key) == ErrorCode::kOk &&
           key.session_id == session_id && key.focus_gen == activation.focus_gen &&
           key.key_seq == sequence && key.keycode == code && key.modifiers == 0;
  };
  auto reply_key = [&](uint32_t sequence, const char* commit) {
    snapshot.key_seq = sequence;
    snapshot.handled = true;
    snapshot.commit_text = commit;
    return EncodeSnapshotResponse(snapshot, payload) == ErrorCode::kOk &&
           reply(MessageType::kSnapshotResponse, payload);
  };
  if (!recovering) {
    if (!Check(receive_key('a', 1) && reply_key(1, "first") && receive_key('b', 2),
               "server initial input and dropped key")) return;
    // Accept the second key on the wire and disconnect before acknowledging it.
    dropped_key = true;
    conn.Close();
    return;
  }

  if (!Check(receive_key('c', 3) && reply_key(3, "recovered"),
             "server input after reactivation")) return;
  recovered_key = true;
  // Keep the pipe open until the client consumes the final snapshot.
  receive(MessageType::kDestroySessionRequest);
}

inline bool AcSessionScriptCompleted() {
  return ac_session_test::connections == 2 && ac_session_test::dropped_key &&
         ac_session_test::recovered_key;
}

inline bool RunAcSessionClient(const std::wstring& pipe) {
  using namespace ac_session_test;
  using suzu::win::protocol::SnapshotResponse;
  if (!Check(!pipe.empty(), "isolated input pipe required")) return false;
  suzu::win::tip::IpcSessionClient client(pipe);
  SnapshotResponse snapshot;
  if (!Check(client.AdvanceFocusGeneration() == kFocusGeneration &&
                 client.Activate(kAppId, true, snapshot) && client.IsConnected() &&
                 client.server_instance_id() == kFirstServer && snapshot.session_id == 101,
             "initial activation")) return false;
  if (!Check(client.ProcessKey('a', 0, snapshot) && snapshot.handled &&
                 snapshot.commit_text == "first" && snapshot.key_seq == 1,
             "initial input")) return false;
  if (!Check(!client.ProcessKey('b', 0, snapshot) && !client.IsConnected(),
             "connection loss during input")) return false;

  const ULONGLONG deadline = GetTickCount64() + kIoTimeoutMs;
  while (!client.RestoreIfLost() && GetTickCount64() < deadline) {
    Sleep(10);
  }
  bool has_snapshot = false;
  if (!Check(client.IsConnected() && client.server_instance_id() == kSecondServer &&
                 client.TakeRebuilt(snapshot, has_snapshot) && has_snapshot &&
                 snapshot.session_id == 202 && snapshot.focus_gen == kFocusGeneration &&
                 !client.TakeRebuilt(snapshot, has_snapshot),
             "session restored with activation snapshot")) return false;
  return Check(client.ProcessKey('c', 0, snapshot) && snapshot.handled &&
                   snapshot.session_id == 202 && snapshot.key_seq == 3 &&
                   snapshot.commit_text == "recovered",
               "input after reconnect");
}
