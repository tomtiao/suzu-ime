#pragma once

#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

#include <suzu/win/protocol/messages.h>
#include <suzu/win/protocol/render.h>
#include <suzu/win/transport/pipe_client.h>

inline bool RunAcRenderClient(const std::wstring& input_pipe) {
  using namespace suzu::win;
  using transport::TransportStatus;
  const auto fail = [](const char* stage, DWORD error = ERROR_SUCCESS) {
    std::printf("AppContainer render: %s failed (Win32 error %lu)\n", stage, error);
    return false;
  };

  transport::PipeClient pipe;
  if (pipe.Connect(input_pipe + render::kSuffix, 5000) != TransportStatus::kOk)
    return fail("connect");

  const auto draw = [&](uint32_t request, const char* candidate, render::Reply& reply) {
    protocol::SnapshotResponse snapshot;
    snapshot.preedit = "test";
    snapshot.candidates = {{candidate, {}, {}, 0}};
    snapshot.highlighted = 0;
    std::vector<uint8_t> payload;
    if (protocol::EncodeSnapshotResponse(snapshot, payload) != protocol::ErrorCode::kOk)
      return false;
    const render::Request options{96, 0, 1024};
    const auto* bytes = reinterpret_cast<const uint8_t*>(&options);
    payload.insert(payload.end(), bytes, bytes + sizeof(options));
    protocol::Frame frame;
    if (pipe.SendFrame(render::kDraw, request, payload, 500) != TransportStatus::kOk ||
        pipe.RecvFrame(frame, 5000) != TransportStatus::kOk ||
        frame.header.message_type != render::kReady || frame.header.request_id != request ||
        frame.payload.size() != sizeof(reply))
      return false;
    std::memcpy(&reply, frame.payload.data(), sizeof(reply));
    return reply.visible == 1;
  };

  render::Reply reply{};
  if (!draw(1, "first", reply)) return fail("first response");
  const auto name = render::Name(reply.mapping);
  HANDLE mapping = OpenFileMappingW(FILE_MAP_WRITE, FALSE, name.c_str());
  if (mapping) {
    CloseHandle(mapping);
    return fail("write access was granted");
  }
  const DWORD write_error = GetLastError();
  if (write_error != ERROR_ACCESS_DENIED) return fail("expected write denial", write_error);

  mapping = OpenFileMappingW(FILE_MAP_READ, FALSE, name.c_str());
  if (!mapping) return fail("open read-only mapping", GetLastError());
  const auto* surface = static_cast<const render::Surface*>(
      MapViewOfFile(mapping, FILE_MAP_READ, 0, 0, sizeof(render::Surface)));
  const DWORD map_error = GetLastError();
  CloseHandle(mapping);
  if (!surface) return fail("map read-only view", map_error);

  DWORD sequence = 0;
  render::Layout layout{};
  std::vector<uint32_t> pixels;
  const auto read = [&](uint32_t request) {
    for (int attempt = 0; attempt < 10; ++attempt) {
      if (render::Copy(*surface, sequence, request, layout, [&](UINT width, UINT height) {
            pixels.resize(static_cast<size_t>(width) * height);
            return pixels.data();
          })) {
        return std::any_of(pixels.begin(), pixels.end(), [](uint32_t pixel) { return pixel >> 24; });
      }
      Sleep(1);
    }
    return false;
  };

  const bool first = read(1);
  const DWORD first_sequence = sequence;
  render::Reply next{};
  const bool second = first && draw(2, "second", next) &&
                      IsEqualGUID(reply.mapping, next.mapping) &&
                      read(2) && sequence > first_sequence;
  UnmapViewOfFile(surface);
  if (!first) return fail("read first frame");
  if (!second) return fail("read updated frame");
  std::printf("AppContainer render: read-only mapping published frames %lu and %lu\n",
              first_sequence, sequence);
  return true;
}
