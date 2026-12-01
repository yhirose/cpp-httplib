#include <cstdint>
#include <limits>

#include "fuzzed_stream.h"

namespace {

template <typename T>
void decode(const uint8_t *data, size_t size, size_t payload_max_length) {
  FuzzedStream strm(data, size);
  T msg;
  httplib::detail::read_content_chunked(
      strm, msg, payload_max_length,
      [](const char *, size_t, uint64_t, uint64_t) { return true; });
}

} // namespace

// The first decode initializes function-local statics, which in a persistent
// fuzzer would otherwise show up as unstable coverage on the first input only.
extern "C" int LLVMFuzzerInitialize(int * /*argc*/, char *** /*argv*/) {
  static const char warm_up[] =
      "5;ext=1\r\nhello\r\n0\r\nX-Trailer: 1\r\nExpires: 0\r\n\r\n";
  auto data = reinterpret_cast<const uint8_t *>(warm_up);
  decode<httplib::Request>(data, sizeof(warm_up) - 1, 0);
  decode<httplib::Response>(data, sizeof(warm_up) - 1, 0);
  return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size < 2) { return 0; }

  // Bit 7 of the first byte selects a Request or a Response, and bits 0-2 the
  // payload limit: none, smaller than one chunk, one read buffer, the default,
  // and SIZE_MAX, so the limit checks run at their boundaries.
  static const size_t max_lens[] = {0,
                                     1,
                                     16,
                                     4096,
                                     CPPHTTPLIB_PAYLOAD_MAX_LENGTH,
                                     (std::numeric_limits<size_t>::max)()};
  auto selector = data[0];
  auto max_len = max_lens[(selector & 0x07) % 6];

  if (selector & 0x80) {
    decode<httplib::Request>(data + 1, size - 1, max_len);
  } else {
    decode<httplib::Response>(data + 1, size - 1, max_len);
  }

  return 0;
}
