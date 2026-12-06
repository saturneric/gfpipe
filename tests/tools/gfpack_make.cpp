/**
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * gfpack-make: write a GpgFrontend key package for the test suite.
 *
 *   gfpack-make [--pin PIN] OUT.gfpack OUT.gfkey KEY...
 *
 * Each KEY is a file holding one binary OpenPGP key: a secret key puts its
 * secret into the package, a public one only its certificate. Without --pin
 * the package is plain and OUT.gfkey receives its key as text (gfkp3: and 64
 * hex digits), as gfpipe reads it from GFPIPE_KEY or a .gfkey file. With
 * --pin the package is PIN protected and OUT.gfkey is its separate key file.
 *
 * Built only with -DGFPIPE_BUILD_TEST_TOOLS=ON and never shipped: GpgFrontend
 * exports key packages from its GUI, and gfpipe has no command to make one.
 */

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <ctime>
#include <fstream>
#include <iterator>
#include <string>
#include <vector>

#include "core/GFCoreRust.h"

namespace R = GpgFrontend::Rust;

namespace {

auto ReadFile(const char* path, std::vector<uint8_t>& out) -> bool {
  std::ifstream in(path, std::ios::binary);
  if (!in) return false;
  out.assign(std::istreambuf_iterator<char>(in),
             std::istreambuf_iterator<char>());
  return !in.bad();
}

auto WriteFile(const char* path, const uint8_t* data, size_t len) -> bool {
  std::ofstream out(path, std::ios::binary | std::ios::trunc);
  if (!out) return false;
  out.write(reinterpret_cast<const char*>(data),
            static_cast<std::streamsize>(len));
  return static_cast<bool>(out);
}

auto Usage() -> int {
  std::fputs("usage: gfpack-make [--pin PIN] OUT.gfpack OUT.gfkey KEY...\n",
             stderr);
  return 2;
}

}  // namespace

auto main(int argc, char* argv[]) -> int {
  int i = 1;
  const char* pin = nullptr;
  if (i < argc && std::strcmp(argv[i], "--pin") == 0) {
    if (i + 1 >= argc) return Usage();
    pin = argv[i + 1];
    i += 2;
  }
  if (argc - i < 3) return Usage();
  const char* out_pack = argv[i];
  const char* out_key = argv[i + 1];

  std::vector<std::vector<uint8_t>> keys;
  for (int k = i + 2; k < argc; ++k) {
    keys.emplace_back();
    if (!ReadFile(argv[k], keys.back()) || keys.back().empty()) {
      std::fprintf(stderr, "gfpack-make: cannot read %s\n", argv[k]);
      return 1;
    }
  }
  std::vector<R::GfrBuffer> bufs;
  bufs.reserve(keys.size());
  for (const auto& key : keys) bufs.push_back({key.data(), key.size()});

  const auto protection = pin != nullptr ? R::GfrKeypackProtection::PinFile
                                         : R::GfrKeypackProtection::Plain;
  const R::GfrBuffer pin_buf{reinterpret_cast<const uint8_t*>(pin),
                             pin != nullptr ? std::strlen(pin) : 0};

  R::GfrKeypackWriteResultC result{};
  const auto status =
      R::gfr_keypack_write(bufs.data(), bufs.size(), protection, pin_buf,
                           static_cast<uint64_t>(std::time(nullptr)), &result);
  if (status != R::GfrStatus::Success) {
    char* msg = R::gfr_get_last_error_msg();
    std::fprintf(stderr, "gfpack-make: cannot write the package (%d): %s\n",
                 static_cast<int>(status), msg != nullptr ? msg : "");
    R::gfr_crypto_free_string(msg);
    R::gfr_keypack_free_write_result(&result);
    return 1;
  }

  bool ok = WriteFile(out_pack, result.package, result.package_len);
  if (ok && pin != nullptr) {
    ok = result.key_file != nullptr &&
         WriteFile(out_key, result.key_file, result.key_file_len);
  } else if (ok) {
    ok = result.plain_key != nullptr &&
         WriteFile(out_key, reinterpret_cast<const uint8_t*>(result.plain_key),
                   std::strlen(result.plain_key));
  }
  R::gfr_keypack_free_write_result(&result);
  if (!ok) {
    std::fputs("gfpack-make: cannot write the output files\n", stderr);
    return 1;
  }
  return 0;
}
