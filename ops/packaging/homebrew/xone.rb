# Linuxbrew formula for the qualified xone follower binary (#714, #1014).
# Install: brew install --formula ./ops/packaging/homebrew/xone.rb
#
# It installs the published v0.2.5 release binary, not a source build: a build from the GitHub source
# tarball has no git metadata, so its version stamp would say `unknown` (CONTRIBUTING.md forbids that), and
# a source build needs a fetched Rust toolchain. The binary below is checked against the sha256 that the
# release publishes in SHA256SUMS. Linux x86_64 only: macOS binaries are not qualified (#309).
# To move to a new tag: change url, version and sha256 together, from that release's SHA256SUMS.
class Xone < Formula
  desc "xOneRS, a Rust XDC Network execution client (follower)"
  homepage "https://github.com/XDCIndia/xOneRS"
  url "https://github.com/XDCIndia/xOneRS/releases/download/v0.2.5/xone-v0.2.5-linux-amd64"
  version "0.2.5"
  sha256 "d5db1ba0394380e8ea73d02ba6609018852607bcc2eacabfc2c2c1c7bd432f73"
  license "AGPL-3.0-or-later"

  depends_on arch: :x86_64
  depends_on :linux

  def install
    bin.install "xone-v0.2.5-linux-amd64" => "xone"
  end

  def caveats
    <<~EOS
      This formula installs a follower binary only. Do not pass --mine or a
      validator key through brew services.

      Put chain data on a local filesystem (not a network share). Example:

        xone --datadir #{var}/xone --network apothem
    EOS
  end

  service do
    run [opt_bin/"xone", "--datadir", var/"xone", "--network", "apothem"]
    keep_alive true
    working_dir var/"xone"
    log_path var/"log/xone.log"
    error_log_path var/"log/xone.log"
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/xone --version")
    assert_match version.to_s, shell_output("#{bin}/xone version")
  end
end
