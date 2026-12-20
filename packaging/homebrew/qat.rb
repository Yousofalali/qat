# typed: false
# frozen_string_literal: true

# Homebrew formula for the QAT CLI.
# Linux x64 uses the published tarball. macOS and arm64 assets are not published yet,
# so those platforms fail instead of installing an unverified binary.
class Qat < Formula
  desc "Open Agent Flight Recorder CLI"
  homepage "https://github.com/Yousofalali/qat"
  version "2.4.0"
  license "Apache-2.0"

  on_linux do
    on_intel do
      url "https://github.com/Yousofalali/qat/releases/download/v2.4.0/qat-v2.4.0-linux-x64.tar.gz"
      sha256 "ff9a065e3ff9a7fc47b22877d1de33a2298016dbcb166bf44ee54b0b7393662d"
    end
  end

  def install
    odie "QAT Homebrew install currently supports Linux x64 only. macOS and arm64 release assets are not published." unless OS.linux? && Hardware::CPU.intel?
    bin.install "qat/qat" if File.exist?("qat/qat")
    bin.install "qat" if File.exist?("qat") && !File.exist?(bin/"qat")
    odie "release archive did not contain a qat binary" unless File.exist?(bin/"qat")
  end

  test do
    assert_match "qat", shell_output("#{bin}/qat --version")
  end
end
