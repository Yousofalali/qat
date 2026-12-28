# typed: false
# frozen_string_literal: true

# Homebrew formula for the QAT CLI.
# It covers Linux x64 only. The release also has macOS and arm64 tarballs; on those
# systems install.sh from the repository checks and installs them.
class Qat < Formula
  desc "Open Agent Flight Recorder CLI"
  homepage "https://qat.steadywrk.app"
  version "3.0.0"
  license "Apache-2.0"

  on_linux do
    on_intel do
      url "https://github.com/Yousofalali/qat/releases/download/v3.0.0/qat-v3.0.0-linux-x64.tar.gz"
      sha256 "dfb705f3a0a7d1c120cedcc499a35d10ae91419e2165df7ba2faf9677bd945a4"
    end
  end

  def install
    odie "This formula covers Linux x64 only. On macOS and arm64 use install.sh from the QAT repository." unless OS.linux? && Hardware::CPU.intel?
    bin.install "qat/qat" if File.exist?("qat/qat")
    bin.install "qat" if File.exist?("qat") && !File.exist?(bin/"qat")
    odie "release archive did not contain a qat binary" unless File.exist?(bin/"qat")
  end

  test do
    assert_match "qat", shell_output("#{bin}/qat --version")
  end
end
