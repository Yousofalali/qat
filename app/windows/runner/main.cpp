#include <flutter/dart_project.h>
#include <flutter/flutter_view_controller.h>
#include <windows.h>

#include <cwchar>

#include "flutter_window.h"
#include "utils.h"

namespace {
// Final capture window size can be pinned without a rebuild:
//   set QAT_WINDOW_WIDTH=1920& set QAT_WINDOW_HEIGHT=1080
int EnvDimension(const wchar_t* name, int fallback) {
  wchar_t buffer[32];
  const DWORD length = ::GetEnvironmentVariableW(name, buffer, 32);
  if (length == 0 || length >= 32) return fallback;
  wchar_t* end = nullptr;
  const long value = std::wcstol(buffer, &end, 10);
  if (end == buffer || value < 320 || value > 7680) return fallback;
  return static_cast<int>(value);
}
}  // namespace

int APIENTRY wWinMain(_In_ HINSTANCE instance, _In_opt_ HINSTANCE prev,
                      _In_ wchar_t *command_line, _In_ int show_command) {
  // Attach to console when present (e.g., 'flutter run') or create a
  // new console when running with a debugger.
  if (!::AttachConsole(ATTACH_PARENT_PROCESS) && ::IsDebuggerPresent()) {
    CreateAndAttachConsole();
  }

  // Initialize COM, so that it is available for use in the library and/or
  // plugins.
  ::CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);

  flutter::DartProject project(L"data");

  std::vector<std::string> command_line_arguments =
      GetCommandLineArguments();

  project.set_dart_entrypoint_arguments(std::move(command_line_arguments));

  FlutterWindow window(project);
  Win32Window::Point origin(24, 24);
  Win32Window::Size size(EnvDimension(L"QAT_WINDOW_WIDTH", 1440),
                         EnvDimension(L"QAT_WINDOW_HEIGHT", 900));
  if (!window.Create(L"QAT | \u0642\u064E\u0637\u0651 \u2014 Agent Flight Recorder", origin, size)) {
    return EXIT_FAILURE;
  }
  window.SetQuitOnClose(true);

  ::MSG msg;
  while (::GetMessage(&msg, nullptr, 0, 0)) {
    ::TranslateMessage(&msg);
    ::DispatchMessage(&msg);
  }

  ::CoUninitialize();
  return EXIT_SUCCESS;
}
