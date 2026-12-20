#include "flutter_window.h"

#include <optional>
#include <string>
#include <variant>

#include "flutter/generated_plugin_registrant.h"

FlutterWindow::FlutterWindow(const flutter::DartProject& project)
    : project_(project) {}

FlutterWindow::~FlutterWindow() {}

bool FlutterWindow::OnCreate() {
  if (!Win32Window::OnCreate()) {
    return false;
  }

  RECT frame = GetClientArea();

  // The size here must match the window dimensions to avoid unnecessary surface
  // creation / destruction in the startup path.
  flutter_controller_ = std::make_unique<flutter::FlutterViewController>(
      frame.right - frame.left, frame.bottom - frame.top, project_);
  // Ensure that basic setup of the controller was successful.
  if (!flutter_controller_->engine() || !flutter_controller_->view()) {
    return false;
  }
  RegisterPlugins(flutter_controller_->engine());
  ConfigureWindowChannel();
  SetChildContent(flutter_controller_->view()->GetNativeWindow());

  flutter_controller_->engine()->SetNextFrameCallback([&]() {
    this->Show();
  });

  // Flutter can complete the first frame before the "show window" callback is
  // registered. The following call ensures a frame is pending to ensure the
  // window is shown. It is a no-op if the first frame hasn't completed yet.
  flutter_controller_->ForceRedraw();

  return true;
}

void FlutterWindow::ConfigureWindowChannel() {
  window_channel_ =
      std::make_unique<flutter::MethodChannel<flutter::EncodableValue>>(
          flutter_controller_->engine()->messenger(), "qat/window",
          &flutter::StandardMethodCodec::GetInstance());
  window_channel_->SetMethodCallHandler(
      [this](const flutter::MethodCall<flutter::EncodableValue>& call,
             std::unique_ptr<flutter::MethodResult<flutter::EncodableValue>>
                 result) {
        HWND window = GetHandle();
        if (window == nullptr) {
          result->Error("window_unavailable",
                        "The QAT window is no longer available.");
          return;
        }
        const std::string& method = call.method_name();
        if (method == "minimize") {
          ShowWindow(window, SW_MINIMIZE);
          result->Success();
        } else if (method == "toggleMaximize") {
          ShowWindow(window, IsZoomed(window) ? SW_RESTORE : SW_MAXIMIZE);
          result->Success(flutter::EncodableValue(IsZoomed(window) != FALSE));
        } else if (method == "close") {
          // Post so the reply reaches Flutter before the window is destroyed.
          PostMessage(window, WM_CLOSE, 0, 0);
          result->Success();
        } else if (method == "startDrag") {
          // Send the reply first; the modal move loop below blocks this thread
          // until the user releases the window.
          result->Success();
          ReleaseCapture();
          SendMessage(window, WM_NCLBUTTONDOWN, HTCAPTION, 0);
        } else if (method == "startResize") {
          // The Flutter edge sensors own the pointer over the child view, so
          // they hand the native frame the matching HT* code for a resize loop.
          WPARAM hit_test = 0;
          const auto* arguments = call.arguments();
          const std::string* edge =
              arguments == nullptr ? nullptr
                                    : std::get_if<std::string>(arguments);
          if (edge != nullptr) {
            if (*edge == "left") {
              hit_test = HTLEFT;
            } else if (*edge == "right") {
              hit_test = HTRIGHT;
            } else if (*edge == "top") {
              hit_test = HTTOP;
            } else if (*edge == "bottom") {
              hit_test = HTBOTTOM;
            } else if (*edge == "topLeft") {
              hit_test = HTTOPLEFT;
            } else if (*edge == "topRight") {
              hit_test = HTTOPRIGHT;
            } else if (*edge == "bottomLeft") {
              hit_test = HTBOTTOMLEFT;
            } else if (*edge == "bottomRight") {
              hit_test = HTBOTTOMRIGHT;
            }
          }
          if (hit_test == 0) {
            result->Error("invalid_resize_edge",
                          "Unsupported window resize edge.");
            return;
          }
          result->Success();
          ReleaseCapture();
          SendMessage(window, WM_NCLBUTTONDOWN, hit_test, 0);
        } else if (method == "isMaximized") {
          result->Success(
              flutter::EncodableValue(IsZoomed(window) != FALSE));
        } else {
          result->NotImplemented();
        }
      });
}

void FlutterWindow::NotifyMaximizedChanged(bool maximized) {
  if (!window_channel_) {
    return;
  }
  window_channel_->InvokeMethod(
      "maximizedChanged",
      std::make_unique<flutter::EncodableValue>(maximized));
}

void FlutterWindow::OnDestroy() {
  if (window_channel_) {
    window_channel_->SetMethodCallHandler(nullptr);
    window_channel_.reset();
  }
  if (flutter_controller_) {
    flutter_controller_ = nullptr;
  }

  Win32Window::OnDestroy();
}

LRESULT
FlutterWindow::MessageHandler(HWND hwnd, UINT const message,
                              WPARAM const wparam,
                              LPARAM const lparam) noexcept {
  // Framing messages belong to the native frame implementation, not Flutter.
  // Handle them before the engine gets a chance to treat the window as a
  // standard overlapped window with a caption.
  switch (message) {
    case WM_NCCALCSIZE:
    case WM_NCHITTEST:
    case WM_GETMINMAXINFO:
    case WM_NCACTIVATE:
      return Win32Window::MessageHandler(hwnd, message, wparam, lparam);
    case WM_SIZE:
      if (wparam == SIZE_MAXIMIZED || wparam == SIZE_RESTORED) {
        NotifyMaximizedChanged(IsZoomed(hwnd) != FALSE);
      }
      break;
    default:
      break;
  }

  // Give Flutter, including plugins, an opportunity to handle window messages.
  if (flutter_controller_) {
    std::optional<LRESULT> result =
        flutter_controller_->HandleTopLevelWindowProc(hwnd, message, wparam,
                                                      lparam);
    if (result) {
      return *result;
    }
  }

  switch (message) {
    case WM_FONTCHANGE:
      if (flutter_controller_) {
        flutter_controller_->engine()->ReloadSystemFonts();
      }
      break;
  }

  return Win32Window::MessageHandler(hwnd, message, wparam, lparam);
}
