#include "win32_window.h"

#include <dwmapi.h>
#include <flutter_windows.h>
#include <windowsx.h>

#include <algorithm>

#include "resource.h"

namespace {

/// Window attribute that enables dark mode window decorations.
///
/// Redefined in case the developer's machine has a Windows SDK older than
/// version 10.0.22000.0.
/// See: https://docs.microsoft.com/windows/win32/api/dwmapi/ne-dwmapi-dwmwindowattribute
#ifndef DWMWA_USE_IMMERSIVE_DARK_MODE
#define DWMWA_USE_IMMERSIVE_DARK_MODE 20
#endif
/// Suppress the Windows 11 accent border; the Flutter surface is the frame.
#ifndef DWMWA_WINDOW_CORNER_PREFERENCE
#define DWMWA_WINDOW_CORNER_PREFERENCE 33
#endif
#ifndef DWMWA_BORDER_COLOR
#define DWMWA_BORDER_COLOR 34
#endif
#ifndef DWMWA_COLOR_NONE
#define DWMWA_COLOR_NONE 0xFFFFFFFE
#endif

constexpr const wchar_t kWindowClassName[] = L"FLUTTER_RUNNER_WIN32_WINDOW";

// The HUD paints edge-to-edge. A popup top-level window owns the taskbar slot
// (WS_EX_APPWINDOW below), while WS_THICKFRAME keeps native move/size tracking,
// aero-snap and the DWM shadow available without any caption or visible frame.
constexpr DWORD kFramelessWindowStyle =
    WS_POPUP | WS_THICKFRAME | WS_MINIMIZEBOX | WS_MAXIMIZEBOX | WS_SYSMENU |
    WS_CLIPCHILDREN;

constexpr int kResizeBorderDip = 8;
constexpr int kMinimumWindowWidthDip = 960;
constexpr int kMinimumWindowHeightDip = 600;

/// Registry key for app theme preference.
///
/// A value of 0 indicates apps should use dark mode. A non-zero or missing
/// value indicates apps should use light mode.
constexpr const wchar_t kGetPreferredBrightnessRegKey[] =
  L"Software\\Microsoft\\Windows\\CurrentVersion\\Themes\\Personalize";
constexpr const wchar_t kGetPreferredBrightnessRegValue[] = L"AppsUseLightTheme";

// The number of Win32Window objects that currently exist.
static int g_active_window_count = 0;

using EnableNonClientDpiScaling = BOOL __stdcall(HWND hwnd);

// Scale helper to convert logical scaler values to physical using passed in
// scale factor
int Scale(int source, double scale_factor) {
  return static_cast<int>(source * scale_factor);
}

int LogicalToPhysical(int value, UINT dpi) {
  return MulDiv(value, static_cast<int>(dpi), 96);
}

// Keep the DWM shadow but remove the drawn accent border and force crisp
// corners so the relief runs to the edge of the window.
void ApplyFramelessAppearance(HWND window) {
  const COLORREF border_color = static_cast<COLORREF>(DWMWA_COLOR_NONE);
  DwmSetWindowAttribute(window, DWMWA_BORDER_COLOR, &border_color,
                        sizeof(border_color));
  const DWORD corner_preference = 1;  // DWMWCP_DONOTROUND
  DwmSetWindowAttribute(window, DWMWA_WINDOW_CORNER_PREFERENCE,
                        &corner_preference, sizeof(corner_preference));
}

// A frameless window has no non-client frame for the default maximized-rect
// calculation to compensate for. Pin maximize to the monitor work area so the
// taskbar remains reachable, and enforce a DPI-scaled usable minimum size.
void ApplyMinMaxInfo(HWND window, MINMAXINFO* info) {
  HMONITOR monitor = MonitorFromWindow(window, MONITOR_DEFAULTTONEAREST);
  MONITORINFO monitor_info{};
  monitor_info.cbSize = sizeof(monitor_info);
  if (GetMonitorInfo(monitor, &monitor_info)) {
    info->ptMaxPosition.x =
        monitor_info.rcWork.left - monitor_info.rcMonitor.left;
    info->ptMaxPosition.y =
        monitor_info.rcWork.top - monitor_info.rcMonitor.top;
    info->ptMaxSize.x = monitor_info.rcWork.right - monitor_info.rcWork.left;
    info->ptMaxSize.y = monitor_info.rcWork.bottom - monitor_info.rcWork.top;
  }
  const UINT dpi = GetDpiForWindow(window);
  int min_w = LogicalToPhysical(kMinimumWindowWidthDip, dpi);
  int min_h = LogicalToPhysical(kMinimumWindowHeightDip, dpi);
  if (GetMonitorInfo(monitor, &monitor_info)) {
    const int work_w = monitor_info.rcWork.right - monitor_info.rcWork.left;
    const int work_h = monitor_info.rcWork.bottom - monitor_info.rcWork.top;
    if (work_w > 0 && min_w > work_w) min_w = work_w;
    if (work_h > 0 && min_h > work_h) min_h = work_h;
  }
  info->ptMinTrackSize.x = min_w;
  info->ptMinTrackSize.y = min_h;
}

// Dynamically loads the |EnableNonClientDpiScaling| from the User32 module.
// This API is only needed for PerMonitor V1 awareness mode.
void EnableFullDpiSupportIfAvailable(HWND hwnd) {
  HMODULE user32_module = LoadLibraryA("User32.dll");
  if (!user32_module) {
    return;
  }
  auto enable_non_client_dpi_scaling =
      reinterpret_cast<EnableNonClientDpiScaling*>(
          GetProcAddress(user32_module, "EnableNonClientDpiScaling"));
  if (enable_non_client_dpi_scaling != nullptr) {
    enable_non_client_dpi_scaling(hwnd);
  }
  FreeLibrary(user32_module);
}

}  // namespace

// Manages the Win32Window's window class registration.
class WindowClassRegistrar {
 public:
  ~WindowClassRegistrar() = default;

  // Returns the singleton registrar instance.
  static WindowClassRegistrar* GetInstance() {
    if (!instance_) {
      instance_ = new WindowClassRegistrar();
    }
    return instance_;
  }

  // Returns the name of the window class, registering the class if it hasn't
  // previously been registered.
  const wchar_t* GetWindowClass();

  // Unregisters the window class. Should only be called if there are no
  // instances of the window.
  void UnregisterWindowClass();

 private:
  WindowClassRegistrar() = default;

  static WindowClassRegistrar* instance_;

  bool class_registered_ = false;
};

WindowClassRegistrar* WindowClassRegistrar::instance_ = nullptr;

const wchar_t* WindowClassRegistrar::GetWindowClass() {
  if (!class_registered_) {
    WNDCLASS window_class{};
    window_class.hCursor = LoadCursor(nullptr, IDC_ARROW);
    window_class.lpszClassName = kWindowClassName;
    window_class.style = CS_HREDRAW | CS_VREDRAW;
    window_class.cbClsExtra = 0;
    window_class.cbWndExtra = 0;
    window_class.hInstance = GetModuleHandle(nullptr);
    window_class.hIcon =
        LoadIcon(window_class.hInstance, MAKEINTRESOURCE(IDI_APP_ICON));
    window_class.hbrBackground = 0;
    window_class.lpszMenuName = nullptr;
    window_class.lpfnWndProc = Win32Window::WndProc;
    RegisterClass(&window_class);
    class_registered_ = true;
  }
  return kWindowClassName;
}

void WindowClassRegistrar::UnregisterWindowClass() {
  UnregisterClass(kWindowClassName, nullptr);
  class_registered_ = false;
}

Win32Window::Win32Window() {
  ++g_active_window_count;
}

Win32Window::~Win32Window() {
  --g_active_window_count;
  Destroy();
}

bool Win32Window::Create(const std::wstring& title,
                         const Point& origin,
                         const Size& size) {
  Destroy();

  const wchar_t* window_class =
      WindowClassRegistrar::GetInstance()->GetWindowClass();

  const POINT target_point = {static_cast<LONG>(origin.x),
                              static_cast<LONG>(origin.y)};
  HMONITOR monitor = MonitorFromPoint(target_point, MONITOR_DEFAULTTONEAREST);
  UINT dpi = FlutterDesktopGetDpiForMonitor(monitor);
  double scale_factor = dpi / 96.0;

  int phys_x = Scale(origin.x, scale_factor);
  int phys_y = Scale(origin.y, scale_factor);
  int phys_w = Scale(size.width, scale_factor);
  int phys_h = Scale(size.height, scale_factor);

  MONITORINFO monitor_info{};
  monitor_info.cbSize = sizeof(monitor_info);
  if (GetMonitorInfo(monitor, &monitor_info)) {
    const int work_w = monitor_info.rcWork.right - monitor_info.rcWork.left;
    const int work_h = monitor_info.rcWork.bottom - monitor_info.rcWork.top;
    if (work_w > 0 && phys_w > work_w) phys_w = work_w;
    if (work_h > 0 && phys_h > work_h) phys_h = work_h;
    if (phys_x < monitor_info.rcWork.left) phys_x = monitor_info.rcWork.left;
    if (phys_y < monitor_info.rcWork.top) phys_y = monitor_info.rcWork.top;
    if (phys_x + phys_w > monitor_info.rcWork.right) {
      phys_x = monitor_info.rcWork.right - phys_w;
    }
    if (phys_y + phys_h > monitor_info.rcWork.bottom) {
      phys_y = monitor_info.rcWork.bottom - phys_h;
    }
  }

  HWND window = CreateWindowEx(
      WS_EX_APPWINDOW, window_class, title.c_str(), kFramelessWindowStyle,
      phys_x, phys_y, phys_w, phys_h,
      nullptr, nullptr, GetModuleHandle(nullptr), this);

  if (!window) {
    return false;
  }

  UpdateTheme(window);
  ApplyFramelessAppearance(window);

  return OnCreate();
}

bool Win32Window::Show() {
  return ShowWindow(window_handle_, SW_SHOWNORMAL);
}

// static
LRESULT CALLBACK Win32Window::WndProc(HWND const window,
                                      UINT const message,
                                      WPARAM const wparam,
                                      LPARAM const lparam) noexcept {
  if (message == WM_NCCREATE) {
    auto window_struct = reinterpret_cast<CREATESTRUCT*>(lparam);
    SetWindowLongPtr(window, GWLP_USERDATA,
                     reinterpret_cast<LONG_PTR>(window_struct->lpCreateParams));

    auto that = static_cast<Win32Window*>(window_struct->lpCreateParams);
    EnableFullDpiSupportIfAvailable(window);
    that->window_handle_ = window;
  } else if (Win32Window* that = GetThisFromHandle(window)) {
    return that->MessageHandler(window, message, wparam, lparam);
  }

  return DefWindowProc(window, message, wparam, lparam);
}

LRESULT
Win32Window::MessageHandler(HWND hwnd,
                            UINT const message,
                            WPARAM const wparam,
                            LPARAM const lparam) noexcept {
  switch (message) {
    // Remove the non-client frame entirely. Returning 0 from WM_NCCALCSIZE
    // makes the client rect equal the window rect; the Flutter view then owns
    // every visible pixel.
    case WM_NCCALCSIZE:
      if (wparam == TRUE) {
        return 0;
      }
      break;

    case WM_NCACTIVATE:
      // Do not let the system paint a caption/frame in response to activation.
      return TRUE;

    case WM_GETMINMAXINFO:
      if (lparam != 0) {
        ApplyMinMaxInfo(hwnd, reinterpret_cast<MINMAXINFO*>(lparam));
      }
      return 0;

    // Explicit resize hit-testing keeps the 8-DIP edge/corner grips while
    // leaving the entire interior as client area for Flutter (including the
    // top drag band and hover controls). When maximized, all edges belong to
    // the client so the top band remains draggable.
    case WM_NCHITTEST: {
      if (IsZoomed(hwnd)) {
        return HTCLIENT;
      }
      const POINT cursor = {GET_X_LPARAM(lparam), GET_Y_LPARAM(lparam)};
      RECT frame;
      if (!GetWindowRect(hwnd, &frame)) {
        return HTCLIENT;
      }
      const UINT dpi = GetDpiForWindow(hwnd);
      const int border = LogicalToPhysical(kResizeBorderDip, dpi);
      const bool left = cursor.x >= frame.left && cursor.x < frame.left + border;
      const bool right =
          cursor.x <= frame.right && cursor.x > frame.right - border;
      const bool top = cursor.y >= frame.top && cursor.y < frame.top + border;
      const bool bottom =
          cursor.y <= frame.bottom && cursor.y > frame.bottom - border;
      if (left && top) return HTTOPLEFT;
      if (right && top) return HTTOPRIGHT;
      if (left && bottom) return HTBOTTOMLEFT;
      if (right && bottom) return HTBOTTOMRIGHT;
      if (left) return HTLEFT;
      if (right) return HTRIGHT;
      if (top) return HTTOP;
      if (bottom) return HTBOTTOM;
      return HTCLIENT;
    }

    case WM_DESTROY:
      window_handle_ = nullptr;
      Destroy();
      if (quit_on_close_) {
        PostQuitMessage(0);
      }
      return 0;

    case WM_DPICHANGED: {
      auto newRectSize = reinterpret_cast<RECT*>(lparam);
      LONG newWidth = newRectSize->right - newRectSize->left;
      LONG newHeight = newRectSize->bottom - newRectSize->top;

      SetWindowPos(hwnd, nullptr, newRectSize->left, newRectSize->top, newWidth,
                   newHeight, SWP_NOZORDER | SWP_NOACTIVATE);

      return 0;
    }
    case WM_SIZE: {
      RECT rect = GetClientArea();
      if (child_content_ != nullptr) {
        // Size and position the child window.
        MoveWindow(child_content_, rect.left, rect.top, rect.right - rect.left,
                   rect.bottom - rect.top, TRUE);
      }
      return 0;
    }

    case WM_ACTIVATE:
      if (child_content_ != nullptr) {
        SetFocus(child_content_);
      }
      return 0;

    case WM_DWMCOLORIZATIONCOLORCHANGED:
      UpdateTheme(hwnd);
      return 0;
  }

  return DefWindowProc(window_handle_, message, wparam, lparam);
}

void Win32Window::Destroy() {
  OnDestroy();

  if (window_handle_) {
    DestroyWindow(window_handle_);
    window_handle_ = nullptr;
  }
  if (g_active_window_count == 0) {
    WindowClassRegistrar::GetInstance()->UnregisterWindowClass();
  }
}

Win32Window* Win32Window::GetThisFromHandle(HWND const window) noexcept {
  return reinterpret_cast<Win32Window*>(
      GetWindowLongPtr(window, GWLP_USERDATA));
}

void Win32Window::SetChildContent(HWND content) {
  child_content_ = content;
  SetParent(content, window_handle_);
  RECT frame = GetClientArea();

  MoveWindow(content, frame.left, frame.top, frame.right - frame.left,
             frame.bottom - frame.top, true);

  SetFocus(child_content_);
}

RECT Win32Window::GetClientArea() {
  RECT frame;
  GetClientRect(window_handle_, &frame);
  return frame;
}

HWND Win32Window::GetHandle() {
  return window_handle_;
}

void Win32Window::SetQuitOnClose(bool quit_on_close) {
  quit_on_close_ = quit_on_close;
}

bool Win32Window::OnCreate() {
  // No-op; provided for subclasses.
  return true;
}

void Win32Window::OnDestroy() {
  // No-op; provided for subclasses.
}

void Win32Window::UpdateTheme(HWND const window) {
  DWORD light_mode;
  DWORD light_mode_size = sizeof(light_mode);
  LSTATUS result = RegGetValue(HKEY_CURRENT_USER, kGetPreferredBrightnessRegKey,
                               kGetPreferredBrightnessRegValue,
                               RRF_RT_REG_DWORD, nullptr, &light_mode,
                               &light_mode_size);

  if (result == ERROR_SUCCESS) {
    BOOL enable_dark_mode = light_mode == 0;
    DwmSetWindowAttribute(window, DWMWA_USE_IMMERSIVE_DARK_MODE,
                          &enable_dark_mode, sizeof(enable_dark_mode));
  }
}
