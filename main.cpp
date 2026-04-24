#include "RealTimeMonitor.hpp"
#include "Utils.hpp"

#include "imgui/imgui.h"
#include "imgui/imgui_internal.h" // Для расширенных функций скругления
#include "imgui/imgui_impl_win32.h"
#include "imgui/imgui_impl_opengl3.h"
#include <GL/gl.h>
#pragma comment(lib, "opengl32.lib")

#include <windows.h>
#include <thread>
#include <vector>
#include <deque>
#include <mutex>

extern LRESULT ImGui_ImplWin32_WndProcHandler(HWND hWnd, UINT msg, WPARAM wParam, LPARAM lParam);

// Вспомогательная функция для плавности
template<typename T>
T MathLerp(T a, T b, float t) { return (T)(a + (b - a) * t); }

// ---------- ПАНЕЛЬ УПРАВЛЕНИЯ ТЕМОЙ (CUSTOMIZATION) ----------
namespace Ratt1fy {
    // Основные цвета темы
    ImVec4 AccentColor = ImVec4(0.00f, 1.00f, 0.25f, 1.00f); // Неоновый зеленый
    ImVec4 BgColor = ImVec4(0.05f, 0.05f, 0.05f, 1.00f); // Глубокий черный
    ImVec4 CardBgColor = ImVec4(0.08f, 0.08f, 0.08f, 0.98f); // Цвет карточек/панелей
    ImVec4 BorderColor = ImVec4(0.15f, 0.15f, 0.15f, 1.00f); // Цвет границ

    // Скругления (Smooth Corners)
    float WindowRounding = 16.0f;
    float ElementRounding = 10.0f;

    // Переменная для фикса ошибки NeonGreenU32 (теперь возвращает ImU32 корректно)
    ImU32 GetAccentU32() { return ImGui::ColorConvertFloat4ToU32(AccentColor); }
}

struct AlertEntry {
    Severity severity;
    std::string message;
    std::string time;
    float lifeTime = 5.0f;
};

std::deque<AlertEntry> g_Alerts;
std::mutex g_AlertMutex;
RealTimeMonitor* g_Monitor = nullptr;
bool g_MonitorRunning = false;
bool g_BlockingEnabled = false;
static int g_ActiveTab = 0;
static float g_OverlayOpacity = 0.0f;

// ---------- Установка стиля ----------
void ApplySmoothStyle() {
    ImGuiStyle& style = ImGui::GetStyle();

    style.WindowRounding = Ratt1fy::WindowRounding;
    style.ChildRounding = Ratt1fy::ElementRounding;
    style.FrameRounding = Ratt1fy::ElementRounding;
    style.PopupRounding = Ratt1fy::ElementRounding;
    style.ScrollbarRounding = 12.0f;
    style.GrabRounding = Ratt1fy::ElementRounding;
    style.TabRounding = Ratt1fy::ElementRounding;

    style.WindowPadding = ImVec2(15, 15);
    style.FramePadding = ImVec2(10, 8);
    style.ItemSpacing = ImVec2(12, 10);
    style.WindowBorderSize = 1.0f;

    auto* colors = style.Colors;
    colors[ImGuiCol_WindowBg] = Ratt1fy::BgColor;
    colors[ImGuiCol_ChildBg] = Ratt1fy::CardBgColor;
    colors[ImGuiCol_Border] = Ratt1fy::BorderColor;
    colors[ImGuiCol_FrameBg] = ImVec4(0.12f, 0.12f, 0.12f, 1.00f);
    colors[ImGuiCol_FrameBgHovered] = ImVec4(0.15f, 0.15f, 0.15f, 1.00f);
    colors[ImGuiCol_FrameBgActive] = ImVec4(0.20f, 0.20f, 0.20f, 1.00f);
    colors[ImGuiCol_Button] = ImVec4(0.12f, 0.12f, 0.12f, 1.00f);
    colors[ImGuiCol_ButtonHovered] = Ratt1fy::AccentColor; // Кнопка при наведении становится акцентной
    colors[ImGuiCol_ButtonActive] = ImVec4(Ratt1fy::AccentColor.x, Ratt1fy::AccentColor.y, Ratt1fy::AccentColor.z, 0.7f);
    colors[ImGuiCol_CheckMark] = Ratt1fy::AccentColor;
    colors[ImGuiCol_SliderGrab] = Ratt1fy::AccentColor;
    colors[ImGuiCol_SliderGrabActive] = Ratt1fy::AccentColor;
    colors[ImGuiCol_Header] = ImVec4(0.20f, 0.20f, 0.20f, 1.00f);
    colors[ImGuiCol_HeaderHovered] = ImVec4(0.25f, 0.25f, 0.25f, 1.00f);
    colors[ImGuiCol_HeaderActive] = Ratt1fy::AccentColor;
}

void RealTimeMonitor::Alert(const std::string& category, const std::string& msg,
    const std::string& evidence, Severity s) {
    LogDetection(category, msg, evidence, s);
    std::lock_guard<std::mutex> lock(g_AlertMutex);
    AlertEntry e = { s, "[" + category + "] " + msg, NowString(), 5.0f };
    g_Alerts.push_front(e);
    if (g_Alerts.size() > 50) g_Alerts.pop_back();
}

void DrawNotifications() {
    std::lock_guard<std::mutex> lock(g_AlertMutex);
    float dt = ImGui::GetIO().DeltaTime;
    ImVec2 viewSize = ImGui::GetIO().DisplaySize;
    float currentY = 30.0f;

    for (auto& alert : g_Alerts) {
        if (alert.lifeTime > 0.0f) {
            float alpha = (alert.lifeTime < 1.0f) ? alert.lifeTime : 1.0f;
            ImGui::SetNextWindowPos(ImVec2(viewSize.x - 420, currentY), ImGuiCond_Always);
            ImGui::SetNextWindowSize(ImVec2(400, 0));
            ImGui::SetNextWindowBgAlpha(alpha * 0.9f);

            ImGui::PushStyleColor(ImGuiCol_Border, Ratt1fy::AccentColor);
            ImGui::Begin((std::string("##alert_") + alert.time).c_str(), nullptr, ImGuiWindowFlags_NoDecoration | ImGuiWindowFlags_AlwaysAutoResize | ImGuiWindowFlags_NoFocusOnAppearing);

            ImGui::TextColored(Ratt1fy::AccentColor, "THREAT DETECTED");
            ImGui::TextWrapped("%s", alert.message.c_str());

            ImGui::End();
            ImGui::PopStyleColor();

            alert.lifeTime -= dt;
            currentY += ImGui::GetWindowHeight() + 15.0f;
        }
    }
}

void RenderRattifyUI(ImFont* titleFont) {
    ImGuiIO& io = ImGui::GetIO();
    ImDrawList* draw = ImGui::GetBackgroundDrawList();

    ApplySmoothStyle();

    // Затемнение фона
    g_OverlayOpacity = MathLerp(g_OverlayOpacity, 180.0f, io.DeltaTime * 4.0f);
    draw->AddRectFilled(ImVec2(0, 0), io.DisplaySize, IM_COL32(0, 0, 0, (int)g_OverlayOpacity));

    ImGui::SetNextWindowSize(ImVec2(850, 550));
    ImGui::SetNextWindowPos(ImVec2((io.DisplaySize.x - 850) / 2, (io.DisplaySize.y - 550) / 2), ImGuiCond_Always);

    ImGui::Begin("Ratt1fy Main", nullptr, ImGuiWindowFlags_NoDecoration);
    {
        // Левый Сайдбар
        ImGui::BeginChild("Sidebar", ImVec2(220, 0), true);
        {
            ImGui::SetCursorPos(ImVec2(30, 40));
            if (titleFont) ImGui::PushFont(titleFont);
            ImGui::TextColored(Ratt1fy::AccentColor, "RATT1FY");
            if (titleFont) ImGui::PopFont();

            ImGui::SetCursorPosY(120);
            const char* tabs[] = { "DASHBOARD", "LOGS", "SETTINGS", "EXIT" };
            for (int i = 0; i < 4; i++) {
                if (ImGui::Selectable(tabs[i], g_ActiveTab == i, 0, ImVec2(160, 45))) {
                    if (i == 3) exit(0);
                    g_ActiveTab = i;
                }
                ImGui::Spacing();
            }
        }
        ImGui::EndChild();

        ImGui::SameLine();

        // Основная область
        ImGui::BeginChild("MainArea", ImVec2(0, 0), false);
        {
            ImGui::SetCursorPos(ImVec2(25, 30));
            if (g_ActiveTab == 0) {
                ImGui::Text("STATUS:"); ImGui::SameLine();
                ImGui::TextColored(g_MonitorRunning ? Ratt1fy::AccentColor : ImVec4(1, 0, 0, 1), g_MonitorRunning ? "ACTIVE" : "DISABLED");

                ImGui::SetCursorPosY(100);
                if (ImGui::Button(g_MonitorRunning ? "STOP ENGINE" : "START ENGINE", ImVec2(280, 60))) {
                    g_MonitorRunning = !g_MonitorRunning;
                    if (g_Monitor) g_MonitorRunning ? g_Monitor->Start() : g_Monitor->Stop();
                }

                ImGui::SetCursorPosY(190);
                ImGui::Checkbox("Auto-Block Malicious Processes", &g_BlockingEnabled);
                if (g_Monitor) g_Monitor->enableBlocking = g_BlockingEnabled;
            }
            else if (g_ActiveTab == 1) {
                ImGui::Text("RECENT ACTIVITY");
                ImGui::Separator();
                ImGui::BeginChild("LogScroll", ImVec2(0, 0), false);
                std::lock_guard<std::mutex> lock(g_AlertMutex);
                for (auto& alert : g_Alerts) {
                    ImGui::TextColored(Ratt1fy::AccentColor, "[%s]", alert.time.c_str());
                    ImGui::SameLine(); ImGui::TextWrapped("%s", alert.message.c_str());
                }
                ImGui::EndChild();
            }
        }
        ImGui::EndChild();
    }
    ImGui::End();

    DrawNotifications();
}

LRESULT CALLBACK WndProc(HWND hWnd, UINT msg, WPARAM wParam, LPARAM lParam) {
    if (ImGui_ImplWin32_WndProcHandler(hWnd, msg, wParam, lParam)) return true;
    if (msg == WM_DESTROY) { PostQuitMessage(0); return 0; }
    return DefWindowProc(hWnd, msg, wParam, lParam);
}

int main() {
    WNDCLASSEX wc = { sizeof(WNDCLASSEX), CS_CLASSDC, WndProc, 0L, 0L, GetModuleHandle(NULL), NULL, NULL, NULL, NULL, "RattifyClass", NULL };
    RegisterClassEx(&wc);
    HWND hwnd = CreateWindowEx(WS_EX_TOPMOST, wc.lpszClassName, "Ratt1fy Guard", WS_POPUP, 0, 0, GetSystemMetrics(SM_CXSCREEN), GetSystemMetrics(SM_CYSCREEN), NULL, NULL, wc.hInstance, NULL);

    HDC hdc = GetDC(hwnd);
    PIXELFORMATDESCRIPTOR pfd = { sizeof(pfd), 1, PFD_DRAW_TO_WINDOW | PFD_SUPPORT_OPENGL | PFD_DOUBLEBUFFER, PFD_TYPE_RGBA, 32 };
    SetPixelFormat(hdc, ChoosePixelFormat(hdc, &pfd), &pfd);
    HGLRC hrc = wglCreateContext(hdc); wglMakeCurrent(hdc, hrc);

    ShowWindow(hwnd, SW_SHOWDEFAULT);

    IMGUI_CHECKVERSION();
    ImGui::CreateContext();
    ImGuiIO& io = ImGui::GetIO();
    ImFont* titleFont = io.Fonts->AddFontFromFileTTF("C:\\Windows\\Fonts\\segoeuib.ttf", 32.0f);

    ImGui_ImplWin32_Init(hwnd);
    ImGui_ImplOpenGL3_Init("#version 130");

    RealTimeMonitor monitor;
    g_Monitor = &monitor;

    MSG msg = {};
    while (msg.message != WM_QUIT) {
        if (PeekMessage(&msg, 0, 0, 0, PM_REMOVE)) {
            TranslateMessage(&msg); DispatchMessage(&msg);
            continue;
        }

        ImGui_ImplOpenGL3_NewFrame();
        ImGui_ImplWin32_NewFrame();
        ImGui::NewFrame();

        RenderRattifyUI(titleFont);

        ImGui::Render();
        glViewport(0, 0, (int)io.DisplaySize.x, (int)io.DisplaySize.y);
        glClearColor(0, 0, 0, 0);
        glClear(GL_COLOR_BUFFER_BIT);
        ImGui_ImplOpenGL3_RenderDrawData(ImGui::GetDrawData());
        SwapBuffers(hdc);
    }

    return 0;
}