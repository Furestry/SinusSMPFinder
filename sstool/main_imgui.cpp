#include <cstdint>
#include <Windows.h>
#include <psapi.h>
#include <tlhelp32.h>
#include <string>
#include <vector>
#include <string_view>
#include <algorithm>
#include <cctype>
#include <chrono>
#include <iomanip>
#include <sstream>
#include <thread>
#include <cstdlib>
#include <ctime>
#include <winioctl.h>
#include <fileapi.h>
#include <filesystem>
#include <winternl.h>
#include <ntstatus.h>
#include <tuple>

#include "imgui.h"
#include "imgui_impl_win32.h"
#include "imgui_impl_dx11.h"
#include <d3d11.h>
#include <tchar.h>
#include <dwmapi.h>
#include "font_data.h"
#include "no_strings.hpp"

constexpr auto encryptedPatterns = std::tuple{
    #include "patterns.inc"
};

static ID3D11Device* g_pd3dDevice = nullptr;
static ID3D11DeviceContext* g_pd3dDeviceContext = nullptr;
static IDXGISwapChain* g_pSwapChain = nullptr;
static ID3D11RenderTargetView* g_mainRenderTargetView = nullptr;

const std::vector<std::string> memPatterns = []() {
    std::vector<std::string> result;
    std::apply([&](const auto&... es) {
        (result.push_back(es.decrypt()), ...);
    }, encryptedPatterns);
    return result;
}();

std::string title = "SinusSMP Finder v2.0";
std::string scanResults = "";
float scanProgress = 0.0f;
bool isScanning = false;
int totalCheatsFound = 0;

struct JarChange {
    std::string fileName;
    std::string changeType;
    FILETIME changeTime;
};

std::vector<JarChange> jarChanges;
std::string journalStatus = "";
FILETIME minecraftStartTime = {0};

struct Snowflake {
    float x, y, speed, size;
};

std::vector<Snowflake> snowflakes;

bool CreateDeviceD3D(HWND hWnd);
void CleanupDeviceD3D();
void CreateRenderTarget();
void CleanupRenderTarget();
LRESULT WINAPI WndProc(HWND hWnd, UINT msg, WPARAM wParam, LPARAM lParam);
void AppendToResults(const std::string& text);
void UpdateProgress(float percentage);
std::vector<void*> pattern_scan(HANDLE hProcess, const std::vector<std::string>& patterns, DWORD pid);
void CheckProcessesByName(const std::string& processName);
FILETIME GetMinecraftStartTime();
void CheckUSNJournal();
bool IsJournalCleared();
std::string FormatFileTime(const FILETIME& ft);
void PerformScan();

void InitSnow() {
    snowflakes.clear();
    for (int i = 0; i < 50; i++) {
        Snowflake flake;
        flake.x = static_cast<float>(rand() % 500);
        flake.y = static_cast<float>(rand() % 500);
        flake.speed = 0.5f + static_cast<float>(rand() % 20) / 20.0f;
        flake.size = 2.0f + static_cast<float>(rand() % 4);
        snowflakes.push_back(flake);
    }
}

void UpdateSnow() {
    for (auto& flake : snowflakes) {
        flake.y += flake.speed;
        if (flake.y > 500) {
            flake.y = -10;
            flake.x = static_cast<float>(rand() % 500);
        }
    }
}

void DrawSnow() {
    ImDrawList* draw_list = ImGui::GetWindowDrawList();
    ImVec2 canvas_pos = ImGui::GetWindowPos();

    for (const auto& flake : snowflakes) {
        ImVec2 pos(canvas_pos.x + flake.x, canvas_pos.y + flake.y);
        draw_list->AddCircleFilled(pos, flake.size, IM_COL32(255, 255, 255, 180));
    }
}

int main(int, char**) {
    HICON hIcon = LoadIcon(GetModuleHandle(nullptr), MAKEINTRESOURCE(101));
    WNDCLASSEX wc = {
        sizeof(WNDCLASSEX), CS_CLASSDC, WndProc, 0L, 0L,
        GetModuleHandle(nullptr), hIcon, hIcon, nullptr, nullptr,
        _T("SinusSMPFinder"), nullptr
    };

    std::wstring wtitle(title.begin(), title.end());

    ::RegisterClassEx(&wc);
    HWND hwnd = ::CreateWindow(
        wc.lpszClassName, wtitle.c_str(),
        WS_OVERLAPPEDWINDOW & ~WS_MAXIMIZEBOX & ~WS_THICKFRAME,
        100, 100, 520, 540, nullptr, nullptr, wc.hInstance, nullptr
    );

    BOOL USE_DARK_MODE = TRUE;
    DwmSetWindowAttribute(hwnd, 20, &USE_DARK_MODE, sizeof(USE_DARK_MODE));

    if (!CreateDeviceD3D(hwnd)) {
        CleanupDeviceD3D();
        ::UnregisterClass(wc.lpszClassName, wc.hInstance);
        return 1;
    }

    ::ShowWindow(hwnd, SW_SHOWDEFAULT);
    ::UpdateWindow(hwnd);

    IMGUI_CHECKVERSION();
    ImGui::CreateContext();
    ImGuiIO& io = ImGui::GetIO();
    (void)io;
    io.ConfigFlags |= ImGuiConfigFlags_NavEnableKeyboard;
    io.Fonts->AddFontFromMemoryTTF((void*)bungee_font_data, bungee_font_size, 16.0f);
    io.IniFilename = nullptr;

    ImGui::StyleColorsDark();
    ImGuiStyle& style = ImGui::GetStyle();

    style.WindowRounding = 8.0f;
    style.FrameRounding = 4.0f;
    style.GrabRounding = 4.0f;
    style.ScrollbarRounding = 4.0f;
    style.WindowPadding = ImVec2(10, 10);
    style.FramePadding = ImVec2(8, 4);
    style.ItemSpacing = ImVec2(8, 6);
    style.WindowBorderSize = 0.0f;
    style.FrameBorderSize = 0.0f;
    style.ChildBorderSize = 0.0f;
    style.PopupBorderSize = 0.0f;

    style.Colors[ImGuiCol_WindowBg] = ImVec4(0.1f, 0.1f, 0.1f, 1.0f);
    style.Colors[ImGuiCol_FrameBg] = ImVec4(0.2f, 0.2f, 0.2f, 1.0f);
    style.Colors[ImGuiCol_FrameBgHovered] = ImVec4(0.3f, 0.3f, 0.3f, 1.0f);
    style.Colors[ImGuiCol_FrameBgActive] = ImVec4(0.4f, 0.4f, 0.4f, 1.0f);
    style.Colors[ImGuiCol_Button] = ImVec4(0.8f, 0.2f, 0.2f, 1.0f);
    style.Colors[ImGuiCol_ButtonHovered] = ImVec4(0.9f, 0.3f, 0.3f, 1.0f);
    style.Colors[ImGuiCol_ButtonActive] = ImVec4(0.7f, 0.1f, 0.1f, 1.0f);
    style.Colors[ImGuiCol_Header] = ImVec4(0.8f, 0.2f, 0.2f, 0.8f);
    style.Colors[ImGuiCol_HeaderHovered] = ImVec4(0.9f, 0.3f, 0.3f, 0.8f);
    style.Colors[ImGuiCol_HeaderActive] = ImVec4(0.7f, 0.1f, 0.1f, 1.0f);
    style.Colors[ImGuiCol_Border] = ImVec4(0.0f, 0.0f, 0.0f, 1.0f);
    style.Colors[ImGuiCol_BorderShadow] = ImVec4(0.0f, 0.0f, 0.0f, 1.0f);

    ImGui_ImplWin32_Init(hwnd);
    ImGui_ImplDX11_Init(g_pd3dDevice, g_pd3dDeviceContext);

    srand(static_cast<unsigned>(time(nullptr)));
    InitSnow();

    MSG msg;
    ZeroMemory(&msg, sizeof(msg));

    while (msg.message != WM_QUIT) {
        if (::PeekMessage(&msg, nullptr, 0U, 0U, PM_REMOVE)) {
            ::TranslateMessage(&msg);
            ::DispatchMessage(&msg);
            continue;
        }

        ImGui_ImplDX11_NewFrame();
        ImGui_ImplWin32_NewFrame();
        ImGui::NewFrame();

        ImGui::SetNextWindowPos(ImVec2(0, 0));
        ImGui::SetNextWindowSize(ImVec2(500, 500));

        ImGui::Begin("SinusSMP Finder", nullptr,
            ImGuiWindowFlags_NoResize | ImGuiWindowFlags_NoMove |
            ImGuiWindowFlags_NoCollapse | ImGuiWindowFlags_NoTitleBar
        );

        UpdateSnow();
        DrawSnow();

        ImGui::SetCursorPosX((ImGui::GetWindowWidth() - ImGui::CalcTextSize(title.c_str()).x) * 0.5f);
        ImGui::Text(title.c_str());

        ImGui::Spacing();
        ImGui::Separator();
        ImGui::Spacing();
        ImGui::Spacing();
        ImGui::Spacing();

        if (!isScanning) {
            ImGui::SetCursorPosX((ImGui::GetWindowWidth() - 140) * 0.5f);
            if (ImGui::Button("START SCAN", ImVec2(140, 40))) {
                std::thread([]() {
                    isScanning = true;
                    PerformScan();
                    isScanning = false;
                }).detach();
            }
        } else {
            ImGui::ProgressBar(scanProgress, ImVec2(-1, 30));
        }

        ImGui::Spacing();

        if (!scanResults.empty() && !isScanning) {
            ImGui::Spacing();
            ImGui::Spacing();

            if (totalCheatsFound > 0) {
                ImGui::PushStyleColor(ImGuiCol_Text, ImVec4(1.0f, 0.2f, 0.2f, 1.0f));
                ImGui::SetCursorPosX((ImGui::GetWindowWidth() - ImGui::CalcTextSize("HACKS").x) * 0.5f);
                ImGui::Text("HACKS");
                ImGui::PopStyleColor();
            } else {
                ImGui::PushStyleColor(ImGuiCol_Text, ImVec4(0.2f, 1.0f, 0.2f, 1.0f));
                ImGui::SetCursorPosX((ImGui::GetWindowWidth() - ImGui::CalcTextSize("CLEAN").x) * 0.5f);
                ImGui::Text("CLEAN");
                ImGui::PopStyleColor();
            }

            ImGui::Spacing();
            ImGui::BeginChild("ScrollingRegion",
                ImVec2(0, -ImGui::GetFrameHeightWithSpacing() * 2),
                true, ImGuiWindowFlags_HorizontalScrollbar
            );

            ImGui::TextWrapped("%s", scanResults.c_str());

            if (!journalStatus.empty()) {
                ImGui::Separator();
                if (journalStatus == "JTRACE HAS BEEN CLEARED") {
                    ImGui::PushStyleColor(ImGuiCol_Text, ImVec4(1.0f, 0.2f, 0.2f, 1.0f));
                    ImGui::TextWrapped("%s", journalStatus.c_str());
                    ImGui::PopStyleColor();
                } else if (journalStatus == "JTRACE LEGIT") {
                    ImGui::PushStyleColor(ImGuiCol_Text, ImVec4(0.2f, 1.0f, 0.2f, 1.0f));
                    ImGui::TextWrapped("%s", journalStatus.c_str());
                    ImGui::PopStyleColor();
                } else {
                    ImGui::TextWrapped("%s", journalStatus.c_str());
                }
            }

            if (!jarChanges.empty()) {
                ImGui::Separator();
                ImGui::PushStyleColor(ImGuiCol_Text, ImVec4(1.0f, 0.8f, 0.0f, 1.0f));
                ImGui::TextWrapped("JAR File Changes After Minecraft Start:");
                ImGui::PopStyleColor();

                for (const auto& change : jarChanges) {
                    ImGui::PushStyleColor(ImGuiCol_Text, ImVec4(1.0f, 0.6f, 0.2f, 1.0f));
                    ImGui::TextWrapped("[%s] %s: %s",
                        FormatFileTime(change.changeTime).c_str(),
                        change.changeType.c_str(),
                        change.fileName.c_str()
                    );
                    ImGui::PopStyleColor();
                }
            }

            ImGui::EndChild();
        }

        ImGui::Separator();
        ImGui::Spacing();

        std::string createdBy = "Created by luvvllx";
        std::string enhancedBy = "Enhanced and maintained by Sevler";

        ImGui::SetCursorPosX((ImGui::GetWindowWidth() - ImGui::CalcTextSize(createdBy.c_str()).x) * 0.5f);
        ImGui::Text(createdBy.c_str());
        ImGui::SetCursorPosX((ImGui::GetWindowWidth() - ImGui::CalcTextSize(enhancedBy.c_str()).x) * 0.5f);
        ImGui::Text(enhancedBy.c_str());
        ImGui::End();

        ImGui::Render();
        const float clear_color_with_alpha[4] = { 0.1f, 0.1f, 0.1f, 1.0f };
        g_pd3dDeviceContext->OMSetRenderTargets(1, &g_mainRenderTargetView, nullptr);
        g_pd3dDeviceContext->ClearRenderTargetView(g_mainRenderTargetView, clear_color_with_alpha);
        ImGui_ImplDX11_RenderDrawData(ImGui::GetDrawData());

        g_pSwapChain->Present(1, 0);
    }

    // Cleanup
    ImGui_ImplDX11_Shutdown();
    ImGui_ImplWin32_Shutdown();
    ImGui::DestroyContext();

    CleanupDeviceD3D();
    ::DestroyWindow(hwnd);
    ::UnregisterClass(wc.lpszClassName, wc.hInstance);

    return 0;
}

bool CreateDeviceD3D(HWND hWnd) {
    DXGI_SWAP_CHAIN_DESC sd;
    ZeroMemory(&sd, sizeof(sd));
    sd.BufferCount = 2;
    sd.BufferDesc.Width = 0;
    sd.BufferDesc.Height = 0;
    sd.BufferDesc.Format = DXGI_FORMAT_R8G8B8A8_UNORM;
    sd.BufferDesc.RefreshRate.Numerator = 60;
    sd.BufferDesc.RefreshRate.Denominator = 1;
    sd.Flags = DXGI_SWAP_CHAIN_FLAG_ALLOW_MODE_SWITCH;
    sd.BufferUsage = DXGI_USAGE_RENDER_TARGET_OUTPUT;
    sd.OutputWindow = hWnd;
    sd.SampleDesc.Count = 1;
    sd.SampleDesc.Quality = 0;
    sd.Windowed = TRUE;
    sd.SwapEffect = DXGI_SWAP_EFFECT_DISCARD;

    UINT createDeviceFlags = 0;
    D3D_FEATURE_LEVEL featureLevel;
    const D3D_FEATURE_LEVEL featureLevelArray[2] = {
        D3D_FEATURE_LEVEL_11_0, D3D_FEATURE_LEVEL_10_0,
    };

    HRESULT res = D3D11CreateDeviceAndSwapChain(
        nullptr, D3D_DRIVER_TYPE_HARDWARE, nullptr, createDeviceFlags,
        featureLevelArray, 2, D3D11_SDK_VERSION, &sd, &g_pSwapChain,
        &g_pd3dDevice, &featureLevel, &g_pd3dDeviceContext
    );

    if (res == DXGI_ERROR_UNSUPPORTED)
        res = D3D11CreateDeviceAndSwapChain(
            nullptr, D3D_DRIVER_TYPE_WARP, nullptr, createDeviceFlags,
            featureLevelArray, 2, D3D11_SDK_VERSION, &sd, &g_pSwapChain,
            &g_pd3dDevice, &featureLevel, &g_pd3dDeviceContext
        );

    if (res != S_OK)
        return false;

    CreateRenderTarget();
    return true;
}

void CleanupDeviceD3D() {
    CleanupRenderTarget();
    if (g_pSwapChain) { g_pSwapChain->Release(); g_pSwapChain = nullptr; }
    if (g_pd3dDeviceContext) { g_pd3dDeviceContext->Release(); g_pd3dDeviceContext = nullptr; }
    if (g_pd3dDevice) { g_pd3dDevice->Release(); g_pd3dDevice = nullptr; }
}

void CreateRenderTarget() {
    ID3D11Texture2D* pBackBuffer;
    g_pSwapChain->GetBuffer(0, IID_PPV_ARGS(&pBackBuffer));
    g_pd3dDevice->CreateRenderTargetView(pBackBuffer, nullptr, &g_mainRenderTargetView);
    pBackBuffer->Release();
}

void CleanupRenderTarget() {
    if (g_mainRenderTargetView) {
        g_mainRenderTargetView->Release();
        g_mainRenderTargetView = nullptr;
    }
}

extern IMGUI_IMPL_API LRESULT ImGui_ImplWin32_WndProcHandler(HWND hWnd, UINT msg, WPARAM wParam, LPARAM lParam);

LRESULT WINAPI WndProc(HWND hWnd, UINT msg, WPARAM wParam, LPARAM lParam) {
    if (ImGui_ImplWin32_WndProcHandler(hWnd, msg, wParam, lParam))
        return true;

    switch (msg) {
    case WM_SIZE:
        if (g_pd3dDevice != nullptr && wParam != SIZE_MINIMIZED) {
            CleanupRenderTarget();
            g_pSwapChain->ResizeBuffers(0, (UINT)LOWORD(lParam), (UINT)HIWORD(lParam), DXGI_FORMAT_UNKNOWN, 0);
            CreateRenderTarget();
        }
        return 0;

    case WM_SYSCOMMAND:
        if ((wParam & 0xfff0) == SC_KEYMENU)
            return 0;
        break;

    case WM_DESTROY:
        ::PostQuitMessage(0);
        return 0;
    }

    return ::DefWindowProc(hWnd, msg, wParam, lParam);
}

void AppendToResults(const std::string& text) {
    scanResults += text;
}

void UpdateProgress(float percentage) {
    scanProgress = percentage / 100.0f;
}

void PerformScan() {
    scanResults = "";
    scanProgress = 0.0f;
    totalCheatsFound = 0;
    jarChanges.clear();
    journalStatus = "";

    minecraftStartTime = GetMinecraftStartTime();
    CheckProcessesByName("javaw.exe");

    if (minecraftStartTime.dwLowDateTime != 0 || minecraftStartTime.dwHighDateTime != 0) {
        CheckUSNJournal();
    }

    scanProgress = 1.0f;
}

void CheckProcessesByName(const std::string& processName) {
    PROCESSENTRY32 pe32{ sizeof(PROCESSENTRY32) };
    HANDLE hSnapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);

    if (Process32First(hSnapshot, &pe32)) {
        do {
            if (lstrcmp(pe32.szExeFile, _T("javaw.exe")) == 0) {
                HANDLE hProcess = OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, FALSE, pe32.th32ProcessID);
                if (hProcess) {
                    auto results = pattern_scan(hProcess, memPatterns, pe32.th32ProcessID);
                    totalCheatsFound += results.size();

                    std::stringstream ss;
                    ss << "Found " << results.size() << " cheats\n";

                    if (minecraftStartTime.dwLowDateTime != 0 || minecraftStartTime.dwHighDateTime != 0) {
                        ss << "Minecraft started at: " << FormatFileTime(minecraftStartTime) << "\n";
                    }
                    AppendToResults(ss.str());

                    CloseHandle(hProcess);
                }
            }
        } while (Process32Next(hSnapshot, &pe32));
    }

    CloseHandle(hSnapshot);
}

std::vector<void*> pattern_scan(HANDLE hProcess, const std::vector<std::string>& patterns, DWORD pid) {
    SYSTEM_INFO sys_info;
    GetSystemInfo(&sys_info);

    std::vector<void*> results;
    std::vector<std::string> lower_patterns;
    lower_patterns.reserve(patterns.size());

    for (const auto& pattern : patterns) {
        std::string lower(pattern);
        std::transform(lower.begin(), lower.end(), lower.begin(),
            [](unsigned char c) { return std::tolower(c); });
        lower_patterns.emplace_back(std::move(lower));
    }

    size_t total_regions = 0;
    size_t scanned_regions = 0;
    uint8_t* count_address = static_cast<uint8_t*>(sys_info.lpMinimumApplicationAddress);

    while (count_address < sys_info.lpMaximumApplicationAddress) {
        MEMORY_BASIC_INFORMATION memInfo;
        if (!VirtualQueryEx(hProcess, count_address, &memInfo, sizeof(memInfo))) {
            break;
        }
        total_regions++;
        count_address = static_cast<uint8_t*>(memInfo.BaseAddress) + memInfo.RegionSize;
    }

    uint8_t* address = static_cast<uint8_t*>(sys_info.lpMinimumApplicationAddress);
    MEMORY_BASIC_INFORMATION memInfo;

    while (address < sys_info.lpMaximumApplicationAddress) {
        if (!VirtualQueryEx(hProcess, address, &memInfo, sizeof(memInfo))) {
            break;
        }

        scanned_regions++;
        float progress = static_cast<float>(scanned_regions) / total_regions;
        UpdateProgress(progress * 100);

        if (memInfo.State == MEM_COMMIT &&
            (memInfo.Protect & (PAGE_READWRITE | PAGE_EXECUTE_READWRITE))) {

            std::vector<uint8_t> buffer(memInfo.RegionSize);
            SIZE_T bytesRead;

            if (ReadProcessMemory(hProcess, memInfo.BaseAddress, buffer.data(), buffer.size(), &bytesRead)) {
                std::string_view view(reinterpret_cast<char*>(buffer.data()), bytesRead);
                std::string lower_view;
                lower_view.reserve(view.size());

                for (char c : view) {
                    lower_view.push_back(std::tolower(static_cast<unsigned char>(c)));
                }

                for (size_t i = 0; i < patterns.size(); ++i) {
                    size_t pos = 0;
                    while ((pos = lower_view.find(lower_patterns[i], pos)) != std::string::npos) {
                        void* found = static_cast<uint8_t*>(memInfo.BaseAddress) + pos;
                        results.push_back(found);
                        pos += patterns[i].size();
                    }
                }
            }
        }

        address = static_cast<uint8_t*>(memInfo.BaseAddress) + memInfo.RegionSize;
    }

    return results;
}

FILETIME GetMinecraftStartTime() {
    FILETIME startTime = {0};
    PROCESSENTRY32 pe32{ sizeof(PROCESSENTRY32) };
    HANDLE hSnapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);

    if (Process32First(hSnapshot, &pe32)) {
        do {
            if (lstrcmp(pe32.szExeFile, _T("javaw.exe")) == 0) {
                HANDLE hProcess = OpenProcess(PROCESS_QUERY_INFORMATION, FALSE, pe32.th32ProcessID);
                if (hProcess) {
                    FILETIME creationTime, exitTime, kernelTime, userTime;
                    if (GetProcessTimes(hProcess, &creationTime, &exitTime, &kernelTime, &userTime)) {
                        startTime = creationTime;
                    }
                    CloseHandle(hProcess);
                    break;
                }
            }
        } while (Process32Next(hSnapshot, &pe32));
    }

    CloseHandle(hSnapshot);
    return startTime;
}

std::string FormatFileTime(const FILETIME& ft) {
    SYSTEMTIME utc_st, local_st;
    FileTimeToSystemTime(&ft, &utc_st);
    SystemTimeToTzSpecificLocalTime(nullptr, &utc_st, &local_st);

    char buffer[256];
    sprintf(buffer, "%02d/%02d/%04d %02d:%02d:%02d",
        local_st.wDay, local_st.wMonth, local_st.wYear,
        local_st.wHour, local_st.wMinute, local_st.wSecond);

    return std::string(buffer);
}

void CheckUSNJournal() {
    HANDLE hVolume = CreateFileA("\\\\.\\C:", GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, 0, nullptr);
    if (hVolume == INVALID_HANDLE_VALUE) {
        journalStatus = "Cannot access USN Journal";
        return;
    }

    USN_JOURNAL_DATA journalData;
    DWORD bytesReturned;

    if (!DeviceIoControl(hVolume, FSCTL_QUERY_USN_JOURNAL, nullptr, 0, &journalData, sizeof(journalData), &bytesReturned, nullptr)) {
        journalStatus = "USN Journal not available";
        CloseHandle(hVolume);
        return;
    }

    READ_USN_JOURNAL_DATA readData = {0};
    readData.StartUsn = journalData.FirstUsn;
    readData.ReasonMask = USN_REASON_FILE_DELETE | USN_REASON_RENAME_OLD_NAME | USN_REASON_RENAME_NEW_NAME;
    readData.ReturnOnlyOnClose = FALSE;
    readData.Timeout = 0;
    readData.BytesToWaitFor = 0;
    readData.UsnJournalID = journalData.UsnJournalID;

    BYTE buffer[4096];
    jarChanges.clear();

    while (DeviceIoControl(hVolume, FSCTL_READ_USN_JOURNAL, &readData, sizeof(readData), buffer, sizeof(buffer), &bytesReturned, nullptr)) {
        if (bytesReturned == sizeof(USN)) break;

        PUSN_RECORD usnRecord = (PUSN_RECORD)((PBYTE)buffer + sizeof(USN));

        while ((PBYTE)usnRecord < (PBYTE)buffer + bytesReturned) {
            if (usnRecord->TimeStamp.QuadPart >= ((ULARGE_INTEGER*)&minecraftStartTime)->QuadPart) {
                std::wstring fileName((WCHAR*)((PBYTE)usnRecord + usnRecord->FileNameOffset), usnRecord->FileNameLength / sizeof(WCHAR));
                std::string fileNameA(fileName.begin(), fileName.end());

                if (fileNameA.find(".jar") != std::string::npos) {
                    JarChange change;
                    change.fileName = fileNameA;
                    change.changeTime = *(FILETIME*)&usnRecord->TimeStamp;

                    if (usnRecord->Reason & USN_REASON_FILE_DELETE) {
                        change.changeType = "DELETED";
                    } else if (usnRecord->Reason & USN_REASON_RENAME_OLD_NAME) {
                        change.changeType = "RENAMED/MOVED";
                    } else if (usnRecord->Reason & USN_REASON_RENAME_NEW_NAME) {
                        change.changeType = "RENAMED TO";
                    }

                    jarChanges.push_back(change);
                }
            }
            usnRecord = (PUSN_RECORD)((PBYTE)usnRecord + usnRecord->RecordLength);
        }
        readData.StartUsn = *(USN*)buffer;
    }

    if (IsJournalCleared()) {
        journalStatus = "JTRACE HAS BEEN CLEARED";
    } else {
        journalStatus = "JTRACE LEGIT";
    }

    CloseHandle(hVolume);
}

bool IsJournalCleared() {
    HANDLE hVolume = CreateFileA("\\\\.\\C:", GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, 0, nullptr);
    if (hVolume == INVALID_HANDLE_VALUE) return false;

    USN_JOURNAL_DATA journalData;
    DWORD bytesReturned;
    bool cleared = false;

    if (DeviceIoControl(hVolume, FSCTL_QUERY_USN_JOURNAL, nullptr, 0, &journalData, sizeof(journalData), &bytesReturned, nullptr)) {
        ULARGE_INTEGER mcTime;
        mcTime.LowPart = minecraftStartTime.dwLowDateTime;
        mcTime.HighPart = minecraftStartTime.dwHighDateTime;

        if (journalData.FirstUsn > mcTime.QuadPart) {
            cleared = true;
        }
    }

    CloseHandle(hVolume);
    return cleared;
}