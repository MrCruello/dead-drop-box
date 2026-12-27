/* Starts the bundled Java runtime with an application jar. Built twice per app: with a window (GUI) and as a console
   tool. JAR and TITLE come from build.sh. */
#include <windows.h>
#include <stdio.h>
#include <wchar.h>

#ifdef CONSOLE
#define JAVA L"java.exe"
#else
#define JAVA L"javaw.exe"
#endif
#define LIMIT 32767

static int fail(const wchar_t *text) {
#ifdef CONSOLE
    fwprintf(stderr, L"%ls\n", text);
#else
    MessageBoxW(NULL, text, TITLE, MB_ICONERROR);
#endif
    return 1;
}

/* The part of the command line after the program name, with its original quoting. */
static const wchar_t *arguments(void) {
    const wchar_t *p = GetCommandLineW();
    int quoted = 0;
    for (; *p && (quoted || (*p != L' ' && *p != L'\t')); p++) {
        if (*p == L'"') quoted = !quoted;
    }
    while (*p == L' ' || *p == L'\t') p++;
    return p;
}

#ifdef CONSOLE
static BOOL WINAPI let_java_handle_it(DWORD event) {
    (void) event;
    return TRUE;
}
#endif

int wmain(void) {
    static wchar_t dir[LIMIT], java[LIMIT], command[LIMIT];
    DWORD n = GetModuleFileNameW(NULL, dir, LIMIT);
    wchar_t *slash = n > 0 && n < LIMIT ? wcsrchr(dir, L'\\') : NULL;
    if (!slash) return fail(L"Cannot find the program folder.");
    *slash = 0;
    if (_snwprintf(java, LIMIT - 1, L"%ls\\runtime\\bin\\" JAVA, dir) < 0
        || _snwprintf(command, LIMIT - 1, L"\"%ls\" -jar \"%ls\\lib\\" JAR L"\" %ls", java, dir, arguments()) < 0) {
        return fail(L"The command line is too long.");
    }
    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    ZeroMemory(&si, sizeof si);
    si.cb = sizeof si;
#ifdef CONSOLE
    SetConsoleCtrlHandler(let_java_handle_it, TRUE);
#endif
    if (!CreateProcessW(java, command, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi)) {
        return fail(L"Cannot start the program. Please install or unpack it again.");
    }
    DWORD code = 0;
#ifdef CONSOLE
    WaitForSingleObject(pi.hProcess, INFINITE);
    GetExitCodeProcess(pi.hProcess, &code);
#endif
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return (int) code;
}

#ifndef CONSOLE
int WINAPI wWinMain(HINSTANCE a, HINSTANCE b, PWSTR c, int d) {
    (void) a; (void) b; (void) c; (void) d;
    return wmain();
}
#endif
