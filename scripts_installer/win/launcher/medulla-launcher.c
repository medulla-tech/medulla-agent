/*
 * SPDX-FileCopyrightText: 2026 NATSU SAS (Medulla-Tech)
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * Lanceur natif de l'agent Medulla pour Windows.
 *
 * Remplace l'ancienne copie renommée de python.exe (medulla.exe), que les EDR
 * détectent comme « binaire renommé ». Ce lanceur est un vrai exécutable
 * Medulla (OriginalFilename = medulla.exe, éditeur NATSU SAS, signé
 * Authenticode) qui charge l'interpréteur Python installé à côté de lui et
 * lui passe la ligne de commande telle quelle (Py_Main).
 *
 *   medulla.exe   : sous-système console, utilisé par le service
 *   medullaw.exe  : sous-système fenêtré (MEDULLA_GUI), pour notifications et kiosk
 *
 * medulla.exe --service [nom] : hôte du service Windows de l'agent, à la place
 * de pythonservice.exe (pywin32, non signé). Démarre l'agent
 * (medulla.exe <agent>\launcher.py -t machine), le relance s'il s'arrête,
 * et arrête toute son arborescence de processus à l'arrêt du service.
 *
 * Sécurité :
 *   - la DLL Python est chargée par chemin absolu depuis le dossier du lanceur,
 *     jamais via le dossier courant ou le PATH (pas de détournement de DLL) ;
 *   - le dossier courant est retiré de la recherche des DLL avant tout chargement ;
 */

#define WIN32_LEAN_AND_MEAN
#ifndef UNICODE
#define UNICODE
#endif
#ifndef _UNICODE
#define _UNICODE
#endif
#include <windows.h>
#include <tlhelp32.h>
#include <stdio.h>
#include <stdlib.h>
#include <wchar.h>

#ifndef LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR
#define LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR 0x00000100
#endif
#ifndef LOAD_LIBRARY_SEARCH_SYSTEM32
#define LOAD_LIBRARY_SEARCH_SYSTEM32 0x00000800
#endif

#define EXIT_NO_PYTHON 9009
#define PATH_MAX_W 32768

typedef int(__cdecl *py_main_t)(int, wchar_t **);

static void report(const wchar_t *msg)
{
    OutputDebugStringW(msg);
#ifndef MEDULLA_GUI
    fwprintf(stderr, L"%ls\n", msg);
#endif
}

/* Cherche pythonXY.dll (et non python3.dll, simple redirection) dans dir.
 * S'il y en a plusieurs (restes d'une ancienne version), la plus récente
 * est retenue : python314.dll plutôt que python311.dll. */
static HMODULE load_python(const wchar_t *dir)
{
    static wchar_t pattern[PATH_MAX_W];
    static wchar_t path[PATH_MAX_W];
    static wchar_t best_name[MAX_PATH];
    WIN32_FIND_DATAW fd;
    HANDLE find;
    HMODULE mod;
    long best = -1;

    if (_snwprintf(pattern, PATH_MAX_W, L"%ls\\python3*.dll", dir) < 0)
        return NULL;
    find = FindFirstFileW(pattern, &fd);
    if (find == INVALID_HANDLE_VALUE)
        return NULL;
    do {
        wchar_t *end = NULL;
        long minor;
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)
            continue;
        /* "python3" + chiffres de la version mineure + ".dll" */
        minor = wcstol(fd.cFileName + 7, &end, 10);
        if (end == fd.cFileName + 7 || _wcsicmp(end, L".dll") != 0)
            continue; /* python3.dll ou nom inattendu */
        if (minor > best && wcslen(fd.cFileName) < MAX_PATH) {
            best = minor;
            wcscpy(best_name, fd.cFileName);
        }
    } while (FindNextFileW(find, &fd));
    FindClose(find);
    if (best < 0)
        return NULL;

    if (_snwprintf(path, PATH_MAX_W, L"%ls\\%ls", dir, best_name) < 0)
        return NULL;
    /* Dépendances (vcruntime140.dll...) résolues dans le dossier de la DLL
     * puis System32 uniquement. */
    mod = LoadLibraryExW(path, NULL,
                         LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR |
                             LOAD_LIBRARY_SEARCH_SYSTEM32);
    if (mod != NULL && GetProcAddress(mod, "Py_Main") == NULL) {
        FreeLibrary(mod);
        return NULL;
    }
    return mod;
}

static int run(int argc, wchar_t **argv)
{
    static wchar_t exe_dir[PATH_MAX_W];
    wchar_t *sep;
    DWORD len;
    HMODULE python;
    py_main_t py_main;

    /* Le dossier courant ne doit jamais servir à trouver une DLL. On ne
     * touche pas au reste de l'ordre de recherche, pour que Python et ses
     * extensions se comportent exactement comme sous python.exe. */
    SetDllDirectoryW(L"");

    len = GetModuleFileNameW(NULL, exe_dir, PATH_MAX_W);
    if (len == 0 || len >= PATH_MAX_W) {
        report(L"medulla: impossible de determiner le chemin du lanceur");
        return EXIT_NO_PYTHON;
    }
    sep = wcsrchr(exe_dir, L'\\');
    if (sep == NULL) {
        report(L"medulla: chemin du lanceur invalide");
        return EXIT_NO_PYTHON;
    }
    *sep = L'\0';

    python = load_python(exe_dir);
    if (python == NULL) {
        report(L"medulla: interpreteur Python introuvable a cote du lanceur");
        return EXIT_NO_PYTHON;
    }
    py_main = (py_main_t)(void *)GetProcAddress(python, "Py_Main");
    if (py_main == NULL) {
        report(L"medulla: Py_Main absent de la DLL Python");
        return EXIT_NO_PYTHON;
    }
    return py_main(argc, argv);
}

#ifndef MEDULLA_GUI
/* ------------------------------------------------------------------------
 * Mode service : medulla.exe --service [nom]
 * ------------------------------------------------------------------------ */

#define SERVICE_DEFAULT_NAME L"medullaagent"
#define RESTART_DELAY_MS 30000
#define STOP_WAIT_HINT_MS 30000

static wchar_t g_service_name[256] = SERVICE_DEFAULT_NAME;
static SERVICE_STATUS_HANDLE g_status_handle;
static SERVICE_STATUS g_status;
static HANDLE g_stop_event;
static wchar_t g_exe[PATH_MAX_W];
static wchar_t g_agent_dir[PATH_MAX_W];

static void service_log(WORD type, const wchar_t *msg)
{
    HANDLE src = RegisterEventSourceW(NULL, g_service_name);
    const wchar_t *strings[1];
    OutputDebugStringW(msg);
    if (src == NULL)
        return;
    strings[0] = msg;
    ReportEventW(src, type, 0, 0, NULL, 1, 0, strings, NULL);
    DeregisterEventSource(src);
}

static void set_status(DWORD state, DWORD exit_code, DWORD wait_hint)
{
    static DWORD checkpoint = 1;
    g_status.dwServiceType = SERVICE_WIN32_OWN_PROCESS;
    g_status.dwCurrentState = state;
    g_status.dwWin32ExitCode = exit_code;
    g_status.dwWaitHint = wait_hint;
    g_status.dwControlsAccepted =
        (state == SERVICE_START_PENDING || state == SERVICE_STOP_PENDING)
            ? 0
            : SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN;
    g_status.dwCheckPoint =
        (state == SERVICE_RUNNING || state == SERVICE_STOPPED) ? 0 : checkpoint++;
    SetServiceStatus(g_status_handle, &g_status);
}

static DWORD WINAPI service_ctrl(DWORD control, DWORD type, LPVOID data, LPVOID ctx)
{
    (void)type;
    (void)data;
    (void)ctx;
    switch (control) {
    case SERVICE_CONTROL_STOP:
    case SERVICE_CONTROL_SHUTDOWN:
        set_status(SERVICE_STOP_PENDING, NO_ERROR, STOP_WAIT_HINT_MS);
        SetEvent(g_stop_event);
        return NO_ERROR;
    case SERVICE_CONTROL_INTERROGATE:
        return NO_ERROR;
    default:
        return ERROR_CALL_NOT_IMPLEMENTED;
    }
}

/* Termine pid et tous ses descendants (équivalent de taskkill /T /F). */
static void kill_tree(DWORD pid, int depth)
{
    HANDLE snap;
    PROCESSENTRY32W pe;
    HANDLE proc;

    if (pid == 0 || pid == GetCurrentProcessId() || depth > 16)
        return;
    snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap != INVALID_HANDLE_VALUE) {
        pe.dwSize = sizeof(pe);
        if (Process32FirstW(snap, &pe)) {
            do {
                if (pe.th32ParentProcessID == pid && pe.th32ProcessID != pid)
                    kill_tree(pe.th32ProcessID, depth + 1);
            } while (Process32NextW(snap, &pe));
        }
        CloseHandle(snap);
    }
    proc = OpenProcess(PROCESS_TERMINATE, FALSE, pid);
    if (proc != NULL) {
        TerminateProcess(proc, 1);
        CloseHandle(proc);
    }
}

/* PID écrits par l'agent dans INFOSTMP (launcher, connecteur, agent). */
static void kill_from_pid_files(void)
{
    static const wchar_t *names[] = {L"pidlauncher", L"pidconnection", L"pidagent"};
    wchar_t path[PATH_MAX_W];
    char buf[32];
    size_t i;

    for (i = 0; i < sizeof(names) / sizeof(names[0]); i++) {
        HANDLE f;
        DWORD read = 0;
        if (_snwprintf(path, PATH_MAX_W, L"%ls\\INFOSTMP\\%ls", g_agent_dir, names[i]) < 0)
            continue;
        f = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL,
                        OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        if (f == INVALID_HANDLE_VALUE)
            continue;
        if (ReadFile(f, buf, sizeof(buf) - 1, &read, NULL) && read > 0) {
            buf[read] = '\0';
            kill_tree((DWORD)strtoul(buf, NULL, 10), 0);
        }
        CloseHandle(f);
    }
}

static BOOL start_agent(PROCESS_INFORMATION *pi)
{
    static wchar_t cmdline[PATH_MAX_W];
    STARTUPINFOW si;

    if (_snwprintf(cmdline, PATH_MAX_W, L"\"%ls\" \"%ls\\launcher.py\" -t machine",
                   g_exe, g_agent_dir) < 0)
        return FALSE;
    ZeroMemory(&si, sizeof(si));
    si.cb = sizeof(si);
    ZeroMemory(pi, sizeof(*pi));
    /* Pas de cmd.exe intermédiaire, pas de console visible. */
    return CreateProcessW(g_exe, cmdline, NULL, NULL, FALSE, CREATE_NO_WINDOW, NULL,
                          NULL, &si, pi);
}

static void WINAPI service_main(DWORD argc, LPWSTR *argv)
{
    PROCESS_INFORMATION pi;
    wchar_t msg[PATH_MAX_W + 128];
    BOOL running = FALSE;

    (void)argc;
    (void)argv;
    g_status_handle = RegisterServiceCtrlHandlerExW(g_service_name, service_ctrl, NULL);
    if (g_status_handle == NULL)
        return;
    set_status(SERVICE_START_PENDING, NO_ERROR, 10000);
    g_stop_event = CreateEventW(NULL, TRUE, FALSE, NULL);
    if (g_stop_event == NULL) {
        set_status(SERVICE_STOPPED, GetLastError(), 0);
        return;
    }
    set_status(SERVICE_RUNNING, NO_ERROR, 0);

    for (;;) {
        HANDLE waits[2];
        DWORD rc;

        running = start_agent(&pi);
        if (running) {
            _snwprintf(msg, PATH_MAX_W + 128, L"Agent started: %ls, PID %lu", g_exe,
                       (unsigned long)pi.dwProcessId);
            service_log(EVENTLOG_INFORMATION_TYPE, msg);
            waits[0] = g_stop_event;
            waits[1] = pi.hProcess;
            rc = WaitForMultipleObjects(2, waits, FALSE, INFINITE);
        } else {
            _snwprintf(msg, PATH_MAX_W + 128, L"Agent could not be started (error %lu)",
                       (unsigned long)GetLastError());
            service_log(EVENTLOG_ERROR_TYPE, msg);
            rc = WAIT_OBJECT_0 + 1;
        }
        if (rc == WAIT_OBJECT_0)
            break; /* arrêt du service demandé */
        /* L'agent s'est arrêté seul : relance après un délai. */
        if (running) {
            DWORD code = 0;
            GetExitCodeProcess(pi.hProcess, &code);
            _snwprintf(msg, PATH_MAX_W + 128,
                       L"Agent stopped (exit code %lu), restart in %d seconds",
                       (unsigned long)code, RESTART_DELAY_MS / 1000);
            service_log(EVENTLOG_WARNING_TYPE, msg);
            kill_tree(pi.dwProcessId, 0);
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
            running = FALSE;
        }
        if (WaitForSingleObject(g_stop_event, RESTART_DELAY_MS) == WAIT_OBJECT_0)
            break;
    }

    if (running) {
        kill_tree(pi.dwProcessId, 0);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }
    kill_from_pid_files();
    service_log(EVENTLOG_INFORMATION_TYPE, L"Agent stopped by the service");
    set_status(SERVICE_STOPPED, NO_ERROR, 0);
}

static int run_service(int argc, wchar_t **argv)
{
    SERVICE_TABLE_ENTRYW table[2];
    wchar_t *sep;
    DWORD len;

    if (argc >= 3 && wcslen(argv[2]) < 256)
        wcscpy(g_service_name, argv[2]);
    SetDllDirectoryW(L"");
    len = GetModuleFileNameW(NULL, g_exe, PATH_MAX_W);
    if (len == 0 || len >= PATH_MAX_W)
        return 1;
    wcscpy(g_agent_dir, g_exe);
    sep = wcsrchr(g_agent_dir, L'\\');
    if (sep == NULL)
        return 1;
    *sep = L'\0';
    if (wcslen(g_agent_dir) + 40 >= PATH_MAX_W)
        return 1;
    wcscat(g_agent_dir, L"\\Lib\\site-packages\\pulse_xmpp_agent");

    table[0].lpServiceName = g_service_name;
    table[0].lpServiceProc = service_main;
    table[1].lpServiceName = NULL;
    table[1].lpServiceProc = NULL;
    if (!StartServiceCtrlDispatcherW(table)) {
        report(L"medulla: --service est reserve au gestionnaire de services Windows");
        return 1;
    }
    return 0;
}
#endif /* !MEDULLA_GUI */

#ifdef MEDULLA_GUI
int WINAPI wWinMain(HINSTANCE inst, HINSTANCE prev, PWSTR cmdline, int show)
{
    (void)inst;
    (void)prev;
    (void)cmdline;
    (void)show;
    return run(__argc, __wargv);
}
#else
int wmain(int argc, wchar_t **argv)
{
    if (argc >= 2 && wcscmp(argv[1], L"--service") == 0)
        return run_service(argc, argv);
    return run(argc, argv);
}
#endif
