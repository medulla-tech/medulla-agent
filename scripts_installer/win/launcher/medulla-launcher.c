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
    return run(argc, argv);
}
#endif
