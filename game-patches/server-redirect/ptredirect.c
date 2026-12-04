/* dinput8.dll for Splinter Cell Pandora Tomorrow (Enhanced SCPT Versus 1.4).
 *
 * Put it next to shadowstrike_static_retail.exe with a server.ini:
 *     [Server]
 *     Host=38.49.215.69
 * The game looks up gsconnect.ubisoft.com to find the online service; this DLL answers that
 * lookup with Host instead, so players need no hosts file entry. Every other lookup is passed
 * on unchanged. DirectInput8Create is forwarded to Windows' own dinput8.dll.
 * Without server.ini (or with an empty Host) the game behaves as if this DLL were not there.
 */
typedef unsigned long DWORD;
typedef unsigned short WORD;
typedef unsigned char BYTE;
typedef int BOOL;
typedef void *HANDLE;
typedef void *HMODULE;
typedef long HRESULT;
#define WINAPI __stdcall
#define NULL ((void *)0)

__declspec(dllimport) HMODULE WINAPI LoadLibraryA(const char *);
__declspec(dllimport) void *WINAPI GetProcAddress(HMODULE, const char *);
__declspec(dllimport) HMODULE WINAPI GetModuleHandleA(const char *);
__declspec(dllimport) DWORD WINAPI GetModuleFileNameA(HMODULE, char *, DWORD);
__declspec(dllimport) DWORD WINAPI GetSystemDirectoryA(char *, DWORD);
__declspec(dllimport) DWORD WINAPI GetPrivateProfileStringA(const char *, const char *, const char *, char *, DWORD, const char *);
__declspec(dllimport) BOOL WINAPI VirtualProtect(void *, DWORD, DWORD, DWORD *);
__declspec(dllimport) HANDLE WINAPI CreateFileA(const char *, DWORD, DWORD, void *, DWORD, DWORD, HANDLE);
__declspec(dllimport) BOOL WINAPI WriteFile(HANDLE, const void *, DWORD, DWORD *, void *);
__declspec(dllimport) BOOL WINAPI CloseHandle(HANDLE);
__declspec(dllimport) int WINAPI lstrcmpiA(const char *, const char *);
__declspec(dllimport) int WINAPI lstrlenA(const char *);
__declspec(dllimport) char *WINAPI lstrcpynA(char *, const char *, int);
__declspec(dllimport) char *WINAPI lstrcatA(char *, const char *);

#define GETHOSTBYNAME_ORDINAL 52
#define REDIRECTED_NAME "gsconnect.ubisoft.com"

typedef void *(WINAPI *gethostbyname_fn)(const char *);
typedef HRESULT(WINAPI *di8create_fn)(void *, DWORD, const void *, void **, void *);

static gethostbyname_fn real_gethostbyname;
static di8create_fn real_di8create;
static char server_host[256];
static char dir[260]; /* folder of the game exe, with a trailing backslash */

static void logline(const char *a, const char *b)
{
	char path[300], line[600];
	DWORD n;
	HANDLE f;
	lstrcpynA(path, dir, sizeof path);
	lstrcatA(path, "ptredirect.log");
	f = CreateFileA(path, 4 /*FILE_APPEND_DATA*/, 1 | 2, NULL, 4 /*OPEN_ALWAYS*/, 0x80, NULL);
	if (f == (HANDLE)-1)
		return;
	lstrcpynA(line, a, 300);
	lstrcatA(line, b);
	lstrcatA(line, "\r\n");
	WriteFile(f, line, lstrlenA(line), &n, NULL);
	CloseHandle(f);
}

static void *WINAPI hook_gethostbyname(const char *name)
{
	if (name && server_host[0] && lstrcmpiA(name, REDIRECTED_NAME) == 0) {
		logline("redirected " REDIRECTED_NAME " to ", server_host);
		return real_gethostbyname(server_host);
	}
	return real_gethostbyname(name);
}

/* Points the exe's import of ws2_32 ordinal 52 (gethostbyname) at hook_gethostbyname. */
static int hook_exe(void)
{
	BYTE *base = (BYTE *)GetModuleHandleA(NULL);
	BYTE *nt = base + *(DWORD *)(base + 0x3c);
	DWORD imp_rva = *(DWORD *)(nt + 0x18 + 0x60 + 8); /* data directory 1: imports */
	DWORD *desc;
	int hooked = 0;
	if (!imp_rva)
		return 0;
	for (desc = (DWORD *)(base + imp_rva); desc[3]; desc += 5) {
		const char *dll = (const char *)(base + desc[3]);
		DWORD *names = (DWORD *)(base + (desc[0] ? desc[0] : desc[4]));
		void **iat = (void **)(base + desc[4]);
		int i;
		if (lstrcmpiA(dll, "ws2_32.dll") != 0 && lstrcmpiA(dll, "wsock32.dll") != 0)
			continue;
		for (i = 0; names[i]; i++) {
			int match = names[i] == (0x80000000u | GETHOSTBYNAME_ORDINAL) ||
			            iat[i] == (void *)real_gethostbyname;
			if (!match && !(names[i] & 0x80000000u)) {
				const char *fn = (const char *)(base + names[i] + 2);
				match = lstrcmpiA(fn, "gethostbyname") == 0;
			}
			if (match) {
				DWORD old;
				VirtualProtect(&iat[i], sizeof(void *), 0x04 /*PAGE_READWRITE*/, &old);
				iat[i] = (void *)hook_gethostbyname;
				VirtualProtect(&iat[i], sizeof(void *), old, &old);
				hooked++;
			}
		}
	}
	return hooked;
}

static void setup(void)
{
	char ini[300];
	int i, last = 0;
	HMODULE ws2;
	GetModuleFileNameA(NULL, dir, sizeof dir);
	for (i = 0; dir[i]; i++)
		if (dir[i] == '\\' || dir[i] == '/')
			last = i + 1;
	dir[last] = 0;
	lstrcpynA(ini, dir, sizeof ini);
	lstrcatA(ini, "server.ini");
	GetPrivateProfileStringA("Server", "Host", "", server_host, sizeof server_host, ini);
	for (i = lstrlenA(server_host); i > 0 && (server_host[i - 1] == ' ' || server_host[i - 1] == '\t'); i--)
		server_host[i - 1] = 0;
	if (!server_host[0]) {
		logline("no Host in server.ini; game lookups are not changed", "");
		return;
	}
	ws2 = LoadLibraryA("ws2_32.dll");
	real_gethostbyname = (gethostbyname_fn)GetProcAddress(ws2, (const char *)GETHOSTBYNAME_ORDINAL);
	if (!real_gethostbyname) {
		logline("ws2_32 gethostbyname not found", "");
		return;
	}
	if (hook_exe())
		logline("server.ini Host = ", server_host);
	else
		logline("could not find gethostbyname in the game exe's imports", "");
}

HRESULT WINAPI DirectInput8Create(void *inst, DWORD ver, const void *riid, void **out, void *outer)
{
	if (!real_di8create) {
		char path[300];
		DWORD n = GetSystemDirectoryA(path, 260);
		HMODULE m;
		path[n] = 0;
		lstrcatA(path, "\\dinput8.dll");
		m = LoadLibraryA(path);
		real_di8create = m ? (di8create_fn)GetProcAddress(m, "DirectInput8Create") : NULL;
		if (!real_di8create)
			return 0x80004005; /* E_FAIL */
	}
	return real_di8create(inst, ver, riid, out, outer);
}

BOOL WINAPI DllMain(HMODULE h, DWORD reason, void *reserved)
{
	if (reason == 1 /*DLL_PROCESS_ATTACH*/)
		setup();
	return 1;
}
