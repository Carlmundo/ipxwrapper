/* IPXWrapper startup integration tests. See license.txt for licensing. */
#include <winsock2.h>
#include <windows.h>
#include <wsipx.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(expr) do { if(!(expr)) { \
	fprintf(stderr, "line %d: %s failed (error %lu)\n", __LINE__, #expr, GetLastError()); \
	exit(1); } } while(0)

typedef SOCKET (WSAAPI *socket_fn)(int, int, int);
typedef int (WSAAPI *bind_fn)(SOCKET, const struct sockaddr *, int);
typedef int (WSAAPI *close_fn)(SOCKET);
typedef int (WSAAPI *enum_fn)(int *, void *, DWORD *);

static char test_key[128];
static HKEY test_root;

static void remove_config(void)
{
	RegOverridePredefKey(HKEY_CURRENT_USER, NULL);
	RegDeleteKeyA(test_root, "Software\\IPXWrapper\\00:00:00:00:00:00");
	RegDeleteKeyA(test_root, "Software\\IPXWrapper");
	RegDeleteKeyA(test_root, "Software");
	RegCloseKey(test_root);
	RegDeleteKeyA(HKEY_CURRENT_USER, test_key);
}

static void configure(DWORD port, DWORD log_port, DWORD use_pcap)
{
	DWORD disposition;
	sprintf(test_key, "Software\\IPXWrapper-test-%lu", GetCurrentProcessId());
	CHECK(RegCreateKeyExA(HKEY_CURRENT_USER, test_key, 0, NULL, REG_OPTION_NON_VOLATILE,
		KEY_ALL_ACCESS, NULL, &test_root, &disposition) == ERROR_SUCCESS);
	CHECK(disposition == REG_CREATED_NEW_KEY);
	CHECK(atexit(remove_config) == 0);
	CHECK(RegOverridePredefKey(HKEY_CURRENT_USER, test_root) == ERROR_SUCCESS);
	HKEY config;
	CHECK(RegCreateKeyA(HKEY_CURRENT_USER, "Software\\IPXWrapper", &config) == ERROR_SUCCESS);
	CHECK(RegSetValueExA(config, "port", 0, REG_DWORD, (BYTE *)&port, sizeof(port)) == ERROR_SUCCESS);
	CHECK(RegSetValueExA(config, "use_pcap", 0, REG_DWORD, (BYTE *)&use_pcap, sizeof(use_pcap)) == ERROR_SUCCESS);
	if(log_port)
	{
		const char address[] = "127.0.0.1";
		DWORD trace = 1;
		CHECK(RegSetValueExA(config, "log_level", 0, REG_DWORD, (BYTE *)&trace, sizeof(trace)) == ERROR_SUCCESS);
		CHECK(RegSetValueExA(config, "log_server_addr", 0, REG_SZ, (const BYTE *)address, sizeof(address)) == ERROR_SUCCESS);
		CHECK(RegSetValueExA(config, "log_server_port", 0, REG_DWORD, (BYTE *)&log_port, sizeof(log_port)) == ERROR_SUCCESS);
	}
	RegCloseKey(config);
}

static HMODULE adjacent_dll(const char *name)
{
	char path[MAX_PATH];
	DWORD n = GetModuleFileNameA(NULL, path, sizeof(path));
	CHECK(n > 0 && n < sizeof(path));
	char *base = strrchr(path, '\\');
	CHECK(base && (size_t)(base + 1 - path) + strlen(name) < sizeof(path));
	strcpy(base + 1, name);
	HMODULE dll = LoadLibraryA(path);
	CHECK(dll);
	return dll;
}

static void enumerate(HMODULE dll)
{
	enum_fn protocols = (enum_fn)GetProcAddress(dll, "EnumProtocolsA");
	CHECK(protocols);
	DWORD size = 0;
	protocols(NULL, NULL, &size);
	CHECK(size > 0);
}

struct first_call {
	HMODULE dll;
	HANDLE start;
};

static DWORD WINAPI first_call(void *arg)
{
	struct first_call *call = arg;
	CHECK(WaitForSingleObject(call->start, 15000) == WAIT_OBJECT_0);
	enumerate(call->dll);
	return 0;
}

static void concurrent_calls(HMODULE first)
{
	HANDLE start = CreateEventA(NULL, TRUE, FALSE, NULL);
	CHECK(start);
	struct first_call calls[] = {{first, start}, {adjacent_dll("wsock32.dll"), start}};
	HANDLE threads[2];
	for(int i = 0; i < 2; ++i)
	{
		threads[i] = CreateThread(NULL, 0, first_call, &calls[i], 0, NULL);
		CHECK(threads[i]);
	}
	CHECK(SetEvent(start));
	CHECK(WaitForMultipleObjects(2, threads, TRUE, 15000) == WAIT_OBJECT_0);
	CloseHandle(threads[0]);
	CloseHandle(threads[1]);
	CloseHandle(start);
}

static void child(char **argv)
{
	const char *mode = argv[2];
	int healthy = strstr(mode, "healthy") != NULL;
	int direct = strstr(mode, "direct") != NULL;
	SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOOPENFILEERRORBOX);
	if(strcmp(mode, "missing") == 0)
	{
		/* Keep the loader from finding a working copy in the build tree. */
		char *base = strrchr(argv[0], '\\');
		CHECK(base);
		*base = '\0';
		CHECK(SetCurrentDirectoryA(argv[0]));
		CHECK(SetEnvironmentVariableA("PATH", ""));
	}
	configure(atoi(argv[3]), atoi(argv[4]), strncmp(mode, "pcap-", 5) == 0);
	HMODULE first = adjacent_dll(direct ? "ipxwrapper.dll" : "mswsock.dll");
	if(!direct)
	{
		CHECK(!GetModuleHandleA("ipxwrapper.dll"));
	}
	CHECK(socket(AF_INET, SOCK_DGRAM, 0) == INVALID_SOCKET);
	CHECK(WSAGetLastError() == WSANOTINITIALISED);
	/* No application WSAStartup yet. A failed router owns the final Winsock
	 * reference and must release it before returning to the application. */
	if(strstr(mode, "concurrent")) concurrent_calls(first);
	else enumerate(first);
	if(!healthy)
	{
		CHECK(socket(AF_INET, SOCK_DGRAM, 0) == INVALID_SOCKET);
		CHECK(WSAGetLastError() == WSANOTINITIALISED);
	}
	if(direct && !healthy)
	{
		CHECK(FreeLibrary(first));
	}
	CHECK((GetModuleHandleA("ipxwrapper.dll") != NULL) == healthy);
	CHECK(SetEvent((HANDLE)(uintptr_t)strtoul(argv[5], NULL, 10)));
	CHECK(WaitForSingleObject((HANDLE)(uintptr_t)strtoul(argv[6], NULL, 10), 15000) == WAIT_OBJECT_0);

	if(strcmp(mode, "missing") == 0)
	{
		/* The second proxy must stay native even after the DLL reappears. */
		CHECK(MoveFileA("replacement.dll", "ipxwrapper.dll"));
	}
	WSADATA data;
	CHECK(WSAStartup(MAKEWORD(2, 2), &data) == 0);
	HMODULE second = adjacent_dll("wsock32.dll");
	socket_fn open_socket = (socket_fn)GetProcAddress(second, "socket");
	close_fn close_socket = (close_fn)GetProcAddress(second, "closesocket");
	CHECK(open_socket && close_socket);
	SOCKET s = open_socket(healthy ? AF_IPX : AF_INET, SOCK_DGRAM, 0);
	CHECK(s != INVALID_SOCKET);
	bind_fn bind_socket = (bind_fn)GetProcAddress(second, "bind");
	CHECK(bind_socket);
	if(healthy)
	{
		struct sockaddr_ipx addr = {0};
		addr.sa_family = AF_IPX;
		CHECK(bind_socket(s, (struct sockaddr *)&addr, sizeof(addr)) == 0);
	}
	else{
		struct sockaddr_in addr = {0};
		addr.sin_family = AF_INET;
		addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
		CHECK(bind_socket(s, (struct sockaddr *)&addr, sizeof(addr)) == 0);
	}
	CHECK(close_socket(s) == 0);
	CHECK((GetModuleHandleA("ipxwrapper.dll") != NULL) == healthy);
	CHECK(WSACleanup() == 0);
}

static SOCKET reserve(int type, DWORD *port)
{
	SOCKET s = socket(AF_INET, type, 0);
	CHECK(s != INVALID_SOCKET);
	CHECK(SetHandleInformation((HANDLE)s, HANDLE_FLAG_INHERIT, 0));
	BOOL exclusive = TRUE;
	CHECK(setsockopt(s, SOL_SOCKET, SO_EXCLUSIVEADDRUSE, (char *)&exclusive, sizeof(exclusive)) == 0);
	struct sockaddr_in addr = {0};
	addr.sin_family = AF_INET;
	addr.sin_addr.s_addr = htonl(type == SOCK_DGRAM ? INADDR_ANY : INADDR_LOOPBACK);
	int len = sizeof(addr);
	CHECK(bind(s, (struct sockaddr *)&addr, len) == 0);
	CHECK(getsockname(s, (struct sockaddr *)&addr, &len) == 0);
	*port = ntohs(addr.sin_port);
	return s;
}

int main(int argc, char **argv)
{
	if(argc == 7 && strcmp(argv[1], "--child") == 0)
	{
		child(argv);
		return 0;
	}
	CHECK(argc == 2);
	const char *mode = argv[1];
	WSADATA data;
	CHECK(WSAStartup(MAKEWORD(2, 2), &data) == 0);
	DWORD port, log_port = 0;
	SOCKET udp = reserve(SOCK_DGRAM, &port);
	if(!strstr(mode, "conflict") && strncmp(mode, "logger-", 7) != 0)
	{
		closesocket(udp);
		udp = INVALID_SOCKET;
	}
	SOCKET logger = INVALID_SOCKET;
	int connected = strcmp(mode, "logger-connected") == 0;
	if(strncmp(mode, "logger-", 7) == 0)
	{
		logger = reserve(SOCK_STREAM, &log_port);
		if(connected) CHECK(listen(logger, SOMAXCONN) == 0);
	}
	SECURITY_ATTRIBUTES sa = {sizeof(sa), NULL, TRUE};
	HANDLE request = CreateEventA(&sa, TRUE, FALSE, NULL);
	HANDLE released = CreateEventA(&sa, TRUE, FALSE, NULL);
	CHECK(request && released);
	char path[MAX_PATH], command[2 * MAX_PATH];
	CHECK(GetModuleFileNameA(NULL, path, sizeof(path)) < sizeof(path));
	sprintf(command, "\"%s\" --child %s %lu %lu %lu %lu", path, mode, port, log_port,
		(unsigned long)(uintptr_t)request, (unsigned long)(uintptr_t)released);
	STARTUPINFOA si = {0};
	si.cb = sizeof(si);
	PROCESS_INFORMATION pi;
	CHECK(CreateProcessA(path, command, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi));
	HANDLE events[] = {pi.hProcess, request};
	DWORD result = WaitForMultipleObjects(2, events, FALSE, 30000);
	if(result == WAIT_OBJECT_0 + 1)
	{
		if(udp != INVALID_SOCKET) closesocket(udp);
		CHECK(SetEvent(released));
		result = WaitForSingleObject(pi.hProcess, 30000);
	}
	if(result != WAIT_OBJECT_0) TerminateProcess(pi.hProcess, 2);
	CHECK(result == WAIT_OBJECT_0);
	DWORD status;
	CHECK(GetExitCodeProcess(pi.hProcess, &status) && status == 0);
	if(connected)
	{
		fd_set pending;
		FD_ZERO(&pending);
		FD_SET(logger, &pending);
		struct timeval wait = {1, 0};
		CHECK(select(0, &pending, NULL, NULL, &wait) == 1);
	}
	if(logger != INVALID_SOCKET) closesocket(logger);
	CloseHandle(pi.hThread);
	CloseHandle(pi.hProcess);
	CloseHandle(request);
	CloseHandle(released);
	WSACleanup();
	return 0;
}
