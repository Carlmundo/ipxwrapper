/* ipxwrapper - Logging functions
 * Copyright (C) 2011-2024 Daniel Collins <solemnwarning@solemnwarning.net>
 *
 * This program is free software; you can redistribute it and/or modify it
 * under the terms of the GNU General Public License version 2 as published by
 * the Free Software Foundation.
 *
 * This program is distributed in the hope that it will be useful, but WITHOUT
 * ANY WARRANTY; without even the implied warranty of MERCHANTABILITY or
 * FITNESS FOR A PARTICULAR PURPOSE.  See the GNU General Public License for
 * more details.
 *
 * You should have received a copy of the GNU General Public License along with
 * this program; if not, write to the Free Software Foundation, Inc., 51
 * Franklin Street, Fifth Floor, Boston, MA  02110-1301, USA.
*/

#include <winsock2.h>
#include <windows.h>
#include <stdlib.h>
#include <stdio.h>
#include <stdarg.h>
#include <snprintf.h>

#include "ipxwrapper.h"
#include "common.h"

static HANDLE log_fh = NULL;
static HANDLE log_mutex = NULL;
static SOCKET log_sock = INVALID_SOCKET;

/* Proxies can outlive the application's last WSACleanup. Scope their optional
 * TCP output to the write so an explicit FreeLibrary has no network work. */
static char *proxy_log_addr;
static uint16_t proxy_log_port;

void log_set_proxy_server(char *addr, uint16_t port)
{
	proxy_log_addr = addr;
	proxy_log_port = port;
}

void log_clear_proxy_server(void)
{
	free(proxy_log_addr);
	proxy_log_addr = NULL;
}

int WSAAPI wsock32_WSAStartup_DIRECT(WORD wVersionRequired, LPWSADATA lpWSAData);
int WSAAPI wsock32_WSACleanup_DIRECT(void);
SOCKET WSAAPI wsock32_socket_DIRECT(int af, int type, int protocol);
int PASCAL wsock32_connect_DIRECT(SOCKET s, const struct sockaddr *name, int namelen);
unsigned long WSAAPI wsock32_inet_addr_DIRECT(const char *cp);
u_short WSAAPI wsock32_htons_DIRECT(u_short hostshort);
int WSAAPI wsock32_closesocket_DIRECT(SOCKET s);
int PASCAL wsock32_send_DIRECT(SOCKET s, const char *buf, int len, int flags);
int WSAAPI wsock32_setsockopt_DIRECT(SOCKET s, int level, int optname, const char *optval, int optlen);

void log_init()
{
	const char *mutex_name = NULL;
	
	if(!windows_at_least_2000())
	{
		mutex_name = "ipxwrapper_global_log_mutex";
	}
	
	if(!(log_mutex = CreateMutex(NULL, FALSE, mutex_name))) {
		abort();
	}
}

void log_open(const char *file) {
	DWORD log_share_mode = FILE_SHARE_READ | FILE_SHARE_WRITE;
	if(windows_at_least_2000())
	{
		log_share_mode |= FILE_SHARE_DELETE;
	}
	
	log_fh = CreateFile(
		file,
		GENERIC_READ | GENERIC_WRITE,
		log_share_mode,
		NULL,
		OPEN_ALWAYS,
		FILE_ATTRIBUTE_NORMAL | FILE_FLAG_WRITE_THROUGH,
		NULL
	);
	
	if(log_fh == INVALID_HANDLE_VALUE) {
		log_fh = NULL;
	}
}

/* The caller owns a Winsock startup reference for the life of this socket. */
static SOCKET connect_to_log_server(const char *address, uint16_t port)
{
	SOCKET sock = wsock32_socket_DIRECT(AF_INET, SOCK_STREAM, 0);
	if(sock == INVALID_SOCKET)
	{
		return INVALID_SOCKET;
	}

	struct sockaddr_in addr = {0};
	addr.sin_family = AF_INET;
	addr.sin_addr.s_addr = wsock32_inet_addr_DIRECT(address);
	addr.sin_port = wsock32_htons_DIRECT(port);
	if(wsock32_connect_DIRECT(sock, (struct sockaddr *)&addr, sizeof(addr)) != 0)
	{
		wsock32_closesocket_DIRECT(sock);
		return INVALID_SOCKET;
	}

	BOOL nodelay = TRUE;
	wsock32_setsockopt_DIRECT(sock, IPPROTO_TCP, TCP_NODELAY, (const char *)&nodelay, sizeof(nodelay));
	return sock;
}

void log_connect(const char *address, uint16_t port)
{
	if(address && *address)
	{
		log_sock = connect_to_log_server(address, port);
	}
}

void log_disconnect(void)
{
	if(log_sock != INVALID_SOCKET)
	{
		wsock32_closesocket_DIRECT(log_sock);
		log_sock = INVALID_SOCKET;
	}
}

static void send_remote_log(const char *line, int len)
{
	if(log_sock != INVALID_SOCKET)
	{
		wsock32_send_DIRECT(log_sock, line, len, 0);
	}
	else if(proxy_log_addr)
	{
		WSADATA data;
		if(wsock32_WSAStartup_DIRECT(MAKEWORD(1,1), &data) == 0)
		{
			SOCKET sock = connect_to_log_server(proxy_log_addr, proxy_log_port);
			if(sock != INVALID_SOCKET)
			{
				wsock32_send_DIRECT(sock, line, len, 0);
				wsock32_closesocket_DIRECT(sock);
			}
			else{
				log_clear_proxy_server();
			}
			wsock32_WSACleanup_DIRECT();
		}
	}
}

void log_close() {
	if(log_fh) {
		CloseHandle(log_fh);
		log_fh = NULL;
	}
	
	if(log_mutex) {
		CloseHandle(log_mutex);
		log_mutex = NULL;
	}
}

void log_printf(enum ipx_log_level level, const char *fmt, ...) {
	DWORD called = GetTickCount();
	
	if(level < min_log_level) {
		return;
	}
	
	DWORD saved_error = GetLastError();
	WaitForSingleObject(log_mutex, INFINITE);
	
	if(!log_fh) {
		log_open("ipxwrapper.log");
	}
	
	va_list argv;
	static char line[1024];
	
	int line_len = mirtoto_snprintf(line, sizeof(line), "[%u.%02u, thread %u] ", (unsigned int)(called/1000), (unsigned int)((called % 1000) / 10), (unsigned int)GetCurrentThreadId());
	
	va_start(argv, fmt);
	mirtoto_vsnprintf((line + line_len), (sizeof(line) - line_len - 1), fmt, argv);
	line_len = strlen(line);
	va_end(argv);
	
	memcpy((line + line_len), "\r\n", 2);
	line_len += 2;
	
	send_remote_log(line, line_len);

	if(log_fh != NULL)
	{
		/* File locking isn't implemented on Windows 98, so we instead use a
		 * single global mutex to syncronise log file access between all
		 * processes and skip the file locking.
		*/
		bool use_locking = windows_at_least_2000();
		
		if(use_locking)
		{
			OVERLAPPED off;
			off.Offset = 0;
			off.OffsetHigh = 0;
			off.hEvent = 0;
			
			// ERROR_CALL_NOT_IMPLEMENTED
			if(!LockFileEx(log_fh, LOCKFILE_EXCLUSIVE_LOCK, 0, 1, 0, &off)) {
				ReleaseMutex(log_mutex);
				SetLastError(saved_error);
				return;
			}
		}
		
		if(SetFilePointer(log_fh, 0, NULL, FILE_END) != INVALID_SET_FILE_POINTER) {
			DWORD written;
			WriteFile(log_fh, line, line_len, &written, NULL);
		}
		
		if(use_locking)
		{
			UnlockFile(log_fh, 0, 0, 1, 0);
		}
	}
	
	ReleaseMutex(log_mutex);
	SetLastError(saved_error);
}
