/******************************************************************************
*
*
* Notepad4
*
* WebDav.h
*   Minimal WebDAV client (HTTP/1.1 via WinHTTP) and UI helpers
*
* See License.txt for details about distribution and modification.
*
******************************************************************************/
#pragma once

#include <windows.h>
#include <string>
#include <vector>

struct WebDavEntry {
	std::wstring name;
	std::wstring path;		// full remote path, directories end with '/'
	bool isDir = false;
	unsigned long long size = 0;
	bool hasModified = false;
	SYSTEMTIME modified{};	// local time
};

struct WebDavBrowseParam {
	bool saveMode = false;
	std::wstring dir;		// current remote directory, starts and ends with '/'
	std::wstring name;		// selected or entered file name
};

// configuration, stored in [WebDAV] section of Notepad4.ini
void WebDav_LoadConfig();
void WebDav_SaveConfig();
bool WebDav_IsConfigured();
bool WebDav_CheckConfigured(HWND hwnd);
bool WebDav_SettingsDlg(HWND hwnd);

// remote path helpers
std::wstring WebDav_NormalizeDir(const std::wstring& dir);
std::wstring WebDav_JoinPath(const std::wstring& dir, const std::wstring& name);
std::wstring WebDav_GetStartDir();
std::wstring WebDav_GetCachePath(const std::wstring& remotePath);
bool WebDav_EnsureLocalParentDir(const std::wstring& localPath);

// remote file browser (open or save mode)
bool WebDav_BrowseDlg(HWND hwnd, WebDavBrowseParam& param);

// transfer with UI feedback (message boxes, wait cursor)
bool WebDav_DownloadToFile(HWND hwnd, const std::wstring& remotePath, const std::wstring& localPath);
bool WebDav_DownloadToCache(HWND hwnd, const std::wstring& remotePath, std::wstring& cachePathOut);

// binding of the current document to a remote path
bool WebDav_IsBound() noexcept;
LPCWSTR WebDav_GetBoundRemotePath() noexcept;
bool WebDav_IsBoundToLocalFile(LPCWSTR localPath) noexcept;
void WebDav_Bind(const std::wstring& remotePath, const std::wstring& localPath) noexcept;
void WebDav_Unbind() noexcept;
bool WebDav_UploadBoundFile(HWND hwnd, LPCWSTR localPath) noexcept;
