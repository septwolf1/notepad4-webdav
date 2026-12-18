/******************************************************************************
*
*
* Notepad4
*
* WebDav.cpp
*   Minimal WebDAV client (HTTP/1.1 via WinHTTP) and UI helpers:
*   - Basic authentication (user name + app password, e.g. Jianguoyun / Nutstore)
*   - PROPFIND (list remote folder), GET (download), PUT (upload), MKCOL (create folder)
*   - settings dialog, remote file browser dialog
*
* See License.txt for details about distribution and modification.
*
******************************************************************************/

#include <windows.h>
#include <windowsx.h>
#include <shlwapi.h>
#include <shlobj.h>
#include <shellapi.h>
#include <commctrl.h>
#include <winhttp.h>
#include <wincrypt.h>
#include <cstdarg>
#include <cstdio>
#include <cstdlib>
#include <cctype>
#include <cwctype>
#include <string>
#include <vector>
#include <algorithm>

#include "config.h"
#include "Helpers.h"
#include "DarkMode.h"
#include "SciCall.h"
#include "Notepad4.h"
#include "Dialogs.h"
#include "WebDav.h"
#include "resource.h"

#pragma comment(lib, "winhttp.lib")
#pragma comment(lib, "crypt32.lib")

#define WEVDAV_INI_SECTION	L"WebDAV"
#define WEVDAV_DEFAULT_SERVER	L"https://dav.jianguoyun.com/dav/"
#define WEVDAV_DEFAULT_DIR	L"/Notepad4/"
#define WEVDAV_MAX_TRANSFER_SIZE	(64ULL * 1024 * 1024)

//=============================================================================
//
// Small string helpers
//

static std::wstring Utf8ToWide(const std::string &s) {
	if (s.empty()) {
		return std::wstring();
	}
	const int cch = MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), nullptr, 0);
	if (cch <= 0) {
		return std::wstring();
	}
	std::wstring w(static_cast<size_t>(cch), L'\0');
	MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), w.data(), cch);
	return w;
}

static std::string WideToUtf8(const std::wstring &w) {
	if (w.empty()) {
		return std::string();
	}
	const int cb = WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()), nullptr, 0, nullptr, nullptr);
	if (cb <= 0) {
		return std::string();
	}
	std::string s(static_cast<size_t>(cb), '\0');
	WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()), s.data(), cb, nullptr, nullptr);
	return s;
}

static std::wstring TrimSpaces(const std::wstring &s) {
	size_t first = 0;
	size_t last = s.size();
	while (first < last && static_cast<wchar_t>(s[first]) <= L' ') {
		++first;
	}
	while (last > first && static_cast<wchar_t>(s[last - 1]) <= L' ') {
		--last;
	}
	return s.substr(first, last - first);
}

static std::string TrimAscii(const std::string &s) {
	size_t first = 0;
	size_t last = s.size();
	while (first < last && static_cast<unsigned char>(s[first]) <= ' ') {
		++first;
	}
	while (last > first && static_cast<unsigned char>(s[last - 1]) <= ' ') {
		--last;
	}
	return s.substr(first, last - first);
}

static bool StartsWithNoCase(const std::wstring &s, LPCWSTR prefix) {
	const size_t len = wcslen(prefix);
	return s.size() >= len && _wcsnicmp(s.c_str(), prefix, len) == 0;
}

static std::wstring ResStr(UINT id) {
	WCHAR buf[1024];
	buf[0] = L'\0';
	GetString(id, buf, COUNTOF(buf));
	return buf;
}

static std::wstring ResFormat(UINT id, ...) {
	WCHAR fmt[1024];
	fmt[0] = L'\0';
	if (GetString(id, fmt, COUNTOF(fmt)) == 0) {
		return std::wstring();
	}
	WCHAR buf[1536];
	va_list va;
	va_start(va, id);
	wvsprintf(buf, fmt, va);
	va_end(va);
	return buf;
}

//=============================================================================
//
// Configuration
//

struct WebDavConfig {
	std::wstring server;
	std::wstring username;
	std::wstring password;
	std::wstring directory;
};

static WebDavConfig g_config;
static bool g_configLoaded = false;

static std::wstring ReadIniString(LPCWSTR key, LPCWSTR defaultValue) {
	WCHAR buf[2048];
	buf[0] = L'\0';
	GetPrivateProfileString(WEVDAV_INI_SECTION, key, defaultValue, buf, COUNTOF(buf), szIniFile);
	return buf;
}

static std::wstring ProtectPassword(const std::wstring &plain) {
	if (plain.empty()) {
		return std::wstring();
	}
	DATA_BLOB in;
	in.cbData = static_cast<DWORD>(plain.size() * sizeof(WCHAR));
	in.pbData = reinterpret_cast<BYTE *>(const_cast<wchar_t *>(plain.data()));
	DATA_BLOB out = {};
	if (!CryptProtectData(&in, L"Notepad4 WebDAV", nullptr, nullptr, nullptr, CRYPTPROTECT_UI_FORBIDDEN, &out)) {
		return std::wstring();
	}
	std::string b64(4 * ((out.cbData + 2) / 3) + 8, '\0');
	const size_t n = Base64Encode(b64.data(), out.pbData, out.cbData, false);
	LocalFree(out.pbData);
	b64.resize(n);
	return Utf8ToWide(b64);
}

static std::wstring UnprotectPassword(const std::wstring &stored) {
	if (stored.empty()) {
		return std::wstring();
	}
	const std::string b64 = WideToUtf8(stored);
	std::vector<uint8_t> raw(b64.size() + 4);
	const size_t n = Base64Decode(raw.data(), reinterpret_cast<const uint8_t *>(b64.data()), b64.size());
	if (n == 0) {
		return std::wstring();
	}
	DATA_BLOB in;
	in.cbData = static_cast<DWORD>(n);
	in.pbData = raw.data();
	DATA_BLOB out = {};
	if (!CryptUnprotectData(&in, nullptr, nullptr, nullptr, nullptr, CRYPTPROTECT_UI_FORBIDDEN, &out)) {
		return std::wstring();
	}
	std::wstring plain(reinterpret_cast<const wchar_t *>(out.pbData), out.cbData / sizeof(WCHAR));
	LocalFree(out.pbData);
	return plain;
}

std::wstring WebDav_NormalizeDir(const std::wstring &dir) {
	std::wstring s;
	s.reserve(dir.size() + 2);
	s.push_back(L'/');
	for (wchar_t ch : dir) {
		if (ch == L'\\') {
			ch = L'/';
		}
		if (ch == L'/') {
			if (s.back() != L'/') {
				s.push_back(L'/');
			}
		} else if (static_cast<unsigned int>(ch) >= 32) {
			s.push_back(ch);
		}
	}
	if (s.back() != L'/') {
		s.push_back(L'/');
	}
	return s;
}

static std::wstring NormalizeRemoteFile(const std::wstring &path) {
	std::wstring s = WebDav_NormalizeDir(path);
	while (s.size() > 1 && s.back() == L'/') {
		s.pop_back();
	}
	return s;
}

static void EnsureConfigLoaded() {
	if (!g_configLoaded) {
		WebDav_LoadConfig();
	}
}

void WebDav_LoadConfig() {
	g_config.server = TrimSpaces(ReadIniString(L"Server", WEVDAV_DEFAULT_SERVER));
	g_config.username = TrimSpaces(ReadIniString(L"User", L""));
	g_config.password = UnprotectPassword(TrimSpaces(ReadIniString(L"Password", L"")));
	g_config.directory = WebDav_NormalizeDir(TrimSpaces(ReadIniString(L"Directory", WEVDAV_DEFAULT_DIR)));
	g_configLoaded = true;
}

void WebDav_SaveConfig() {
	IniSetString(WEVDAV_INI_SECTION, L"Server", g_config.server.c_str());
	IniSetString(WEVDAV_INI_SECTION, L"User", g_config.username.c_str());
	const std::wstring encrypted = ProtectPassword(g_config.password);
	IniSetString(WEVDAV_INI_SECTION, L"Password", encrypted.c_str());
	IniSetString(WEVDAV_INI_SECTION, L"Directory", g_config.directory.c_str());
}

bool WebDav_IsConfigured() {
	EnsureConfigLoaded();
	return StrNotEmpty(g_config.server.c_str()) && StrNotEmpty(g_config.username.c_str()) && StrNotEmpty(g_config.password.c_str());
}

std::wstring WebDav_GetStartDir() {
	EnsureConfigLoaded();
	return WebDav_NormalizeDir(g_config.directory);
}

std::wstring WebDav_JoinPath(const std::wstring &dir, const std::wstring &name) {
	std::wstring n = name;
	while (!n.empty() && (n.back() == L'/' || n.back() == L'\\')) {
		n.pop_back();
	}
	while (!n.empty() && (n.front() == L'/' || n.front() == L'\\')) {
		n.erase(n.begin());
	}
	return WebDav_NormalizeDir(dir) + n;
}

//=============================================================================
//
// URL and HTTP core (WinHTTP)
//

struct UrlParts {
	std::wstring scheme;	// "http" or "https"
	std::wstring host;
	INTERNET_PORT port = 0;
	std::wstring basePath;	// always starts and ends with '/'
};

static bool ParseServerUrl(const std::wstring &url, UrlParts &parts) {
	const size_t pos = url.find(L"://");
	if (pos == std::wstring::npos) {
		return false;
	}
	std::wstring scheme = url.substr(0, pos);
	for (wchar_t &ch : scheme) {
		ch = static_cast<wchar_t>(towlower(ch));
	}
	bool https = false;
	if (scheme == L"https") {
		https = true;
	} else if (scheme == L"http") {
		https = false;
	} else {
		return false;
	}

	const size_t authStart = pos + 3;
	const size_t pathStart = url.find_first_of(L"/?#", authStart);
	std::wstring authority = url.substr(authStart, pathStart == std::wstring::npos ? std::wstring::npos : pathStart - authStart);
	if (authority.empty()) {
		return false;
	}
	const size_t at = authority.rfind(L'@');
	if (at != std::wstring::npos) {
		authority = authority.substr(at + 1);
	}

	std::wstring host;
	INTERNET_PORT port = https ? 443 : 80;
	if (!authority.empty() && authority[0] == L'[') {
		const size_t rb = authority.find(L']');
		if (rb == std::wstring::npos) {
			return false;
		}
		host = authority.substr(0, rb + 1);
		if (rb + 1 < authority.size() && authority[rb + 1] == L':') {
			const int p = _wtoi(authority.c_str() + rb + 2);
			if (p > 0 && p < 65536) {
				port = static_cast<INTERNET_PORT>(p);
			}
		}
	} else {
		const size_t colon = authority.rfind(L':');
		if (colon != std::wstring::npos) {
			host = authority.substr(0, colon);
			const int p = _wtoi(authority.c_str() + colon + 1);
			if (p > 0 && p < 65536) {
				port = static_cast<INTERNET_PORT>(p);
			}
		} else {
			host = authority;
		}
	}
	if (host.empty() || port == 0) {
		return false;
	}

	std::wstring path;
	if (pathStart != std::wstring::npos && url[pathStart] == L'/') {
		const size_t end = url.find_first_of(L"?#", pathStart);
		path = url.substr(pathStart, end == std::wstring::npos ? std::wstring::npos : end - pathStart);
	}
	if (path.empty()) {
		path = L"/";
	}
	if (path.back() != L'/') {
		path.push_back(L'/');
	}

	parts.scheme = scheme;
	parts.host = host;
	parts.port = port;
	parts.basePath = path;
	return true;
}

static std::wstring BuildOrigin(const UrlParts &u) {
	std::wstring origin = u.scheme + L"://" + u.host;
	const INTERNET_PORT defaultPort = (u.scheme == L"https") ? 443 : 80;
	if (u.port != defaultPort) {
		origin += L":";
		origin += std::to_wstring(u.port);
	}
	return origin;
}

static bool SameOrigin(const std::wstring &url, const UrlParts &other) {
	UrlParts u;
	if (!ParseServerUrl(url, u)) {
		return false;
	}
	return u.port == other.port && _wcsicmp(u.host.c_str(), other.host.c_str()) == 0;
}

static bool IsUnreservedChar(unsigned char c) {
	return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')
		|| c == '-' || c == '.' || c == '_' || c == '~';
}

// percent-encode a path (UTF-8); keep '/' as separator.
// keepPercent is used for the base path taken from the server URL, which may already be encoded.
static std::string EncodePath(const std::wstring &path, bool keepPercent) {
	const std::string utf8 = WideToUtf8(path);
	std::string out;
	out.reserve(utf8.size() + 16);
	static const char hexDigits[] = "0123456789ABCDEF";
	for (const unsigned char c : utf8) {
		if (c == '/' || IsUnreservedChar(c) || (keepPercent && c == '%')) {
			out.push_back(static_cast<char>(c));
		} else {
			out.push_back('%');
			out.push_back(hexDigits[c >> 4]);
			out.push_back(hexDigits[c & 0x0F]);
		}
	}
	return out;
}

static int HexValue(char c) {
	if (c >= '0' && c <= '9') {
		return c - '0';
	}
	if (c >= 'a' && c <= 'f') {
		return c - 'a' + 10;
	}
	if (c >= 'A' && c <= 'F') {
		return c - 'A' + 10;
	}
	return -1;
}

static std::wstring DecodePercent(const std::string &s) {
	std::string out;
	out.reserve(s.size());
	for (size_t i = 0; i < s.size(); ++i) {
		if (s[i] == '%' && i + 2 < s.size()) {
			const int hi = HexValue(s[i + 1]);
			const int lo = HexValue(s[i + 2]);
			if (hi >= 0 && lo >= 0) {
				out.push_back(static_cast<char>((hi << 4) | lo));
				i += 2;
				continue;
			}
		}
		out.push_back(s[i]);
	}
	return Utf8ToWide(out);
}

struct HttpResult {
	DWORD status = 0;	// HTTP status code, 0 on transport error
	DWORD error = 0;	// WinHTTP error code when status == 0
	bool badUrl = false;
	std::string body;
};

static std::wstring GetWinHttpErrorText(DWORD err) {
	WCHAR *buf = nullptr;
	DWORD n = 0;
	static LPCWSTR const modules[] = { L"winhttp.dll", L"wininet.dll" };
	for (LPCWSTR mod : modules) {
		HMODULE h = GetModuleHandleW(mod);
		if (!h) {
			continue;
		}
		n = FormatMessageW(FORMAT_MESSAGE_ALLOCATE_BUFFER | FORMAT_MESSAGE_FROM_HMODULE | FORMAT_MESSAGE_IGNORE_INSERTS | FORMAT_MESSAGE_MAX_WIDTH_MASK,
			h, err, MAKELANGID(LANG_NEUTRAL, SUBLANG_DEFAULT), reinterpret_cast<LPWSTR>(&buf), 0, nullptr);
		if (n && buf) {
			break;
		}
	}
	if (!n || !buf) {
		n = FormatMessageW(FORMAT_MESSAGE_ALLOCATE_BUFFER | FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS | FORMAT_MESSAGE_MAX_WIDTH_MASK,
			nullptr, err, MAKELANGID(LANG_NEUTRAL, SUBLANG_DEFAULT), reinterpret_cast<LPWSTR>(&buf), 0, nullptr);
	}
	std::wstring text;
	if (n && buf) {
		text.assign(buf, n);
	}
	if (buf) {
		LocalFree(buf);
	}
	while (!text.empty() && static_cast<wchar_t>(text.back()) <= L' ') {
		text.pop_back();
	}
	return text;
}

static std::string BuildAuthHeader() {
	const std::wstring creds = g_config.username + L":" + g_config.password;
	const std::string utf8 = WideToUtf8(creds);
	std::string b64(4 * ((utf8.size() + 2) / 3) + 8, '\0');
	const size_t n = Base64Encode(b64.data(), reinterpret_cast<const uint8_t *>(utf8.data()), utf8.size(), false);
	b64.resize(n);
	return "Authorization: Basic " + b64 + "\r\n";
}

static HttpResult HttpRequest(const std::wstring &method, const std::wstring &remotePath, const std::string *body, const std::string &extraHeaders) {
	HttpResult res;
	UrlParts server;
	if (!ParseServerUrl(g_config.server, server)) {
		res.badUrl = true;
		res.error = ERROR_WINHTTP_INVALID_URL;
		return res;
	}
	const std::wstring serverOrigin = BuildOrigin(server);
	std::wstring originUrl = serverOrigin;
	const std::string authForServer = BuildAuthHeader();
	std::wstring curMethod = method;
	const std::string *curBody = body;

	// initial request path: base path from server URL + encoded remote path
	std::string fullPath = EncodePath(server.basePath, true);
	{
		std::wstring rel = remotePath;
		if (!rel.empty() && rel[0] == L'/') {
			rel.erase(0, 1);
		}
		fullPath += EncodePath(rel, false);
	}

	for (int hop = 0; hop <= 5; ++hop) {
		UrlParts u;
		if (!ParseServerUrl(originUrl, u)) {
			res.badUrl = true;
			res.error = ERROR_WINHTTP_INVALID_URL;
			return res;
		}
		HINTERNET hSession = WinHttpOpen(L"Notepad4-WebDAV/1.0", WINHTTP_ACCESS_TYPE_DEFAULT_PROXY, WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
		if (!hSession) {
			res.error = GetLastError();
			return res;
		}
		WinHttpSetTimeouts(hSession, 15000, 15000, 30000, 60000);
		HINTERNET hConnect = WinHttpConnect(hSession, u.host.c_str(), u.port, 0);
		HINTERNET hRequest = nullptr;
		if (hConnect) {
			const DWORD flags = (u.scheme == L"https") ? WINHTTP_FLAG_SECURE : 0;
			const std::wstring wfullPath = Utf8ToWide(fullPath);
			hRequest = WinHttpOpenRequest(hConnect, curMethod.c_str(), wfullPath.c_str(), nullptr, WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES, flags);
		}
		if (!hConnect || !hRequest) {
			res.error = GetLastError();
			if (hRequest) {
				WinHttpCloseHandle(hRequest);
			}
			if (hConnect) {
				WinHttpCloseHandle(hConnect);
			}
			WinHttpCloseHandle(hSession);
			return res;
		}

		WinHttpSetCredentials(hRequest, WINHTTP_AUTH_TARGET_SERVER, WINHTTP_AUTH_SCHEME_BASIC, g_config.username.c_str(), g_config.password.c_str(), nullptr);

		std::string headers;
		if (SameOrigin(originUrl, server)) {
			headers += authForServer;
		}
		headers += extraHeaders;
		const std::wstring wheaders = Utf8ToWide(headers);

		const void *bodyPtr = (curBody && !curBody->empty()) ? static_cast<const void *>(curBody->data()) : nullptr;
		const DWORD bodyLen = (curBody && !curBody->empty()) ? static_cast<DWORD>(curBody->size()) : 0;
		BOOL ok = WinHttpSendRequest(hRequest,
			wheaders.empty() ? WINHTTP_NO_ADDITIONAL_HEADERS : wheaders.c_str(),
			wheaders.empty() ? 0 : static_cast<DWORD>(-1),
			const_cast<void *>(bodyPtr), bodyLen, bodyLen, 0);
		if (!ok) {
			res.error = GetLastError();
			WinHttpCloseHandle(hRequest);
			WinHttpCloseHandle(hConnect);
			WinHttpCloseHandle(hSession);
			return res;
		}
		ok = WinHttpReceiveResponse(hRequest, nullptr);
		if (!ok) {
			res.error = GetLastError();
			WinHttpCloseHandle(hRequest);
			WinHttpCloseHandle(hConnect);
			WinHttpCloseHandle(hSession);
			return res;
		}

		DWORD status = 0;
		DWORD statusSize = sizeof(status);
		if (!WinHttpQueryHeaders(hRequest, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER, WINHTTP_HEADER_NAME_BY_INDEX, &status, &statusSize, WINHTTP_NO_HEADER_INDEX)) {
			res.error = GetLastError();
			WinHttpCloseHandle(hRequest);
			WinHttpCloseHandle(hConnect);
			WinHttpCloseHandle(hSession);
			return res;
		}
		res.status = status;

		std::string data;
		bool readOk = true;
		for (;;) {
			DWORD avail = 0;
			if (!WinHttpQueryDataAvailable(hRequest, &avail)) {
				res.error = GetLastError();
				readOk = false;
				break;
			}
			if (avail == 0) {
				break;
			}
			const size_t oldSize = data.size();
			data.resize(oldSize + avail);
			DWORD read = 0;
			if (!WinHttpReadData(hRequest, &data[oldSize], avail, &read)) {
				res.error = GetLastError();
				readOk = false;
				data.resize(oldSize);
				break;
			}
			data.resize(oldSize + read);
			if (read == 0) {
				break;
			}
		}
		if (!readOk) {
			res.status = 0;
			WinHttpCloseHandle(hRequest);
			WinHttpCloseHandle(hConnect);
			WinHttpCloseHandle(hSession);
			return res;
		}
		res.body.swap(data);

		// follow redirects (e.g. missing trailing slash, http -> https)
		if (status == 301 || status == 302 || status == 303 || status == 307 || status == 308) {
			WCHAR locBuf[2048];
			DWORD locLen = sizeof(locBuf);
			if (WinHttpQueryHeaders(hRequest, WINHTTP_QUERY_LOCATION, WINHTTP_HEADER_NAME_BY_INDEX, locBuf, &locLen, WINHTTP_NO_HEADER_INDEX)) {
				const std::wstring loc = locBuf;
				std::wstring newOrigin;
				std::string newPath;
				if (StartsWithNoCase(loc, L"http://") || StartsWithNoCase(loc, L"https://")) {
					const size_t slash = loc.find(L'/', loc.find(L"://") + 3);
					if (slash == std::wstring::npos) {
						newOrigin = loc;
						newPath = "/";
					} else {
						newOrigin = loc.substr(0, slash);
						newPath = WideToUtf8(loc.substr(slash));
					}
				} else if (!loc.empty() && loc[0] == L'/') {
					newOrigin = originUrl;
					newPath = WideToUtf8(loc);
				} else {
					newOrigin = originUrl;
					const size_t slash = fullPath.rfind('/');
					newPath = (slash == std::string::npos ? std::string("/") : fullPath.substr(0, slash + 1)) + WideToUtf8(loc);
				}
				if (status == 303) {
					curMethod = L"GET";
					curBody = nullptr;
				}
				originUrl = newOrigin;
				fullPath = newPath;
				WinHttpCloseHandle(hRequest);
				WinHttpCloseHandle(hConnect);
				WinHttpCloseHandle(hSession);
				continue;
			}
		}

		WinHttpCloseHandle(hRequest);
		WinHttpCloseHandle(hConnect);
		WinHttpCloseHandle(hSession);
		return res;
	}

	res.status = 0;
	res.error = ERROR_WINHTTP_CANNOT_CONNECT;
	return res;
}

//=============================================================================
//
// WebDAV protocol
//

struct WebDavResult {
	enum Kind {
		Ok = 0,
		NotConfigured,
		InvalidUrl,
		Network,
		Http,
		LocalIO,
		BadResponse,
	};
	Kind kind = Ok;
	DWORD httpStatus = 0;
	DWORD error = 0;

	bool ok() const noexcept {
		return kind == Ok;
	}
};

static std::wstring WebDav_FormatError(const WebDavResult &r, const std::wstring &path) {
	switch (r.kind) {
	case WebDavResult::NotConfigured:
		return ResStr(IDS_WEBDAV_ERR_NOTCONFIGURED);
	case WebDavResult::InvalidUrl:
		return ResFormat(IDS_WEBDAV_ERR_URL, g_config.server.c_str());
	case WebDavResult::Network: {
		std::wstring detail = GetWinHttpErrorText(r.error);
		if (detail.empty()) {
			detail = L"WinHTTP error";
		}
		return ResFormat(IDS_WEBDAV_ERR_NETWORK, static_cast<int>(r.error), detail.c_str());
	}
	case WebDavResult::Http:
		switch (r.httpStatus) {
		case 401:
			return ResStr(IDS_WEBDAV_ERR_AUTH);
		case 403:
			return ResFormat(IDS_WEBDAV_ERR_FORBIDDEN, path.c_str());
		case 404:
			return ResFormat(IDS_WEBDAV_ERR_NOTFOUND, path.c_str());
		case 409:
			return ResFormat(IDS_WEBDAV_ERR_CONFLICT, path.c_str());
		case 507:
			return ResStr(IDS_WEBDAV_ERR_QUOTA);
		default:
			return ResFormat(IDS_WEBDAV_ERR_HTTP, static_cast<int>(r.httpStatus), path.c_str());
		}
	case WebDavResult::LocalIO:
		return ResFormat(IDS_WEBDAV_ERR_LOCAL, path.c_str());
	case WebDavResult::BadResponse:
	default:
		return ResStr(IDS_WEBDAV_ERR_RESPONSE);
	}
}

static void ShowWebDavError(const WebDavResult &r, const std::wstring &path) {
	const std::wstring msg = WebDav_FormatError(r, path);
	MsgBoxWarn(MB_OK, IDS_WEBDAV_ERR_FORMAT, msg.c_str());
}

static void WebDavNotify(UINT id, LPCWSTR arg) {
	const std::wstring text = ResFormat(id, arg);
	if (!text.empty()) {
		ShowNotificationW(SC_NOTIFICATIONPOSITION_BOTTOMRIGHT, text.c_str());
	}
}

// --- minimal XML scanning for PROPFIND multistatus responses ---

struct XmlTag {
	size_t start = 0;
	size_t nameStart = 0;
	size_t nameEnd = 0;
	size_t end = 0;
	bool closing = false;
};

static bool NextXmlTag(const std::string &s, size_t from, XmlTag &tag) {
	size_t lt = from;
	for (;;) {
		lt = s.find('<', lt);
		if (lt == std::string::npos) {
			return false;
		}
		size_t i = lt + 1;
		bool closing = false;
		if (i < s.size() && s[i] == '/') {
			closing = true;
			++i;
		}
		const size_t nameStart = i;
		while (i < s.size() && (isalnum(static_cast<unsigned char>(s[i])) || s[i] == ':' || s[i] == '_' || s[i] == '-')) {
			++i;
		}
		if (i == nameStart) {
			// comment, processing instruction, CDATA, doctype...
			const size_t gt = s.find('>', i);
			if (gt == std::string::npos) {
				return false;
			}
			lt = gt + 1;
			continue;
		}
		const size_t gt = s.find('>', i);
		if (gt == std::string::npos) {
			return false;
		}
		tag.start = lt;
		tag.nameStart = nameStart;
		tag.nameEnd = i;
		tag.end = gt + 1;
		tag.closing = closing;
		return true;
	}
}

static std::string XmlLocalName(const std::string &s, const XmlTag &tag) {
	size_t start = tag.nameStart;
	for (size_t i = tag.nameStart; i < tag.nameEnd; ++i) {
		if (s[i] == ':') {
			start = i + 1;
		}
	}
	std::string name = s.substr(start, tag.nameEnd - start);
	for (char &c : name) {
		c = static_cast<char>(tolower(static_cast<unsigned char>(c)));
	}
	return name;
}

static void AppendUtf8(std::string &out, unsigned long cp) {
	if (cp < 0x80) {
		out.push_back(static_cast<char>(cp));
	} else if (cp < 0x800) {
		out.push_back(static_cast<char>(0xC0 | (cp >> 6)));
		out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
	} else if (cp < 0x10000) {
		out.push_back(static_cast<char>(0xE0 | (cp >> 12)));
		out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
		out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
	} else {
		out.push_back(static_cast<char>(0xF0 | (cp >> 18)));
		out.push_back(static_cast<char>(0x80 | ((cp >> 12) & 0x3F)));
		out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
		out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
	}
}

static std::string XmlUnescape(const std::string &in) {
	std::string out;
	out.reserve(in.size());
	for (size_t i = 0; i < in.size(); ++i) {
		if (in[i] != '&') {
			out.push_back(in[i]);
			continue;
		}
		const size_t semi = in.find(';', i);
		if (semi == std::string::npos || semi - i > 12) {
			out.push_back(in[i]);
			continue;
		}
		const std::string ent = in.substr(i + 1, semi - i - 1);
		if (ent == "amp") {
			out.push_back('&');
		} else if (ent == "lt") {
			out.push_back('<');
		} else if (ent == "gt") {
			out.push_back('>');
		} else if (ent == "quot") {
			out.push_back('"');
		} else if (ent == "apos") {
			out.push_back('\'');
		} else if (!ent.empty() && ent[0] == '#') {
			const unsigned long cp = (ent.size() > 1 && (ent[1] == 'x' || ent[1] == 'X'))
				? strtoul(ent.c_str() + 2, nullptr, 16) : strtoul(ent.c_str() + 1, nullptr, 10);
			AppendUtf8(out, cp);
		} else {
			out.append(in, i, semi - i + 1);
		}
		i = semi;
	}
	return out;
}

static bool ParseHttpDate(const std::string &s, SYSTEMTIME &localTime) {
	const char *p = s.c_str();
	while (*p && !isdigit(static_cast<unsigned char>(*p))) {
		++p;
	}
	int day = 0, year = 0, hh = 0, mm = 0, ss = 0;
	char mon[8] = {};
	if (sscanf(p, "%d %3s %d %d:%d:%d", &day, mon, &year, &hh, &mm, &ss) != 6) {
		return false;
	}
	static const char *const months[] = { "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec" };
	int month = 0;
	for (int i = 0; i < 12; ++i) {
		if (_stricmp(mon, months[i]) == 0) {
			month = i + 1;
			break;
		}
	}
	if (month == 0 || year < 1601 || day < 1 || day > 31) {
		return false;
	}
	SYSTEMTIME utc = {};
	utc.wYear = static_cast<WORD>(year);
	utc.wMonth = static_cast<WORD>(month);
	utc.wDay = static_cast<WORD>(day);
	utc.wHour = static_cast<WORD>(hh);
	utc.wMinute = static_cast<WORD>(mm);
	utc.wSecond = static_cast<WORD>(ss);
	FILETIME ft;
	FILETIME lft;
	SYSTEMTIME lst;
	if (!SystemTimeToFileTime(&utc, &ft)) {
		return false;
	}
	if (!FileTimeToLocalFileTime(&ft, &lft)) {
		return false;
	}
	if (!FileTimeToSystemTime(&lft, &lst)) {
		return false;
	}
	localTime = lst;
	return true;
}

// convert an href from PROPFIND into a path relative to the WebDAV root (starts with '/')
static bool HrefToRemotePath(const std::string &href, const UrlParts &server, std::wstring &remotePath) {
	std::string path = TrimAscii(href);
	const size_t scheme = path.find("://");
	if (scheme != std::string::npos) {
		const size_t slash = path.find('/', scheme + 3);
		path = (slash == std::string::npos) ? std::string("/") : path.substr(slash);
	}
	std::wstring decoded = DecodePercent(XmlUnescape(path));
	if (decoded.empty()) {
		return false;
	}
	if (decoded[0] != L'/') {
		decoded.insert(decoded.begin(), L'/');
	}
	const std::wstring base = DecodePercent(WideToUtf8(server.basePath));
	if (decoded.size() >= base.size() && CompareStringOrdinal(decoded.c_str(), static_cast<int>(base.size()), base.c_str(), static_cast<int>(base.size()), TRUE) == CSTR_EQUAL) {
		std::wstring rel = decoded.substr(base.size());
		if (rel.empty()) {
			remotePath = L"/";
		} else {
			remotePath = L"/" + rel;
		}
	} else if (decoded.size() + 1 == base.size() && CompareStringOrdinal(decoded.c_str(), static_cast<int>(decoded.size()), base.c_str(), static_cast<int>(decoded.size()), TRUE) == CSTR_EQUAL) {
		remotePath = L"/";
	} else {
		remotePath = decoded;
	}
	return true;
}

static void ParsePropfind(const std::string &xml, const std::wstring &requestDir, const UrlParts &server, std::vector<WebDavEntry> &entries) {
	size_t pos = 0;
	XmlTag tag;
	while (NextXmlTag(xml, pos, tag)) {
		pos = tag.end;
		if (tag.closing || XmlLocalName(xml, tag) != "response") {
			continue;
		}
		const size_t contentStart = tag.end;
		size_t contentEnd = xml.size();
		size_t scan = contentStart;
		XmlTag inner;
		while (NextXmlTag(xml, scan, inner)) {
			scan = inner.end;
			if (inner.closing && XmlLocalName(xml, inner) == "response") {
				contentEnd = inner.start;
				break;
			}
		}
		pos = scan;

		const std::string content = xml.substr(contentStart, contentEnd - contentStart);
		std::string href;
		std::string lenText;
		std::string modText;
		bool isDir = false;
		size_t cpos = 0;
		while (NextXmlTag(content, cpos, inner)) {
			cpos = inner.end;
			if (inner.closing) {
				continue;
			}
			const std::string name = XmlLocalName(content, inner);
			if (name == "collection") {
				isDir = true;
				continue;
			}
			if (name == "href" || name == "getcontentlength" || name == "getlastmodified") {
				const size_t lt = content.find('<', inner.end);
				if (lt == std::string::npos) {
					break;
				}
				const std::string text = TrimAscii(content.substr(inner.end, lt - inner.end));
				if (name == "href") {
					href = text;
				} else if (name == "getcontentlength") {
					lenText = text;
				} else {
					modText = text;
				}
				cpos = lt;
			}
		}
		if (href.empty()) {
			continue;
		}
		std::wstring remote;
		if (!HrefToRemotePath(href, server, remote)) {
			continue;
		}
		if (remote.back() != L'/') {
			// some servers omit the trailing slash for collections
			if (isDir) {
				remote.push_back(L'/');
			}
		}
		if (remote == requestDir) {
			continue;	// the requested directory itself
		}
		// only direct children
		std::wstring name;
		if (remote.size() > requestDir.size()) {
			name = remote.substr(requestDir.size());
		}
		if (isDir && !name.empty() && name.back() == L'/') {
			name.pop_back();
		}
		if (name.empty() || name.find(L'/') != std::wstring::npos || name == L"." || name == L"..") {
			continue;
		}
		WebDavEntry e;
		e.name = name;
		e.path = remote;
		e.isDir = isDir;
		if (!isDir && !lenText.empty()) {
			e.size = _wcstoui64(Utf8ToWide(lenText).c_str(), nullptr, 10);
		}
		if (!modText.empty()) {
			e.hasModified = ParseHttpDate(modText, e.modified);
		}
		entries.push_back(std::move(e));
	}
}

static const char *const kPropfindBody =
	"<?xml version=\"1.0\" encoding=\"utf-8\"?>\r\n"
	"<d:propfind xmlns:d=\"DAV:\"><d:prop>"
	"<d:resourcetype/><d:getcontentlength/><d:getlastmodified/>"
	"</d:prop></d:propfind>";

static WebDavResult Propfind(const std::wstring &dir, std::vector<WebDavEntry> &entries, bool depthOne) {
	WebDavResult r;
	if (!WebDav_IsConfigured()) {
		r.kind = WebDavResult::NotConfigured;
		return r;
	}
	UrlParts server;
	if (!ParseServerUrl(g_config.server, server)) {
		r.kind = WebDavResult::InvalidUrl;
		return r;
	}
	const std::string body(kPropfindBody);
	const std::string headers = std::string("Depth: ") + (depthOne ? "1" : "0") + "\r\nContent-Type: application/xml; charset=utf-8\r\n";
	HttpResult h = HttpRequest(L"PROPFIND", dir, &body, headers);
	if (h.badUrl) {
		r.kind = WebDavResult::InvalidUrl;
		return r;
	}
	if (h.status == 0) {
		r.kind = WebDavResult::Network;
		r.error = h.error;
		return r;
	}
	if (h.status != 207 && (h.status < 200 || h.status >= 300)) {
		r.kind = WebDavResult::Http;
		r.httpStatus = h.status;
		return r;
	}
	if (depthOne) {
		ParsePropfind(h.body, dir, server, entries);
	}
	r.kind = WebDavResult::Ok;
	return r;
}

static WebDavResult Mkcol(const std::wstring &dir) {
	WebDavResult r;
	if (!WebDav_IsConfigured()) {
		r.kind = WebDavResult::NotConfigured;
		return r;
	}
	HttpResult h = HttpRequest(L"MKCOL", dir, nullptr, std::string());
	if (h.badUrl) {
		r.kind = WebDavResult::InvalidUrl;
		return r;
	}
	if (h.status == 0) {
		r.kind = WebDavResult::Network;
		r.error = h.error;
		return r;
	}
	// 405: already exists
	if ((h.status >= 200 && h.status < 300) || h.status == 405) {
		r.kind = WebDavResult::Ok;
		return r;
	}
	r.kind = WebDavResult::Http;
	r.httpStatus = h.status;
	return r;
}

// create all missing parent collections of a remote file path (best effort)
static void EnsureRemoteParents(const std::wstring &remoteFile) {
	const size_t slash = remoteFile.rfind(L'/');
	if (slash == std::wstring::npos || slash == 0) {
		return;
	}
	const std::wstring dir = remoteFile.substr(0, slash + 1);
	size_t pos = 1;
	while (pos < dir.size()) {
		const size_t next = dir.find(L'/', pos);
		if (next == std::wstring::npos) {
			break;
		}
		Mkcol(dir.substr(0, next + 1));
		pos = next + 1;
	}
}

static WebDavResult GetRemoteFile(const std::wstring &remotePath, std::string &data) {
	WebDavResult r;
	if (!WebDav_IsConfigured()) {
		r.kind = WebDavResult::NotConfigured;
		return r;
	}
	HttpResult h = HttpRequest(L"GET", remotePath, nullptr, std::string());
	if (h.badUrl) {
		r.kind = WebDavResult::InvalidUrl;
		return r;
	}
	if (h.status == 0) {
		r.kind = WebDavResult::Network;
		r.error = h.error;
		return r;
	}
	if (h.status < 200 || h.status >= 300) {
		r.kind = WebDavResult::Http;
		r.httpStatus = h.status;
		return r;
	}
	data.swap(h.body);
	r.kind = WebDavResult::Ok;
	return r;
}

static WebDavResult PutRemoteFile(const std::wstring &remotePath, const std::string &data) {
	WebDavResult r;
	if (!WebDav_IsConfigured()) {
		r.kind = WebDavResult::NotConfigured;
		return r;
	}
	const std::string headers("Content-Type: application/octet-stream\r\n");
	HttpResult h = HttpRequest(L"PUT", remotePath, &data, headers);
	if (h.status == 409) {
		// parent collection missing: create it and retry once
		EnsureRemoteParents(remotePath);
		h = HttpRequest(L"PUT", remotePath, &data, headers);
	}
	if (h.badUrl) {
		r.kind = WebDavResult::InvalidUrl;
		return r;
	}
	if (h.status == 0) {
		r.kind = WebDavResult::Network;
		r.error = h.error;
		return r;
	}
	if (h.status < 200 || h.status >= 300) {
		r.kind = WebDavResult::Http;
		r.httpStatus = h.status;
		return r;
	}
	r.kind = WebDavResult::Ok;
	return r;
}

//=============================================================================
//
// Local cache files
//

static std::wstring SanitizeLocalName(const std::wstring &name) {
	std::wstring out;
	out.reserve(name.size());
	for (wchar_t ch : name) {
		if (ch < 32 || ch == L'<' || ch == L'>' || ch == L':' || ch == L'"' || ch == L'/' || ch == L'\\' || ch == L'|' || ch == L'?' || ch == L'*') {
			out.push_back(L'_');
		} else {
			out.push_back(ch);
		}
	}
	while (!out.empty() && (out.back() == L' ' || out.back() == L'.')) {
		out.pop_back();
	}
	if (out.empty() || out == L"." || out == L"..") {
		out = L"_";
	}
	if (out.size() > 120) {
		out.resize(120);
	}
	return out;
}

static std::wstring GetCacheRoot() {
	std::wstring root;
	PWSTR path = nullptr;
	if (SUCCEEDED(SHGetKnownFolderPath(FOLDERID_LocalAppData, KF_FLAG_CREATE, nullptr, &path)) && path) {
		root = path;
		CoTaskMemFree(path);
	}
	if (root.empty()) {
		WCHAR temp[MAX_PATH];
		temp[0] = L'\0';
		GetTempPathW(COUNTOF(temp), temp);
		root = temp;
	}
	root += L"\\Notepad4\\WebDAV";
	return root;
}

std::wstring WebDav_GetCachePath(const std::wstring &remotePath) {
	std::wstring result = GetCacheRoot();
	const std::wstring path = NormalizeRemoteFile(remotePath);
	size_t i = 0;
	while (i < path.size()) {
		size_t j = path.find(L'/', i);
		if (j == std::wstring::npos) {
			j = path.size();
		}
		if (j > i) {
			result += L'\\';
			result += SanitizeLocalName(path.substr(i, j - i));
		}
		i = j + 1;
	}
	return result;
}

static bool EnsureLocalParentDir(const std::wstring &filePath) {
	const size_t pos = filePath.rfind(L'\\');
	if (pos == std::wstring::npos || pos == 0) {
		return false;
	}
	const std::wstring dir = filePath.substr(0, pos);
	const int r = SHCreateDirectoryExW(nullptr, dir.c_str(), nullptr);
	return r == ERROR_SUCCESS || r == ERROR_ALREADY_EXISTS || r == ERROR_FILE_EXISTS;
}

bool WebDav_EnsureLocalParentDir(const std::wstring &localPath) {
	return EnsureLocalParentDir(localPath);
}

static bool ReadLocalFile(const std::wstring &path, std::string &data) {
	HANDLE h = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
		nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
	if (h == INVALID_HANDLE_VALUE) {
		return false;
	}
	LARGE_INTEGER size = {};
	if (!GetFileSizeEx(h, &size) || size.QuadPart < 0 || static_cast<unsigned long long>(size.QuadPart) > WEVDAV_MAX_TRANSFER_SIZE) {
		CloseHandle(h);
		return false;
	}
	data.resize(static_cast<size_t>(size.QuadPart));
	size_t total = 0;
	bool ok = true;
	while (total < data.size()) {
		DWORD read = 0;
		const DWORD chunk = static_cast<DWORD>(min<size_t>(data.size() - total, 1u << 20));
		if (!ReadFile(h, &data[total], chunk, &read, nullptr) || read == 0) {
			ok = false;
			break;
		}
		total += read;
	}
	CloseHandle(h);
	return ok;
}

static bool WriteLocalFile(const std::wstring &path, const std::string &data) {
	if (!EnsureLocalParentDir(path)) {
		return false;
	}
	HANDLE h = CreateFileW(path.c_str(), GENERIC_WRITE, FILE_SHARE_READ, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
	if (h == INVALID_HANDLE_VALUE) {
		return false;
	}
	size_t total = 0;
	bool ok = true;
	while (total < data.size()) {
		DWORD written = 0;
		const DWORD chunk = static_cast<DWORD>(min<size_t>(data.size() - total, 1u << 20));
		if (!WriteFile(h, &data[total], chunk, &written, nullptr) || written == 0) {
			ok = false;
			break;
		}
		total += written;
	}
	CloseHandle(h);
	return ok;
}

//=============================================================================
//
// Document binding
//

static std::wstring g_boundRemote;	// remote path of the document currently bound, empty if none
static std::wstring g_boundLocal;	// local cache file path of the bound document

bool WebDav_IsBound() noexcept {
	return !g_boundRemote.empty();
}

LPCWSTR WebDav_GetBoundRemotePath() noexcept {
	return g_boundRemote.c_str();
}

bool WebDav_IsBoundToLocalFile(LPCWSTR localPath) noexcept {
	return !g_boundLocal.empty() && localPath != nullptr && PathEqual(g_boundLocal.c_str(), localPath);
}

void WebDav_Bind(const std::wstring &remotePath, const std::wstring &localPath) noexcept {
	g_boundRemote = NormalizeRemoteFile(remotePath);
	g_boundLocal = localPath;
}

void WebDav_Unbind() noexcept {
	g_boundRemote.clear();
	g_boundLocal.clear();
}

bool WebDav_UploadBoundFile(HWND hwnd, LPCWSTR localPath) noexcept {
	UNREFERENCED_PARAMETER(hwnd);
	if (g_boundRemote.empty() || !WebDav_IsBoundToLocalFile(localPath)) {
		return true;
	}
	std::string data;
	if (!ReadLocalFile(localPath, data)) {
		MsgBoxWarn(MB_OK, IDS_WEBDAV_ERR_LOCAL_READ, localPath);
		return false;
	}
	BeginWaitCursor();
	const WebDavResult r = PutRemoteFile(g_boundRemote, data);
	EndWaitCursor();
	if (!r.ok()) {
		ShowWebDavError(r, g_boundRemote);
		return false;
	}
	WebDavNotify(IDS_WEBDAV_UPLOADED, g_boundRemote.c_str());
	return true;
}

bool WebDav_DownloadToFile(HWND hwnd, const std::wstring &remotePath, const std::wstring &localPath) {
	UNREFERENCED_PARAMETER(hwnd);
	std::string data;
	BeginWaitCursor();
	const WebDavResult r = GetRemoteFile(remotePath, data);
	EndWaitCursor();
	if (!r.ok()) {
		ShowWebDavError(r, remotePath);
		return false;
	}
	if (!WriteLocalFile(localPath, data)) {
		MsgBoxWarn(MB_OK, IDS_WEBDAV_ERR_LOCAL, localPath.c_str());
		return false;
	}
	return true;
}

bool WebDav_DownloadToCache(HWND hwnd, const std::wstring &remotePath, std::wstring &cachePathOut) {
	cachePathOut = WebDav_GetCachePath(remotePath);
	if (cachePathOut.size() >= MAX_PATH - 1) {
		MsgBoxWarn(MB_OK, IDS_WEBDAV_ERR_LOCALPATH, cachePathOut.c_str());
		return false;
	}
	if (!WebDav_DownloadToFile(hwnd, remotePath, cachePathOut)) {
		return false;
	}
	WebDavNotify(IDS_WEBDAV_DOWNLOADED, NormalizeRemoteFile(remotePath).c_str());
	return true;
}

bool WebDav_CheckConfigured(HWND hwnd) {
	if (WebDav_IsConfigured()) {
		return true;
	}
	if (MsgBoxWarn(MB_YESNO, IDS_WEBDAV_ASK_CONFIGURE) == IDYES) {
		WebDav_SettingsDlg(hwnd);
	}
	return WebDav_IsConfigured();
}

//=============================================================================
//
// Settings dialog
//

static void NormalizeConfig(WebDavConfig &cfg) {
	cfg.server = TrimSpaces(cfg.server);
	cfg.username = TrimSpaces(cfg.username);
	cfg.directory = WebDav_NormalizeDir(TrimSpaces(cfg.directory));
}

static bool ValidateConfig(HWND hwnd, WebDavConfig &cfg) {
	NormalizeConfig(cfg);
	UrlParts parts;
	if (cfg.server.empty()) {
		MsgBoxWarn(MB_OK, IDS_WEBDAV_ERR_NEED_URL);
		SetFocus(GetDlgItem(hwnd, IDC_WEBDAV_SERVER));
		return false;
	}
	if (!ParseServerUrl(cfg.server, parts)) {
		MsgBoxWarn(MB_OK, IDS_WEBDAV_ERR_URL, cfg.server.c_str());
		SetFocus(GetDlgItem(hwnd, IDC_WEBDAV_SERVER));
		return false;
	}
	if (cfg.username.empty()) {
		MsgBoxWarn(MB_OK, IDS_WEBDAV_ERR_NEED_USER);
		SetFocus(GetDlgItem(hwnd, IDC_WEBDAV_USERNAME));
		return false;
	}
	if (cfg.password.empty()) {
		MsgBoxWarn(MB_OK, IDS_WEBDAV_ERR_NEED_PASSWORD);
		SetFocus(GetDlgItem(hwnd, IDC_WEBDAV_PASSWORD));
		return false;
	}
	return true;
}

static WebDavConfig ReadConfigFromDialog(HWND hwnd) {
	WebDavConfig cfg;
	WCHAR buf[1024];
	GetDlgItemText(hwnd, IDC_WEBDAV_SERVER, buf, COUNTOF(buf));
	cfg.server = buf;
	GetDlgItemText(hwnd, IDC_WEBDAV_USERNAME, buf, COUNTOF(buf));
	cfg.username = buf;
	GetDlgItemText(hwnd, IDC_WEBDAV_PASSWORD, buf, COUNTOF(buf));
	cfg.password = buf;
	GetDlgItemText(hwnd, IDC_WEBDAV_DIRECTORY, buf, COUNTOF(buf));
	cfg.directory = buf;
	return cfg;
}

static INT_PTR CALLBACK WebDavSettingsDlgProc(HWND hwnd, UINT umsg, WPARAM wParam, LPARAM lParam) {
	UNREFERENCED_PARAMETER(lParam);

	switch (umsg) {
	case WM_INITDIALOG:
		SetDlgItemText(hwnd, IDC_WEBDAV_SERVER, g_config.server.c_str());
		SetDlgItemText(hwnd, IDC_WEBDAV_USERNAME, g_config.username.c_str());
		SetDlgItemText(hwnd, IDC_WEBDAV_PASSWORD, g_config.password.c_str());
		SetDlgItemText(hwnd, IDC_WEBDAV_DIRECTORY, g_config.directory.c_str());
		SendDlgItemMessage(hwnd, IDC_WEBDAV_SERVER, EM_LIMITTEXT, 511, 0);
		SendDlgItemMessage(hwnd, IDC_WEBDAV_USERNAME, EM_LIMITTEXT, 255, 0);
		SendDlgItemMessage(hwnd, IDC_WEBDAV_PASSWORD, EM_LIMITTEXT, 255, 0);
		SendDlgItemMessage(hwnd, IDC_WEBDAV_DIRECTORY, EM_LIMITTEXT, 511, 0);
		DarkMode_InitDialog(hwnd);
		return TRUE;

	case WM_COMMAND:
		switch (LOWORD(wParam)) {
		case IDC_WEBDAV_TEST: {
			WebDavConfig cfg = ReadConfigFromDialog(hwnd);
			if (!ValidateConfig(hwnd, cfg)) {
				break;
			}
			const WebDavConfig saved = g_config;
			g_config = cfg;

			BeginWaitCursor();
			std::vector<WebDavEntry> dummy;
			WebDavResult r = Propfind(cfg.directory, dummy, false);
			bool dirExists = r.ok();
			if (!r.ok() && r.kind == WebDavResult::Http && r.httpStatus == 404) {
				r = Propfind(L"/", dummy, false);
			}
			EndWaitCursor();

			if (r.ok()) {
				if (dirExists) {
					MsgBoxInfo(MB_OK, IDS_WEBDAV_TEST_OK, cfg.directory.c_str());
				} else {
					MsgBoxInfo(MB_OK, IDS_WEBDAV_TEST_OK_NODIR, cfg.directory.c_str());
				}
			} else {
				const std::wstring msg = WebDav_FormatError(r, cfg.directory);
				MsgBoxWarn(MB_OK, IDS_WEBDAV_ERR_FORMAT, msg.c_str());
			}
			g_config = saved;
		} break;

		case IDOK: {
			WebDavConfig cfg = ReadConfigFromDialog(hwnd);
			if (!ValidateConfig(hwnd, cfg)) {
				break;
			}
			g_config = cfg;
			WebDav_SaveConfig();
			EndDialog(hwnd, IDOK);
		} break;

		case IDCANCEL:
			EndDialog(hwnd, IDCANCEL);
			break;
		}
		return TRUE;
	}
	return FALSE;
}

bool WebDav_SettingsDlg(HWND hwnd) {
	EnsureConfigLoaded();
	const INT_PTR result = ThemedDialogBoxParam(g_hInstance, MAKEINTRESOURCE(IDD_WEBDAV_SETTINGS), hwnd, WebDavSettingsDlgProc, 0);
	return result == IDOK;
}

//=============================================================================
//
// Small input dialog (used for "New Folder")
//

struct WebDavInputParam {
	UINT titleId = 0;
	UINT labelId = 0;
	std::wstring value;
};

static INT_PTR CALLBACK WebDavInputDlgProc(HWND hwnd, UINT umsg, WPARAM wParam, LPARAM lParam) {
	switch (umsg) {
	case WM_INITDIALOG: {
		SetWindowLongPtr(hwnd, DWLP_USER, lParam);
		const WebDavInputParam *param = reinterpret_cast<const WebDavInputParam *>(lParam);
		if (param->titleId != 0) {
			SetWindowText(hwnd, ResStr(param->titleId).c_str());
		}
		if (param->labelId != 0) {
			SetDlgItemText(hwnd, IDC_WEBDAV_INPUT_LABEL, ResStr(param->labelId).c_str());
		}
		HWND hwndEdit = GetDlgItem(hwnd, IDC_WEBDAV_INPUT_EDIT);
		SendMessage(hwndEdit, EM_LIMITTEXT, 255, 0);
		SetWindowText(hwndEdit, param->value.c_str());
		SendMessage(hwndEdit, EM_SETSEL, 0, -1);
		DarkMode_InitDialog(hwnd);
		SetFocus(hwndEdit);
		return FALSE;
	}

	case WM_COMMAND:
		switch (LOWORD(wParam)) {
		case IDOK: {
			WebDavInputParam *param = reinterpret_cast<WebDavInputParam *>(GetWindowLongPtr(hwnd, DWLP_USER));
			WCHAR buf[512];
			GetDlgItemText(hwnd, IDC_WEBDAV_INPUT_EDIT, buf, COUNTOF(buf));
			const std::wstring value = TrimSpaces(buf);
			if (value.empty()) {
				MessageBeep(MB_OK);
				break;
			}
			param->value = value;
			EndDialog(hwnd, IDOK);
		} break;

		case IDCANCEL:
			EndDialog(hwnd, IDCANCEL);
			break;
		}
		return TRUE;
	}
	return FALSE;
}

static bool WebDavInputDlg(HWND hwnd, UINT titleId, UINT labelId, std::wstring &value) {
	WebDavInputParam param;
	param.titleId = titleId;
	param.labelId = labelId;
	param.value = value;
	if (ThemedDialogBoxParam(g_hInstance, MAKEINTRESOURCE(IDD_WEBDAV_INPUT), hwnd, WebDavInputDlgProc, reinterpret_cast<LPARAM>(&param)) == IDOK) {
		value = param.value;
		return true;
	}
	return false;
}

//=============================================================================
//
// Remote file browser dialog
//

struct WebDavBrowseState {
	WebDavBrowseParam *param = nullptr;
	std::vector<WebDavEntry> entries;
};

static bool IsValidRemoteName(const std::wstring &name) {
	if (name.empty() || name == L"." || name == L"..") {
		return false;
	}
	for (wchar_t ch : name) {
		if (ch < 32 || ch == L'/' || ch == L'\\' || ch == L':' || ch == L'*' || ch == L'?' || ch == L'"' || ch == L'<' || ch == L'>' || ch == L'|') {
			return false;
		}
	}
	return true;
}

static std::wstring FormatSize(unsigned long long size) {
	WCHAR buf[64];
	if (size < 1024ULL) {
		wsprintf(buf, L"%I64u B", size);
	} else if (size < 1024ULL * 1024ULL) {
		const unsigned long long whole = size / 1024ULL;
		const unsigned long long frac = (size % 1024ULL) * 10ULL / 1024ULL;
		if (frac == 0) {
			wsprintf(buf, L"%I64u KB", whole);
		} else {
			wsprintf(buf, L"%I64u.%I64u KB", whole, frac);
		}
	} else if (size < 1024ULL * 1024ULL * 1024ULL) {
		const unsigned long long whole = size / (1024ULL * 1024ULL);
		const unsigned long long frac = (size % (1024ULL * 1024ULL)) * 10ULL / (1024ULL * 1024ULL);
		if (frac == 0) {
			wsprintf(buf, L"%I64u MB", whole);
		} else {
			wsprintf(buf, L"%I64u.%I64u MB", whole, frac);
		}
	} else {
		const unsigned long long whole = size / (1024ULL * 1024ULL * 1024ULL);
		const unsigned long long frac = (size % (1024ULL * 1024ULL * 1024ULL)) * 10ULL / (1024ULL * 1024ULL * 1024ULL);
		if (frac == 0) {
			wsprintf(buf, L"%I64u GB", whole);
		} else {
			wsprintf(buf, L"%I64u.%I64u GB", whole, frac);
		}
	}
	return buf;
}

static std::wstring FormatLocalTime(const SYSTEMTIME &st) {
	WCHAR buf[64];
	wsprintf(buf, L"%04u-%02u-%02u %02u:%02u", st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute);
	return buf;
}

static std::wstring ParentRemoteDir(const std::wstring &dir) {
	std::wstring d = WebDav_NormalizeDir(dir);
	if (d == L"/") {
		return d;
	}
	d.pop_back();	// remove trailing '/'
	const size_t slash = d.rfind(L'/');
	if (slash == std::wstring::npos) {
		return L"/";
	}
	return d.substr(0, slash + 1);
}

static void WebDavBrowseUpdateOk(HWND hwnd, const WebDavBrowseState *st) {
	bool enable = false;
	if (st->param->saveMode) {
		enable = GetWindowTextLength(GetDlgItem(hwnd, IDC_WEBDAV_FILENAME)) > 0;
	} else {
		HWND hwndLV = GetDlgItem(hwnd, IDC_WEBDAV_LIST);
		const int sel = ListView_GetNextItem(hwndLV, -1, LVNI_SELECTED);
		enable = sel >= 0 && static_cast<size_t>(sel) < st->entries.size() && !st->entries[static_cast<size_t>(sel)].isDir;
	}
	EnableWindow(GetDlgItem(hwnd, IDOK), enable);
}

static bool WebDavBrowseLoadDir(HWND hwnd, WebDavBrowseState *st, bool showError) {
	std::vector<WebDavEntry> entries;
	BeginWaitCursor();
	const WebDavResult r = Propfind(st->param->dir, entries, true);
	EndWaitCursor();
	if (!r.ok()) {
		if (r.kind == WebDavResult::Http && r.httpStatus == 404 && st->param->dir != L"/") {
			st->param->dir = L"/";
			return WebDavBrowseLoadDir(hwnd, st, showError);
		}
		if (showError) {
			ShowWebDavError(r, st->param->dir);
		}
		return false;
	}

	std::sort(entries.begin(), entries.end(), [](const WebDavEntry &a, const WebDavEntry &b) {
		if (a.isDir != b.isDir) {
			return a.isDir > b.isDir;
		}
		return _wcsicmp(a.name.c_str(), b.name.c_str()) < 0;
	});
	st->entries = std::move(entries);

	HWND hwndLV = GetDlgItem(hwnd, IDC_WEBDAV_LIST);
	SendMessage(hwndLV, WM_SETREDRAW, FALSE, 0);
	ListView_DeleteAllItems(hwndLV);
	for (size_t i = 0; i < st->entries.size(); ++i) {
		const WebDavEntry &e = st->entries[i];
		LVITEMW item = {};
		item.mask = LVIF_TEXT | LVIF_PARAM;
		item.iItem = static_cast<int>(i);
		item.pszText = const_cast<LPWSTR>(e.name.c_str());
		item.lParam = static_cast<LPARAM>(i);
		ListView_InsertItem(hwndLV, &item);
		if (!e.isDir) {
			std::wstring size = FormatSize(e.size);
			ListView_SetItemText(hwndLV, static_cast<int>(i), 1, size.data());
		}
		if (e.hasModified) {
			std::wstring time = FormatLocalTime(e.modified);
			ListView_SetItemText(hwndLV, static_cast<int>(i), 2, time.data());
		}
	}
	SendMessage(hwndLV, WM_SETREDRAW, TRUE, 0);
	InvalidateRect(hwndLV, nullptr, TRUE);

	const std::wstring pathText = L"WebDAV: " + st->param->dir;
	SetDlgItemText(hwnd, IDC_WEBDAV_PATH, pathText.c_str());
	SetDlgItemText(hwnd, IDC_WEBDAV_STATUS, ResFormat(IDS_WEBDAV_STATUS_FMT, static_cast<int>(st->entries.size())).c_str());
	if (!st->param->saveMode) {
		SetDlgItemText(hwnd, IDC_WEBDAV_FILENAME, L"");
	}
	EnableWindow(GetDlgItem(hwnd, IDC_WEBDAV_UP), st->param->dir != L"/");
	WebDavBrowseUpdateOk(hwnd, st);
	return true;
}

static void WebDavBrowseEnterDir(HWND hwnd, WebDavBrowseState *st, const std::wstring &dir) {
	st->param->dir = WebDav_NormalizeDir(dir);
	WebDavBrowseLoadDir(hwnd, st, true);
}

static INT_PTR CALLBACK WebDavBrowseDlgProc(HWND hwnd, UINT umsg, WPARAM wParam, LPARAM lParam) {
	switch (umsg) {
	case WM_INITDIALOG: {
		WebDavBrowseState *st = new (std::nothrow) WebDavBrowseState();
		if (!st) {
			EndDialog(hwnd, IDCANCEL);
			return FALSE;
		}
		st->param = reinterpret_cast<WebDavBrowseParam *>(lParam);
		SetWindowLongPtr(hwnd, DWLP_USER, reinterpret_cast<LONG_PTR>(st));

		SetWindowText(hwnd, ResStr(st->param->saveMode ? IDS_WEBDAV_SAVE_TITLE : IDS_WEBDAV_OPEN_TITLE).c_str());
		SetDlgItemText(hwnd, IDOK, ResStr(st->param->saveMode ? IDS_WEBDAV_BTN_SAVE : IDS_WEBDAV_BTN_OPEN).c_str());

		HWND hwndLV = GetDlgItem(hwnd, IDC_WEBDAV_LIST);
		DarkMode_InitFileListView(hwndLV);
		ListView_SetExtendedListViewStyle(hwndLV, LVS_EX_FULLROWSELECT | LVS_EX_DOUBLEBUFFER);
		ListView_SetUnicodeFormat(hwndLV, TRUE);

		struct ColumnDef { UINT id; int width; int format; };
		static const ColumnDef columns[] = {
			{ IDS_WEBDAV_COL_NAME, 168, LVCFMT_LEFT },
			{ IDS_WEBDAV_COL_SIZE, 66, LVCFMT_RIGHT },
			{ IDS_WEBDAV_COL_MODIFIED, 118, LVCFMT_LEFT },
		};
		for (int i = 0; i < static_cast<int>(COUNTOF(columns)); ++i) {
			std::wstring text = ResStr(columns[i].id);
			LVCOLUMNW col = {};
			col.mask = LVCF_TEXT | LVCF_WIDTH | LVCF_SUBITEM | LVCF_FMT;
			col.fmt = columns[i].format;
			col.cx = columns[i].width;
			col.pszText = text.data();
			col.iSubItem = i;
			ListView_InsertColumn(hwndLV, i, &col);
		}

		SendDlgItemMessage(hwnd, IDC_WEBDAV_FILENAME, EM_LIMITTEXT, 255, 0);
		if (st->param->saveMode && !st->param->name.empty()) {
			SetDlgItemText(hwnd, IDC_WEBDAV_FILENAME, st->param->name.c_str());
		}
		DarkMode_InitDialog(hwnd);
		WebDavBrowseLoadDir(hwnd, st, true);
		return TRUE;
	}

	case WM_DESTROY: {
		WebDavBrowseState *st = reinterpret_cast<WebDavBrowseState *>(GetWindowLongPtr(hwnd, DWLP_USER));
		if (st) {
			SetWindowLongPtr(hwnd, DWLP_USER, 0);
			delete st;
		}
		return FALSE;
	}

	case WM_NOTIFY: {
		const LPNMHDR pnmhdr = reinterpret_cast<LPNMHDR>(lParam);
		if (pnmhdr->idFrom != IDC_WEBDAV_LIST) {
			break;
		}
		WebDavBrowseState *st = reinterpret_cast<WebDavBrowseState *>(GetWindowLongPtr(hwnd, DWLP_USER));
		if (!st) {
			break;
		}
		HWND hwndLV = pnmhdr->hwndFrom;
		switch (pnmhdr->code) {
		case NM_DBLCLK:
		case NM_RETURN: {
			const int sel = ListView_GetNextItem(hwndLV, -1, LVNI_SELECTED);
			if (sel < 0 || static_cast<size_t>(sel) >= st->entries.size()) {
				break;
			}
			const WebDavEntry &e = st->entries[static_cast<size_t>(sel)];
			if (e.isDir) {
				WebDavBrowseEnterDir(hwnd, st, e.path);
			} else if (st->param->saveMode) {
				SetDlgItemText(hwnd, IDC_WEBDAV_FILENAME, e.name.c_str());
				SetFocus(GetDlgItem(hwnd, IDC_WEBDAV_FILENAME));
			} else {
				SendWMCommand(hwnd, IDOK);
			}
		} break;

		case LVN_ITEMCHANGED: {
			if (!st->param->saveMode) {
				const int sel = ListView_GetNextItem(hwndLV, -1, LVNI_SELECTED);
				if (sel >= 0 && static_cast<size_t>(sel) < st->entries.size() && !st->entries[static_cast<size_t>(sel)].isDir) {
					SetDlgItemText(hwnd, IDC_WEBDAV_FILENAME, st->entries[static_cast<size_t>(sel)].name.c_str());
				} else {
					SetDlgItemText(hwnd, IDC_WEBDAV_FILENAME, L"");
				}
			}
			WebDavBrowseUpdateOk(hwnd, st);
		} break;

		default:
			break;
		}
		return TRUE;
	}

	case WM_COMMAND: {
		WebDavBrowseState *st = reinterpret_cast<WebDavBrowseState *>(GetWindowLongPtr(hwnd, DWLP_USER));
		if (!st) {
			return FALSE;
		}
		switch (LOWORD(wParam)) {
		case IDOK: {
			if (st->param->saveMode) {
				WCHAR buf[512];
				GetDlgItemText(hwnd, IDC_WEBDAV_FILENAME, buf, COUNTOF(buf));
				const std::wstring name = TrimSpaces(buf);
				if (!IsValidRemoteName(name)) {
					MsgBoxWarn(MB_OK, IDS_WEBDAV_ERR_FILENAME);
					SetFocus(GetDlgItem(hwnd, IDC_WEBDAV_FILENAME));
					break;
				}
				st->param->name = name;
				EndDialog(hwnd, IDOK);
			} else {
				HWND hwndLV = GetDlgItem(hwnd, IDC_WEBDAV_LIST);
				const int sel = ListView_GetNextItem(hwndLV, -1, LVNI_SELECTED);
				if (sel >= 0 && static_cast<size_t>(sel) < st->entries.size() && !st->entries[static_cast<size_t>(sel)].isDir) {
					st->param->name = st->entries[static_cast<size_t>(sel)].name;
					EndDialog(hwnd, IDOK);
				}
			}
		} break;

		case IDC_WEBDAV_UP:
			if (st->param->dir != L"/") {
				WebDavBrowseEnterDir(hwnd, st, ParentRemoteDir(st->param->dir));
			}
			break;

		case IDC_WEBDAV_REFRESH:
			WebDavBrowseLoadDir(hwnd, st, true);
			break;

		case IDC_WEBDAV_MKDIR: {
			std::wstring name;
			if (!WebDavInputDlg(hwnd, IDS_WEBDAV_MKDIR_TITLE, IDS_WEBDAV_MKDIR_LABEL, name)) {
				break;
			}
			if (!IsValidRemoteName(name)) {
				MsgBoxWarn(MB_OK, IDS_WEBDAV_ERR_FILENAME);
				break;
			}
			const std::wstring remote = WebDav_JoinPath(st->param->dir, name) + L"/";
			BeginWaitCursor();
			const WebDavResult r = Mkcol(remote);
			EndWaitCursor();
			if (!r.ok()) {
				ShowWebDavError(r, remote);
				break;
			}
			WebDavBrowseLoadDir(hwnd, st, true);
		} break;

		case IDC_WEBDAV_FILENAME:
			if (HIWORD(wParam) == EN_CHANGE) {
				WebDavBrowseUpdateOk(hwnd, st);
			}
			break;

		case IDCANCEL:
			EndDialog(hwnd, IDCANCEL);
			break;
		}
		return TRUE;
	}
	}
	return FALSE;
}

bool WebDav_BrowseDlg(HWND hwnd, WebDavBrowseParam &param) {
	EnsureConfigLoaded();
	if (param.dir.empty()) {
		param.dir = WebDav_GetStartDir();
	} else {
		param.dir = WebDav_NormalizeDir(param.dir);
	}
	const INT_PTR result = ThemedDialogBoxParam(g_hInstance, MAKEINTRESOURCE(IDD_WEBDAV_BROWSE), hwnd, WebDavBrowseDlgProc, reinterpret_cast<LPARAM>(&param));
	return result == IDOK;
}
