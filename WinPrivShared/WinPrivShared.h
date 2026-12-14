#pragma once

#include <Windows.h>

#include <array>
#include <vector>
#include <string>
#include <string_view>
#include <functional>
#include <optional>
#include <ranges>
#include <span>

//
// Shared Functions
//

std::vector<std::wstring> EnablePrivs(const std::vector<std::wstring>& vRequestedPrivs);
std::optional<std::vector<std::wstring>> GetPrivilegeNames();
BOOL AlterCurrentUserPrivs(const std::vector<std::wstring>& vPrivsToGrant, BOOL bAddRights,
	std::vector<std::wstring>* pAddedPrivs = nullptr);
BOOL ModifyAccountRights(const std::wstring& sAccountName, const std::vector<std::wstring>& vRights, BOOL bGrant);
BOOL ClearDenyRights(const std::wstring& sAccountName = L"");
BOOL GrantAllRights(const std::wstring& sAccountName);
std::wstring ArgvToCommandLine(unsigned int iStart, unsigned int iEnd, std::span<LPWSTR const> vArgs);
void KillProcesses(const std::vector<std::wstring>& vProcessNames, DWORD iSessionId = MAXDWORD);
bool ParseMockTimeOffset(std::wstring_view sDelta, LONGLONG iCurrentTime, LONGLONG& iOffset);
std::wstring ProtectCryptoPin(LPWSTR sValue);
bool UnprotectCryptoPin(std::wstring_view sValue, std::span<WCHAR> vPin);
std::wstring ResolveFileRulePath(std::wstring path);
std::wstring NormalizeHostName(std::wstring_view name);
void PrintMessage(_Printf_format_string_ const wchar_t* format, ...);

template <typename Function>
Function LoadNtFunction(LPCSTR name) noexcept
{
	const HMODULE module = GetModuleHandleW(L"ntdll.dll");
	return module == nullptr ? nullptr : reinterpret_cast<Function>(GetProcAddress(module, name));
}

//
// Environment Variables Used For Interprocess Communication
//

inline constexpr wchar_t WINPRIV_EV_RELAUNCH_MODE[] = L"_WINPRIV_RELAUNCH_PHASE_";
inline constexpr wchar_t WINPRIV_EV_REG_OVERRIDE[] = L"_WINPRIV_REG_OVERRIDE_";
inline constexpr wchar_t WINPRIV_EV_FILE_RULES[] = L"_WINPRIV_FILE_RULES_";
inline constexpr wchar_t WINPRIV_EV_MAC_OVERRIDE[] = L"_WINPRIV_MAC_OVERRIDE_";
inline constexpr wchar_t WINPRIV_EV_BACKUP_RESTORE[] = L"_WINPRIV_BACKUP_RESTORE_";
inline constexpr wchar_t WINPRIV_EV_DISABLE_AMSI[] = L"_WINPRIV_DISABLE_AMSI_";
inline constexpr wchar_t WINPRIV_EV_BREAK_LOCKS[] = L"_WINPRIV_BREAK_LOCKS_";
inline constexpr wchar_t WINPRIV_EV_PRIVLIST[] = L"_WINPRIV_PRIVILEGE_LIST_";
inline constexpr wchar_t WINPRIV_EV_PARENT_PID[] = L"_WINPRIV_EV_PARENT_PID_";
inline constexpr wchar_t WINPRIV_EV_HOST_OVERRIDE[] = L"_WINPRIV_EV_HOST_OVERRIDE_";
inline constexpr wchar_t WINPRIV_EV_ADMIN_IMPERSONATE[] = L"_WINPRIV_EV_ADMIN_IMPERSONATE_";
inline constexpr wchar_t WINPRIV_EV_SERVER_EDITION[] = L"_WINPRIV_EV_SERVER_EDITION_";
inline constexpr wchar_t WINPRIV_EV_RECORD_CRYPTO[] = L"_WINPRIV_EV_RECORD_CRYPTO_";
inline constexpr wchar_t WINPRIV_EV_SQL_CONNECT_SHOW[] = L"_WINPRIV_EV_SQL_CONNECT_SHOW_";
inline constexpr wchar_t WINPRIV_EV_SQL_CONNECT_SEARCH[] = L"_WINPRIV_EV_SQL_CONNECT_SEARCH_";
inline constexpr wchar_t WINPRIV_EV_SQL_CONNECT_REPLACE[] = L"_WINPRIV_EV_SQL_CONNECT_REPLACE_";
inline constexpr wchar_t WINPRIV_EV_MEDIUM_PLUS[] = L"_WINPRIV_EV_MEDIUM_PLUS_";
inline constexpr wchar_t WINPRIV_EV_CLM[] = L"_WINPRIV_EV_CLM_";
inline constexpr wchar_t WINPRIV_EV_MOCK_TIME[] = L"_WINPRIV_EV_MOCK_TIME_";
inline constexpr wchar_t WINPRIV_EV_CONSOLE_TOKEN[] = L"_WINPRIV_EV_CONSOLE_TOKEN_";
inline constexpr wchar_t WINPRIV_EV_CRYPTO_PIN[] = L"_WINPRIV_EV_CRYPTO_PIN_";
inline constexpr wchar_t WINPRIV_EV_ALLOW_CREATE_PROCESS_AS_SYSTEM[] = L"_WINPRIV_EV_ALLOW_CREATE_PROCESS_AS_SYSTEM_";

inline constexpr std::array<LPCWSTR, 22> WinPrivSettingNames{
	WINPRIV_EV_RELAUNCH_MODE, WINPRIV_EV_REG_OVERRIDE, WINPRIV_EV_MAC_OVERRIDE, WINPRIV_EV_BACKUP_RESTORE,
	WINPRIV_EV_DISABLE_AMSI, WINPRIV_EV_BREAK_LOCKS, WINPRIV_EV_PRIVLIST, WINPRIV_EV_PARENT_PID,
	WINPRIV_EV_HOST_OVERRIDE, WINPRIV_EV_ADMIN_IMPERSONATE, WINPRIV_EV_SERVER_EDITION, WINPRIV_EV_RECORD_CRYPTO,
	WINPRIV_EV_SQL_CONNECT_SHOW, WINPRIV_EV_SQL_CONNECT_SEARCH, WINPRIV_EV_SQL_CONNECT_REPLACE,
	WINPRIV_EV_MEDIUM_PLUS, WINPRIV_EV_CLM, WINPRIV_EV_MOCK_TIME, WINPRIV_EV_FILE_RULES,
	WINPRIV_EV_CONSOLE_TOKEN, WINPRIV_EV_CRYPTO_PIN, WINPRIV_EV_ALLOW_CREATE_PROCESS_AS_SYSTEM,
};

//
// Miscellaneous Environment Variable Helper Functions
//

inline BOOL VariableNotEmpty(const wchar_t* x)
{
	wchar_t ev[2];
	DWORD dwLen = GetEnvironmentVariableW(x, ev, ARRAYSIZE(ev));
	return dwLen > 0;
}

inline BOOL VariableIsSet(const wchar_t* x, const int y)
{
	wchar_t ev[_MAX_ITOSTR_BASE10_COUNT];
	DWORD dwLen = GetEnvironmentVariableW(x, ev, ARRAYSIZE(ev));
	return dwLen > 0 && dwLen < ARRAYSIZE(ev) && _wtoi(ev) == y;
}

//
// Miscellaneous String Helper Functions
//

inline std::wstring TrimString(const std::wstring& string, wchar_t ch)
{
	auto trimmed = string
		| std::views::drop_while([ch](const wchar_t c) { return c == ch; })
		| std::views::reverse
		| std::views::drop_while([ch](const wchar_t c) { return c == ch; })
		| std::views::reverse;

	return { trimmed.begin(), trimmed.end() };
}

inline bool WinPrivUsesConsoleSubsystem()
{
	const auto pDosHeader = reinterpret_cast<PIMAGE_DOS_HEADER>(GetModuleHandleW(nullptr));
	if (pDosHeader == nullptr || pDosHeader->e_magic != IMAGE_DOS_SIGNATURE) return false;
	const auto pNtHeaders = reinterpret_cast<PIMAGE_NT_HEADERS>(reinterpret_cast<PBYTE>(pDosHeader) + pDosHeader->e_lfanew);
	return pNtHeaders->Signature == IMAGE_NT_SIGNATURE &&
		pNtHeaders->OptionalHeader.Subsystem == IMAGE_SUBSYSTEM_WINDOWS_CUI;
}

//
// SmartPointer<>. Custom template for WinAPI resource cleanup.
// Automatically invokes the provided cleanup callable in its destructor.
//
template <typename T>
class SmartPointer final
{
public:

	SmartPointer(const SmartPointer&) = delete; // non-copyable
	SmartPointer& operator=(const SmartPointer&) = delete; // copy assignment forbidden

	SmartPointer(std::function<void(T)> cleanup, T data) : m_Cleanup(std::move(cleanup)), m_Data(data) {}

	~SmartPointer()
	{
		Cleanup();
	}

	void Cleanup()
	{
		if (m_Data != nullptr && m_Data != INVALID_HANDLE_VALUE)
		{
			m_Cleanup(m_Data);
			m_Data = nullptr;
		}
	}

	operator T()
	{
		return m_Data;
	}

	T* operator&()
	{
		return &m_Data;
	}

	T operator->()
	{
		return m_Data;
	}

	bool operator!()
	{
		return m_Data == nullptr;
	}

private:

	std::function<void(T)> m_Cleanup;
	T m_Data;
};

template <typename Cleanup>
class ScopeExit final
{
public:
	explicit ScopeExit(Cleanup cleanup) noexcept : m_Cleanup(std::move(cleanup)) {}
	ScopeExit(const ScopeExit&) = delete;
	ScopeExit& operator=(const ScopeExit&) = delete;
	~ScopeExit() { if (m_Active) m_Cleanup(); }
	void Dismiss() noexcept { m_Active = false; }

private:
	Cleanup m_Cleanup;
	bool m_Active = true;
};

using TokenUserBuffer = std::array<BYTE, sizeof(TOKEN_USER) + SECURITY_MAX_SID_SIZE>;

inline PSID GetTokenUserSid(HANDLE hToken, TokenUserBuffer& aBuffer)
{
	SmartPointer<HANDLE> hOwnedToken(CloseHandle, nullptr);
	if (hToken == nullptr)
	{
		if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &hOwnedToken)) return nullptr;
		hToken = hOwnedToken;
	}
	DWORD iBytes = 0;
	if (!GetTokenInformation(hToken, TokenUser, aBuffer.data(), static_cast<DWORD>(aBuffer.size()), &iBytes))
		return nullptr;
	return reinterpret_cast<PTOKEN_USER>(aBuffer.data())->User.Sid;
}

inline bool WaitForProcessExitCode(HANDLE hProcess, DWORD& iExitCode)
{
	return WaitForSingleObject(hProcess, INFINITE) != WAIT_FAILED && GetExitCodeProcess(hProcess, &iExitCode) != FALSE;
}
