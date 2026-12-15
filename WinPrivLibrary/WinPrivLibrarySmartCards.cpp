//
// Copyright (c) Bryan Berns. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for details.
//

#include "WinPrivLibrary.h"
#include <intrin.h>
#include <mutex>
#include <ncrypt.h>
#include <utility>
#include <wincred.h>
#include <wtsapi32.h>

#pragma comment(lib, "ncrypt.lib")
#pragma comment(lib, "credui.lib")
#pragma comment(lib, "wtsapi32.lib")

static BOOLEAN (WINAPI* TrueWinStationGetCurrentSessionCapabilities)(DWORD, DWORD*) = nullptr;
static auto TrueNCryptSignHash = &NCryptSignHash;
static auto TrueNCryptDecrypt = &NCryptDecrypt;
static auto TrueNCryptSecretAgreement = &NCryptSecretAgreement;
static auto TrueNCryptFinalizeKey = &NCryptFinalizeKey;
static auto TrueNCryptSetProperty = &NCryptSetProperty;
static SmartPointer<LPWSTR> pProtectedPin(free, nullptr);
static std::mutex oConfiguredPinLock;
static SECURITY_STATUS iRejectedPinStatus = ERROR_SUCCESS;

static bool LoadCryptoPin()
{
	// Keep the protected setting stable even if the target changes its environment.
	if (!VariableNotEmpty(WINPRIV_EV_CRYPTO_PIN)) return true;
	return _wdupenv_s(&pProtectedPin, nullptr, WINPRIV_EV_CRYPTO_PIN) == 0 && pProtectedPin != nullptr;
}

static BOOLEAN WINAPI DetourWinStationGetCurrentSessionCapabilities(DWORD iCapability, DWORD* pValue)
{
	const BOOLEAN bResult = TrueWinStationGetCurrentSessionCapabilities(iCapability, pValue);
	if (!bResult || iCapability != 1 || pValue == nullptr || *pValue == 0) return bResult;

	// Only WinSCard's reader-routing query should see a local session.
	const DWORD iError = GetLastError();
	HMODULE hCaller = nullptr;
	if (GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
		reinterpret_cast<LPCWSTR>(_ReturnAddress()), &hCaller) && hCaller == GetModuleHandleW(L"winscard.dll"))
		*pValue = 0;
	SetLastError(iError);
	return bResult;
}

static bool IsSmartCardKey(NCRYPT_KEY_HANDLE hKey)
{
	// The provider handle is a new reference owned by the caller.
	NCRYPT_PROV_HANDLE hProvider = 0;
	DWORD iSize = 0;
	if (NCryptGetProperty(hKey, NCRYPT_PROVIDER_HANDLE_PROPERTY, reinterpret_cast<PBYTE>(&hProvider),
		sizeof(hProvider), &iSize, 0) != ERROR_SUCCESS || iSize != sizeof(hProvider)) return false;

	WCHAR sProvider[128]{};
	const bool bSmartCard = NCryptGetProperty(hProvider, NCRYPT_NAME_PROPERTY, reinterpret_cast<PBYTE>(sProvider),
		sizeof(sProvider) - sizeof(WCHAR), &iSize, 0) == ERROR_SUCCESS &&
		wcscmp(sProvider, MS_SMART_CARD_KEY_STORAGE_PROVIDER) == 0;
	NCryptFreeObject(hProvider);
	return bSmartCard;
}

static bool IsRemoteSession()
{
	// Recheck the connection so console/RDP reconnects take effect in the same process.
	SmartPointer<LPWSTR> pProtocol(WTSFreeMemory, nullptr);
	DWORD iSize = 0;
	return WTSQuerySessionInformationW(WTS_CURRENT_SERVER_HANDLE, WTS_CURRENT_SESSION,
		WTSClientProtocolType, &pProtocol, &iSize) && pProtocol != nullptr &&
		iSize >= sizeof(USHORT) && *pProtocol != 0;
}

static SECURITY_STATUS PromptForSmartCardPin(WCHAR (&sPin)[CREDUI_MAX_PASSWORD_LENGTH + 1])
{
	// The normal smart-card credential provider validates the PIN in a separate, unhooked process.
	CREDUI_INFOW tInfo{ sizeof(tInfo) };
	tInfo.pszCaptionText = L"Hardware Token";
	tInfo.pszMessageText = L"Enter your hardware token PIN in the password field.";
	WCHAR sUser[CREDUI_MAX_USERNAME_LENGTH + 1] = L"Hardware Token";

	// Prefill the account label so the Windows dialog only needs the token PIN.
	BYTE aInput[256];
	DWORD iInputSize = sizeof(aInput);
	if (!CredPackAuthenticationBufferW(CRED_PACK_GENERIC_CREDENTIALS, sUser, sPin, aInput, &iInputSize))
		return HRESULT_FROM_WIN32(GetLastError());

	// Generic credentials leave PIN validation in the hooked calling process.
	ULONG iAuthPackage = 0;
	ULONG iOutputSize = 0;
	SmartPointer<PVOID> pOutput([&](PVOID p) { SecureZeroMemory(p, iOutputSize); CoTaskMemFree(p); }, nullptr);
	DWORD iPromptFlags = CREDUIWIN_GENERIC;
	BOOL bWow64 = FALSE;
	if (IsWow64Process(GetCurrentProcess(), &bWow64) && bWow64) iPromptFlags |= CREDUIWIN_PACK_32_WOW;
	DWORD iPromptStatus = CredUIPromptForWindowsCredentialsW(&tInfo, 0, &iAuthPackage, aInput, iInputSize,
		&pOutput, &iOutputSize, nullptr, iPromptFlags);
	DWORD iUserLength = ARRAYSIZE(sUser);
	DWORD iPinLength = ARRAYSIZE(sPin);
	if (iPromptStatus == ERROR_SUCCESS && !CredUnPackAuthenticationBufferW(0, pOutput, iOutputSize,
		sUser, &iUserLength, nullptr, nullptr, sPin, &iPinLength)) iPromptStatus = GetLastError();
	return iPromptStatus == ERROR_CANCELLED ? NTE_USER_CANCELLED : HRESULT_FROM_WIN32(iPromptStatus);
}

static SECURITY_STATUS SetSmartCardPin(NCRYPT_KEY_HANDLE hKey)
{
	// Keep PIN handling out of /RecordCrypto when DPAPI or the provider uses a recorded API.
	const bool bPrevious = std::exchange(bSettingSmartCardPin, true);
	ScopeExit oRestore([bPrevious] { bSettingSmartCardPin = bPrevious; });

	// Discard plaintext as soon as the provider has received the PIN, including on failure.
	WCHAR sPin[CREDUI_MAX_PASSWORD_LENGTH + 1]{};
	ScopeExit oCleanup([&] { SecureZeroMemory(sPin, sizeof(sPin)); });
	if (pProtectedPin != nullptr)
	{
		if (!UnprotectCryptoPin(std::wstring_view(pProtectedPin), sPin)) return NTE_BAD_DATA;
	}
	else
	{
		const SECURITY_STATUS iStatus = PromptForSmartCardPin(sPin);
		if (iStatus != ERROR_SUCCESS) return iStatus;
	}
	return TrueNCryptSetProperty(hKey, NCRYPT_PIN_PROPERTY, reinterpret_cast<PBYTE>(sPin),
		static_cast<DWORD>((wcslen(sPin) + 1) * sizeof(WCHAR)), NCRYPT_SILENT_FLAG);
}

template <typename Function>
static SECURITY_STATUS WithSmartCardPin(NCRYPT_KEY_HANDLE hKey, DWORD iFlags, const Function& function)
{
	// A configured PIN works in any session. Only the interactive fallback requires a remote session.
	if ((pProtectedPin == nullptr && (iFlags & NCRYPT_SILENT_FLAG) != 0) || !IsSmartCardKey(hKey) ||
		(pProtectedPin == nullptr && !IsRemoteSession())) return function(iFlags);

	// Let cached credentials and size queries succeed without submitting a PIN.
	SECURITY_STATUS iStatus = function(iFlags | NCRYPT_SILENT_FLAG);
	if (iStatus != NTE_SILENT_CONTEXT) return iStatus;

	// Serialize configured attempts through the provider's decision without locking interactive prompts.
	std::unique_lock oLock(oConfiguredPinLock, std::defer_lock);
	if (pProtectedPin != nullptr)
	{
		oLock.lock();
		if (iRejectedPinStatus != ERROR_SUCCESS) return iRejectedPinStatus;
	}
	iStatus = SetSmartCardPin(hKey);
	if (iStatus == ERROR_SUCCESS) iStatus = function(iFlags | NCRYPT_SILENT_FLAG);
	if (pProtectedPin != nullptr && (iStatus == SCARD_W_WRONG_CHV || iStatus == SCARD_W_CHV_BLOCKED ||
		iStatus == SCARD_E_INVALID_CHV || iStatus == NTE_INCORRECT_PASSWORD)) iRejectedPinStatus = iStatus;
	return iStatus;
}

static SECURITY_STATUS WINAPI DetourNCryptSignHash(NCRYPT_KEY_HANDLE hKey, VOID* pPaddingInfo,
	PBYTE pHash, DWORD iHashSize, PBYTE pSignature, DWORD iSignatureSize, DWORD* pResultSize, DWORD iFlags)
{
	return WithSmartCardPin(hKey, iFlags, [&](DWORD iCallFlags)
	{
		return TrueNCryptSignHash(hKey, pPaddingInfo, pHash, iHashSize,
			pSignature, iSignatureSize, pResultSize, iCallFlags);
	});
}

static SECURITY_STATUS WINAPI DetourNCryptDecrypt(NCRYPT_KEY_HANDLE hKey, PBYTE pInput, DWORD iInputSize,
	VOID* pPaddingInfo, PBYTE pOutput, DWORD iOutputSize, DWORD* pResultSize, DWORD iFlags)
{
	return WithSmartCardPin(hKey, iFlags, [&](DWORD iCallFlags)
	{
		return TrueNCryptDecrypt(hKey, pInput, iInputSize, pPaddingInfo,
			pOutput, iOutputSize, pResultSize, iCallFlags);
	});
}

static SECURITY_STATUS WINAPI DetourNCryptSecretAgreement(NCRYPT_KEY_HANDLE hPrivateKey,
	NCRYPT_KEY_HANDLE hPublicKey, NCRYPT_SECRET_HANDLE* pSecret, DWORD iFlags)
{
	return WithSmartCardPin(hPrivateKey, iFlags, [&](DWORD iCallFlags)
	{
		return TrueNCryptSecretAgreement(hPrivateKey, hPublicKey, pSecret, iCallFlags);
	});
}

static SECURITY_STATUS WINAPI DetourNCryptFinalizeKey(NCRYPT_KEY_HANDLE hKey, DWORD iFlags)
{
	// Smart-card key generation authenticates when the configured key is finalized.
	return WithSmartCardPin(hKey, iFlags, [&](DWORD iCallFlags)
	{
		return TrueNCryptFinalizeKey(hKey, iCallFlags);
	});
}

static SECURITY_STATUS WINAPI DetourNCryptSetProperty(NCRYPT_HANDLE hObject, LPCWSTR sProperty,
	PBYTE pInput, DWORD iInputSize, DWORD iFlags)
{
	// Enrollment can install the issued certificate through a newly opened key handle.
	if (sProperty == nullptr || wcscmp(sProperty, NCRYPT_CERTIFICATE_PROPERTY) != 0)
		return TrueNCryptSetProperty(hObject, sProperty, pInput, iInputSize, iFlags);
	return WithSmartCardPin(hObject, iFlags, [&](DWORD iCallFlags)
	{
		return TrueNCryptSetProperty(hObject, sProperty, pInput, iInputSize, iCallFlags);
	});
}

static bool AttachConsoleTokenHook(winpriv::detours::transaction& transaction)
{
	// Keep the system module loaded for the lifetime of the hook.
	const HMODULE hWinStation = LoadLibraryExW(L"winsta.dll", nullptr, LOAD_LIBRARY_SEARCH_SYSTEM32);
	if (hWinStation == nullptr) return false;
	TrueWinStationGetCurrentSessionCapabilities =
		reinterpret_cast<decltype(TrueWinStationGetCurrentSessionCapabilities)>(
			GetProcAddress(hWinStation, "WinStationGetCurrentSessionCapabilities"));
	if (TrueWinStationGetCurrentSessionCapabilities == nullptr) return false;

	// shortcut: WinSCard's capability query is undocumented, recheck it if Windows changes reader routing.
	transaction.attach(TrueWinStationGetCurrentSessionCapabilities, DetourWinStationGetCurrentSessionCapabilities);
	return true;
}

bool AttachSmartCardHooks(winpriv::detours::transaction& transaction)
{
	// Reader routing and unattended PIN entry are independent options.
	if (!LoadCryptoPin()) return false;
	const bool bConsoleToken = VariableIsSet(WINPRIV_EV_CONSOLE_TOKEN, 1);
	if (!bConsoleToken && pProtectedPin == nullptr) return true;
	if (bConsoleToken && !AttachConsoleTokenHook(transaction)) return false;
	if (pProtectedPin != nullptr)
	{
		transaction.attach(TrueNCryptDecrypt, DetourNCryptDecrypt, L"ncrypt.dll", "NCryptDecrypt");
		transaction.attach(TrueNCryptSecretAgreement, DetourNCryptSecretAgreement,
			L"ncrypt.dll", "NCryptSecretAgreement");
	}
	transaction.attach(TrueNCryptSignHash, DetourNCryptSignHash, L"ncrypt.dll", "NCryptSignHash");
	transaction.attach(TrueNCryptFinalizeKey, DetourNCryptFinalizeKey, L"ncrypt.dll", "NCryptFinalizeKey");
	transaction.attach(TrueNCryptSetProperty, DetourNCryptSetProperty, L"ncrypt.dll", "NCryptSetProperty");
	return true;
}
