EXTERN g_orig_GetFileVersionInfoA:QWORD
EXTERN g_orig_GetFileVersionInfoByHandle:QWORD
EXTERN g_orig_GetFileVersionInfoExA:QWORD
EXTERN g_orig_GetFileVersionInfoExW:QWORD
EXTERN g_orig_GetFileVersionInfoSizeA:QWORD
EXTERN g_orig_GetFileVersionInfoSizeExA:QWORD
EXTERN g_orig_GetFileVersionInfoSizeExW:QWORD
EXTERN g_orig_GetFileVersionInfoSizeW:QWORD
EXTERN g_orig_GetFileVersionInfoW:QWORD
EXTERN g_orig_VerFindFileA:QWORD
EXTERN g_orig_VerFindFileW:QWORD
EXTERN g_orig_VerInstallFileA:QWORD
EXTERN g_orig_VerInstallFileW:QWORD
EXTERN g_orig_VerLanguageNameA:QWORD
EXTERN g_orig_VerLanguageNameW:QWORD
EXTERN g_orig_VerQueryValueA:QWORD
EXTERN g_orig_VerQueryValueW:QWORD

.code

Proxy_GetFileVersionInfoA PROC
    jmp qword ptr [g_orig_GetFileVersionInfoA]
Proxy_GetFileVersionInfoA ENDP

Proxy_GetFileVersionInfoByHandle PROC
    jmp qword ptr [g_orig_GetFileVersionInfoByHandle]
Proxy_GetFileVersionInfoByHandle ENDP

Proxy_GetFileVersionInfoExA PROC
    jmp qword ptr [g_orig_GetFileVersionInfoExA]
Proxy_GetFileVersionInfoExA ENDP

Proxy_GetFileVersionInfoExW PROC
    jmp qword ptr [g_orig_GetFileVersionInfoExW]
Proxy_GetFileVersionInfoExW ENDP

Proxy_GetFileVersionInfoSizeA PROC
    jmp qword ptr [g_orig_GetFileVersionInfoSizeA]
Proxy_GetFileVersionInfoSizeA ENDP

Proxy_GetFileVersionInfoSizeExA PROC
    jmp qword ptr [g_orig_GetFileVersionInfoSizeExA]
Proxy_GetFileVersionInfoSizeExA ENDP

Proxy_GetFileVersionInfoSizeExW PROC
    jmp qword ptr [g_orig_GetFileVersionInfoSizeExW]
Proxy_GetFileVersionInfoSizeExW ENDP

Proxy_GetFileVersionInfoSizeW PROC
    jmp qword ptr [g_orig_GetFileVersionInfoSizeW]
Proxy_GetFileVersionInfoSizeW ENDP

Proxy_GetFileVersionInfoW PROC
    jmp qword ptr [g_orig_GetFileVersionInfoW]
Proxy_GetFileVersionInfoW ENDP

Proxy_VerFindFileA PROC
    jmp qword ptr [g_orig_VerFindFileA]
Proxy_VerFindFileA ENDP

Proxy_VerFindFileW PROC
    jmp qword ptr [g_orig_VerFindFileW]
Proxy_VerFindFileW ENDP

Proxy_VerInstallFileA PROC
    jmp qword ptr [g_orig_VerInstallFileA]
Proxy_VerInstallFileA ENDP

Proxy_VerInstallFileW PROC
    jmp qword ptr [g_orig_VerInstallFileW]
Proxy_VerInstallFileW ENDP

Proxy_VerLanguageNameA PROC
    jmp qword ptr [g_orig_VerLanguageNameA]
Proxy_VerLanguageNameA ENDP

Proxy_VerLanguageNameW PROC
    jmp qword ptr [g_orig_VerLanguageNameW]
Proxy_VerLanguageNameW ENDP

Proxy_VerQueryValueA PROC
    jmp qword ptr [g_orig_VerQueryValueA]
Proxy_VerQueryValueA ENDP

Proxy_VerQueryValueW PROC
    jmp qword ptr [g_orig_VerQueryValueW]
Proxy_VerQueryValueW ENDP

END
