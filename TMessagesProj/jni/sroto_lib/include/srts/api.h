#pragma once

// SRTS_API — макрос видимости символов для Windows (shared build, MSVC).
// GNU/MinGW с дефолтной видимостью экспортирует все символы из DLL,
// поэтому здесь он пустой; MSVC-shared требует __declspec(dllexport/dllimport).
// Пометить отдельные функции можно при необходимости: SRTS_API Result<...> f().
#if defined(_WIN32) && defined(SRTS_SHARED) && SRTS_SHARED
#  if defined(SRTS_BUILDING_SRTS_CORE)
#    define SRTS_API __declspec(dllexport)
#  else
#    define SRTS_API __declspec(dllimport)
#  endif
#else
#  define SRTS_API
#endif