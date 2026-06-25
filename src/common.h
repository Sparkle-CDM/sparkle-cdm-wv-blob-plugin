/*
 * Copyright (c) 2021, Sparkle-CDM Developers
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions are met:
 *
 * 1. Redistributions of source code must retain the above copyright notice,
 * this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright notice,
 * this list of conditions and the following disclaimer in the documentation
 * and/or other materials provided with the distribution.
 *
 * THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS"
 * AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
 * IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
 * ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT OWNER OR CONTRIBUTORS BE
 * LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR
 * CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
 * SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
 * INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
 * CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
 * ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
 * POSSIBILITY OF SUCH DAMAGE.
 */

#pragma once

#include "content_decryption_module.h"
#include "open_cdm.h"
#include "open_cdm_adapter.h"
#include <glib.h>
#include <gst/gst.h>
#include <functional>
#include <mutex>
#include <variant>

#ifdef EXPERIMENTAL_OPTIONAL
#include <experimental/optional>
using namespace std::experimental;
#else
#include <optional>
using namespace std;
#endif

GST_DEBUG_CATEGORY_EXTERN(sparkle_debug_category);

template<class T>
class CDMWrapper {
public:
    CDMWrapper(T* t)
        : m_cdm(t)
    {
    }

    template<class F>
    auto access(F&& f)
    {
        auto l = lock();
        return std::forward<F>(f)(m_cdm);
    }
    template<class F>
    auto access(F&& f) const
    {
        auto l = lock();
        return std::forward<F>(f)(m_cdm);
    }

    CDMWrapper(CDMWrapper const&) = delete;
    CDMWrapper& operator=(CDMWrapper const&) = delete;
    template <class... Ts>
    CDMWrapper(Ts&&... ts)
        : m_cdm(std::forward<Ts>(ts)...)
    {
    }
    CDMWrapper() = default;

    T* cdm() const { return m_cdm; }

private:
    auto lock() { return std::unique_lock<std::mutex>(m_mutex); }
    std::mutex m_mutex;
    T* m_cdm;
};

using ContentDecryptionModule = std::variant<std::nullptr_t, CDMWrapper<cdm::ContentDecryptionModule_10>*, CDMWrapper<cdm::ContentDecryptionModule_11>*>;

void switchOnCDM(ContentDecryptionModule&, std::function<void()>, std::function<void(cdm::ContentDecryptionModule_10*)>, std::function<void(cdm::ContentDecryptionModule_11*)>);

void switchOnCDMUnlocked(ContentDecryptionModule&, std::function<void()>, std::function<void(cdm::ContentDecryptionModule_10*)>, std::function<void(cdm::ContentDecryptionModule_11*)>);

bool hasValidCDM(ContentDecryptionModule&);

G_BEGIN_DECLS

#define WIDEVINE_UUID "edef8ba9-79d6-4ace-a3c8-27dcd51d21ed"
const uint8_t wideVineCencSystemId[] = { 0xed, 0xef, 0x8b, 0xa9, 0x79, 0xd6, 0x4a, 0xce, 0xa3, 0xc8, 0x27, 0xdc, 0xd5, 0x1d, 0x21, 0xed };
const unsigned wideVineCencSystemIdSize = sizeof(wideVineCencSystemId);

#define TRACE_MARKER GST_INFO("%s", "")
#define UNUSED_PARAM(variable) (void)variable

const char* cdm_exception(cdm::Exception e);
const char* cdm_status(cdm::Status s);
cdm::SessionType sessionTypeFromLicenseType(LicenseType);
const char* cdm_key_status(cdm::KeyStatus s);

G_END_DECLS
