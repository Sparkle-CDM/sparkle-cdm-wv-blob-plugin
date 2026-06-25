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

#include "common.h"

const char* cdm_exception(cdm::Exception e)
{
    switch (e) {
    case cdm::Exception::kExceptionTypeError:
        return "TypeError";
    case cdm::Exception::kExceptionNotSupportedError:
        return "NotSupportedError";
    case cdm::Exception::kExceptionInvalidStateError:
        return "InvalidStateError";
    case cdm::Exception::kExceptionQuotaExceededError:
        return "QuotaExceededError";
    }
    return "unknown";
}

const char* cdm_status(cdm::Status s)
{
    switch (s) {
    case cdm::Status::kSuccess:
        return "success";
    case cdm::Status::kNeedMoreData:
        return "need-more-data";
    case cdm::Status::kNoKey:
        return "no-key";
    case cdm::Status::kInitializationError:
        return "initialization-error";
    case cdm::Status::kDecryptError:
        return "decrypt-error";
    case cdm::Status::kDecodeError:
        return "decode-error";
    case cdm::Status::kDeferredInitialization:
        return "deferred-initialization";
    }
    return "unknown";
}

cdm::SessionType sessionTypeFromLicenseType(LicenseType licenseType)
{
    cdm::SessionType sessionType = cdm::SessionType::kTemporary;
    switch (licenseType) {
    case Temporary:
        sessionType = cdm::SessionType::kTemporary;
        GST_INFO("Temporary session");
        break;
    case PersistentUsageRecord:
        GST_WARNING("Unhandled session type: usage-record");
        break;
    case PersistentLicense:
        sessionType = cdm::SessionType::kPersistentLicense;
        GST_INFO("Persistent license session");
        break;
    }
    return sessionType;
}

const char* cdm_key_status(cdm::KeyStatus s)
{
    switch (s) {
    case cdm::KeyStatus::kUsable:
        return "usable";
    case cdm::KeyStatus::kInternalError:
        return "internal-error";
    case cdm::KeyStatus::kExpired:
        return "expired";
    case cdm::KeyStatus::kOutputRestricted:
        return "output-restricted";
    case cdm::KeyStatus::kOutputDownscaled:
        return "output-downscaled";
    case cdm::KeyStatus::kStatusPending:
        return "status-pending";
    case cdm::KeyStatus::kReleased:
        return "released";
    }
    return "unknown";
}

void switchOnCDM(ContentDecryptionModule& v, std::function<void()> a, std::function<void(cdm::ContentDecryptionModule_10*)> b, std::function<void(cdm::ContentDecryptionModule_11*)> c)
{
    switch (v.index()) {
    case 0: {
        a();
        break;
    }
    case 1: {
        auto wrapper = std::get<CDMWrapper<cdm::ContentDecryptionModule_10>*>(v);
        wrapper->access(b);
        break;
    }
    case 2: {
        auto wrapper = std::get<CDMWrapper<cdm::ContentDecryptionModule_11>*>(v);
        wrapper->access(c);
        break;
    }
    }
}

void switchOnCDMUnlocked(ContentDecryptionModule& v, std::function<void()> a, std::function<void(cdm::ContentDecryptionModule_10*)> b, std::function<void(cdm::ContentDecryptionModule_11*)> c)
{
    switch (v.index()) {
    case 0: {
        a();
        break;
    }
    case 1: {
        auto wrapper = std::get<CDMWrapper<cdm::ContentDecryptionModule_10>*>(v);
        b(wrapper->cdm());
        break;
    }
    case 2: {
        auto wrapper = std::get<CDMWrapper<cdm::ContentDecryptionModule_11>*>(v);
        c(wrapper->cdm());
        break;
    }
    }
}

bool hasValidCDM(ContentDecryptionModule& v)
{
    return !std::holds_alternative<std::nullptr_t>(v);
}
