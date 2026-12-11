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

#include "session.h"

#include <algorithm>

#include "common.h"

#define GST_CAT_DEFAULT sparkle_debug_category

using namespace std;

WVCDMSession::WVCDMSession(const ContentDecryptionModule& cdm, const char initDataType[],
    const LicenseType licenseType,
    std::span<const uint8_t> CDMData,
    OpenCDMSessionCallbacks* callbacks,
    void* userData)
    : _sessionId()
    , _callbacks(callbacks)
    , _userData(userData)
    , m_cdm(cdm)
    , m_licenseType(licenseType)
{
    UNUSED_PARAM(initDataType);
    UNUSED_PARAM(CDMData);
    m_decoder = new Decoder(m_cdm);
}

WVCDMSession::~WVCDMSession()
{
    delete m_decoder;
}

OpenCDMError sprkl_cdm_destruct_session(SparkleCDMSession* session)
{
    return static_cast<WVCDMSession*>(session)->close();
}

KeyStatus WVCDMSession::status(std::span<const uint8_t> keyId)
{
    TRACE_MARKER;
    auto changedKeys = this->changedKeys();
    if (changedKeys == nullopt)
        return InternalError;

    for (auto& item : *changedKeys)
        if (item.keyId.size() == keyId.size() && !memcmp(keyId.data(), item.keyId.data(), keyId.size_bytes())) {
            GST_INFO_ID(id(), "Key status: %d", item.status);
            return item.status;
        }

    return InternalError;
}

uint32_t WVCDMSession::hasKeyId(std::span<const uint8_t> keyId)
{
    TRACE_MARKER;
    auto changedKeys = this->changedKeys();
    if (changedKeys == nullopt)
        return 0;

    for (auto& item : *changedKeys)
        if (item.keyId.size() == keyId.size() && !memcmp(keyId.data(), item.keyId.data(), keyId.size_bytes())) {
            GST_INFO_ID(id(), "Key status: %d", item.status);
            return 1;
        }

    return 0;
}

OpenCDMError WVCDMSession::load()
{
    TRACE_MARKER;
    cdm::SessionType sessionType = sessionTypeFromLicenseType(licenseType());
    uint32_t promiseId = WideVineState::singleton().generateNewPromise();
    GST_INFO_ID(id(), "Loading session with promise %u", promiseId);

    auto callback = [&](auto cdm) {
        cdm->LoadSession(promiseId, sessionType, _sessionId.data(),
            _sessionId.length());
    };

    // clang-format off
    switchOnCDM(m_cdm, [] {}, [&](auto cdm10) {
      callback(cdm10);
    }, [&](auto cdm11) {
      callback(cdm11);
    });
    // clang-format on
    return ERROR_NONE;
}

OpenCDMError WVCDMSession::update(std::span<const uint8_t> message)
{
    TRACE_MARKER;

    uint32_t promiseId = WideVineState::singleton().generateNewPromise();

    GST_INFO_ID(id(), "Session update with promise %u", promiseId);
    auto callback = [&](auto cdm) {
        cdm->UpdateSession(promiseId, _sessionId.c_str(), _sessionId.length(),
            message.data(), message.size());
    };

    // clang-format off
    switchOnCDM(m_cdm, [] {}, [&](auto cdm10) {
      callback(cdm10);
    }, [&](auto cdm11) {
      callback(cdm11);
    });
    // clang-format on
    return ERROR_NONE;
}

OpenCDMError WVCDMSession::remove()
{
    TRACE_MARKER;

    uint32_t promiseId = WideVineState::singleton().generateNewPromise();
    GST_INFO_ID(id(), "Removing session with promise %u", promiseId);

    auto callback = [&](auto cdm) {
        cdm->RemoveSession(promiseId, _sessionId.data(), _sessionId.length());
    };

    // clang-format off
    switchOnCDM(m_cdm, [] {}, [&](auto cdm10) {
      callback(cdm10);
    }, [&](auto cdm11) {
      callback(cdm11);
    });
    // clang-format on

    return ERROR_NONE;
}

OpenCDMError WVCDMSession::close()
{
    TRACE_MARKER;

    auto callback = [&](auto cdm) {
        uint32_t promiseId = WideVineState::singleton().generateNewPromise();
        GST_INFO_ID(id(), "Closing session with promise %u", promiseId);
        cdm->CloseSession(promiseId, _sessionId.data(),
            _sessionId.length());
    };

    // clang-format off
    switchOnCDM(m_cdm, [] {}, [&](auto cdm10) {
      callback(cdm10);
    }, [&](auto cdm11) {
      callback(cdm11);
    });
    // clang-format on

    return ERROR_NONE;
}

OpenCDMError WVCDMSession::decrypt(
    GstBuffer* buffer, GstBuffer* subSample,
    const uint32_t subSampleCount, GstBuffer* IV,
    GstBuffer* keyID, uint32_t)
{
    if (decoder()->decrypt(nullptr, keyID, IV, buffer, subSampleCount, subSample) == cdm::Status::kSuccess)
        return ERROR_NONE;

    return ERROR_FAIL;
}

OpenCDMError WVCDMSession::decryptBuffer(GstBuffer* buffer, GstCaps* caps, GstBuffer* subSample, const uint32_t subSampleCount, GstBuffer* IV, GstBuffer* keyID)
{
    if (decoder()->decryptAndDecode(caps, keyID, IV, buffer, subSampleCount, subSample) == cdm::Status::kSuccess)
        return ERROR_NONE;

    return ERROR_FAIL;
}

void WVCDMSession::processMessage(cdm::MessageType& messageType,
    const char* message, uint32_t messageSize)
{
    const char* type;
    unsigned webkitCDMMessageType;
    switch (messageType) {
    case cdm::MessageType::kLicenseRequest:
        type = "license-request";
        webkitCDMMessageType = 0;
        break;
    case cdm::MessageType::kLicenseRenewal:
        type = "license-renewal";
        webkitCDMMessageType = 1;
        break;
    case cdm::MessageType::kLicenseRelease:
        type = "license-release";
        webkitCDMMessageType = 2;
        break;
    case cdm::MessageType::kIndividualizationRequest:
        type = "individualization-request";
        webkitCDMMessageType = 3;
        break;
    default:
        g_assert_not_reached();
        return;
    }
    GST_INFO_ID(id(), "Message type : %s", type);

    g_autofree gchar* typ = g_strdup_printf("%u:Type:", webkitCDMMessageType);
    GString* payload = g_string_new_len(typ, 7);
    payload = g_string_append_len(payload, message, messageSize);
    g_autoptr(GBytes) payloadBytes = g_string_free_to_bytes(payload);
    _callbacks->process_challenge_callback(parent(), _userData, nullptr,
        reinterpret_cast<const uint8_t*>(g_bytes_get_data(payloadBytes, nullptr)),
        g_bytes_get_size(payloadBytes));
}

void WVCDMSession::keysChanged(bool hasAdditionalUsableKey,
    const cdm::KeyInformation* keysInfo,
    uint32_t keysInfoCount)
{
    GST_INFO_ID(id(), "Has additional usable key: %d", hasAdditionalUsableKey);
    GST_DEBUG_ID(id(), "%u keys received", keysInfoCount);

    auto& keymap = WideVineState::singleton().keys();
    auto& keyVector = keymap[_sessionId];

    for (uint32_t i = 0; i < keysInfoCount; i++) {
        const cdm::KeyInformation info = keysInfo[i];
        GST_MEMDUMP_ID(id(), "Key ID", info.key_id, info.key_id_size);

        KeyStatus status;
        switch (info.status) {
        case cdm::KeyStatus::kUsable:
            status = Usable;
            break;
        case cdm::KeyStatus::kInternalError:
            status = InternalError;
            break;
        case cdm::KeyStatus::kExpired:
            status = Expired;
            break;
        case cdm::KeyStatus::kOutputRestricted:
            status = OutputRestricted;
            break;
        case cdm::KeyStatus::kOutputDownscaled:
            status = OutputDownscaled;
            break;
        case cdm::KeyStatus::kStatusPending:
            status = StatusPending;
            break;
        case cdm::KeyStatus::kReleased:
            status = Released;
            break;
        default:
            g_assert_not_reached();
            return;
        }
        Key key{ status, { info.key_id, info.key_id_size } };

        auto it = find_if(keyVector.begin(), keyVector.end(),
            [&info](const Key& containedKey) {
                return containedKey.keyId.size() == info.key_id_size && !memcmp(containedKey.keyId.data(), info.key_id, containedKey.keyId.size_bytes());
            });
        if (it == keyVector.end()) {
            // In case a Key for this key ID doesn't exist yet, append the new one to
            // keyVector.
            keyVector.push_back(key);
            GST_INFO_ID(id(), "Caching Key ID %u with status %s", i,
                cdm_key_status(info.status));
        } else {
            GST_INFO_ID(id(), "New status for Key ID %u: %s", i, cdm_key_status(info.status));
            it->status = status;
        }
    }

    keymap[_sessionId] = keyVector;
    m_changedKeys = keyVector;
    for (auto& key : keyVector)
        _callbacks->key_update_callback(parent(), _userData, key.keyId.data(), key.keyId.size());
    _callbacks->keys_updated_callback(parent(), _userData);
}

void WVCDMSession::expirationChanged(cdm::Time newExpiryTime)
{
    TRACE_MARKER;
    m_expiration = newExpiryTime;
    _callbacks->keys_updated_callback(parent(), _userData);
}

void WVCDMSession::sessionClosed() { TRACE_MARKER; }

void WVCDMSession::promiseResolved(uint32_t) { TRACE_MARKER; }

void WVCDMSession::promiseRejected(uint32_t, const char* message)
{
    if (message)
        _callbacks->error_message_callback(parent(), _userData, message);
    else {
        const char* emptyErrorMessage = "";
        _callbacks->error_message_callback(parent(), _userData, emptyErrorMessage);
    }
}
