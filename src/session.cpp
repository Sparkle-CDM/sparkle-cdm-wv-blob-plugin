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

OpenCDMSession::OpenCDMSession(
    OpenCDMSystem* system, const std::string& initDataType,
    const uint8_t* pbInitData, const uint16_t cbInitData,
    const uint8_t* pbCustomData, const uint16_t cbCustomData,
    const LicenseType licenseType, OpenCDMSessionCallbacks* callbacks,
    void* userData)
    : _sessionId()
    , _callbacks(callbacks)
    , _userData(userData)
    , _system(system)
    , m_licenseType(licenseType)
{
    UNUSED_PARAM(initDataType);
    UNUSED_PARAM(pbInitData);
    UNUSED_PARAM(cbInitData);
    UNUSED_PARAM(pbCustomData);
    UNUSED_PARAM(cbCustomData);
    setCDM(_system->cdm());
    m_decoder = new Decoder;
}

OpenCDMError opencdm_destruct_session(struct OpenCDMSession* session)
{
    TRACE_MARKER;
    opencdm_session_close(session);
    return ERROR_NONE;
}

const char* opencdm_session_id(const struct OpenCDMSession* session)
{
    GST_INFO("Session ID: %s", session->cid());
    return session->cid();
}

KeyStatus opencdm_session_status(const struct OpenCDMSession* session,
    const uint8_t keyId[], const uint8_t length)
{
    TRACE_MARKER;
    auto changedKeys = session->changedKeys();
    if (changedKeys == nullopt)
        return InternalError;

    for (auto& item : *changedKeys)
        if (item.keyIdSize == length && !memcmp(keyId, item.keyId, length)) {
            GST_INFO("Key status: %d", item.status);
            return item.status;
        }

    return InternalError;
}

OpenCDMError opencdm_session_load(struct OpenCDMSession* session)
{
    TRACE_MARKER;
    cdm::SessionType sessionType = sessionTypeFromLicenseType(session->licenseType());
    uint32_t promiseId = WideVineState::singleton().generateNewPromise();
    GST_INFO("Loading session with promise %u", promiseId);
    if (session->cdm())
        session->cdm()->LoadSession(promiseId, sessionType, session->id().data(),
            session->id().length());
    return ERROR_NONE;
}

OpenCDMError opencdm_session_update(struct OpenCDMSession* session,
    const uint8_t keyMessage[],
    const uint16_t keyLength)
{
    TRACE_MARKER;
    if (!session->cdm())
        return ERROR_FAIL;

    uint32_t promiseId = WideVineState::singleton().generateNewPromise();
    const char* sessionIdData = session->cid();
    uint32_t sessionIdSize = session->id().length();

    GST_INFO("Session update with promise %u", promiseId);
    session->cdm()->UpdateSession(promiseId, sessionIdData, sessionIdSize,
        keyMessage, keyLength);
    return ERROR_NONE;
}

OpenCDMError opencdm_session_remove(struct OpenCDMSession* session)
{
    TRACE_MARKER;
    if (!session->cdm())
        return ERROR_FAIL;

    uint32_t promiseId = WideVineState::singleton().generateNewPromise();
    GST_INFO("Removing session with promise %u", promiseId);
    session->cdm()->RemoveSession(promiseId, session->id().data(),
        session->id().length());
    return ERROR_NONE;
}

OpenCDMError opencdm_session_close(struct OpenCDMSession* session)
{
    TRACE_MARKER;
    if (!session->cdm())
        return ERROR_FAIL;

    uint32_t promiseId = WideVineState::singleton().generateNewPromise();
    GST_INFO("Closing session with promise %u", promiseId);
    session->cdm()->CloseSession(promiseId, session->id().data(),
        session->id().length());
    return ERROR_NONE;
}

OpenCDMError opencdm_gstreamer_session_decrypt(struct OpenCDMSession* session,
    GstBuffer* buffer, GstBuffer* subSample,
    const uint32_t subSampleCount, GstBuffer* IV,
    GstBuffer* keyID, uint32_t)
{
    if (session->decoder()->decrypt(nullptr, keyID, IV, buffer, subSampleCount, subSample, 0, 0))
        return ERROR_NONE;

    return ERROR_FAIL;
}

OpenCDMError opencdm_gstreamer_session_decrypt_v2(struct OpenCDMSession* session, GstBuffer* buffer, GstCaps* caps, GstBuffer* subSample, const uint32_t subSampleCount, GstBuffer* IV, GstBuffer* keyID)
{
    if (session->decoder()->decrypt(caps, keyID, IV, buffer, subSampleCount, subSample, 0, 0))
        return ERROR_NONE;

    return ERROR_FAIL;
}

void OpenCDMSession::processMessage(cdm::MessageType& messageType,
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
    GST_INFO("Message type : %s", type);
    GST_INFO("Session ID   : %s", cid());

    g_autofree gchar* typ = g_strdup_printf("%u:Type:", webkitCDMMessageType);
    GString* payload = g_string_new_len(typ, 7);
    payload = g_string_append_len(payload, message, messageSize);
    g_autoptr(GBytes) payloadBytes = g_string_free_to_bytes(payload);
    _callbacks->process_challenge_callback(
        this, _userData, nullptr,
        reinterpret_cast<const uint8_t*>(g_bytes_get_data(payloadBytes, nullptr)),
        g_bytes_get_size(payloadBytes));
}

void OpenCDMSession::keysChanged(bool hasAdditionalUsableKey,
    const cdm::KeyInformation* keysInfo,
    uint32_t keysInfoCount)
{
    GST_INFO("Has additional usable key: %d", hasAdditionalUsableKey);
    GST_DEBUG("%u keys received", keysInfoCount);

    auto& keymap = WideVineState::singleton().keys();
    auto& keyVector = keymap[_sessionId];

    for (uint32_t i = 0; i < keysInfoCount; i++) {
        const cdm::KeyInformation info = keysInfo[i];
        GST_MEMDUMP("Key ID", info.key_id, info.key_id_size);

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
        Key key{ status, info.key_id, info.key_id_size, m_cdm11 };

        auto it = find_if(keyVector.begin(), keyVector.end(),
            [&info](const Key& containedKey) {
                return containedKey.keyIdSize == info.key_id_size && !memcmp(containedKey.keyId, info.key_id, containedKey.keyIdSize);
            });
        if (it == keyVector.end()) {
            // In case a Key for this key ID doesn't exist yet, append the new one to
            // keyVector.
            keyVector.push_back(key);
            GST_INFO("Caching Key ID %u with status %s", i,
                cdm_key_status(info.status));
        } else {
            GST_INFO("New status for Key ID %u: %s", i, cdm_key_status(info.status));
            it->status = status;
        }
    }

    keymap[_sessionId] = keyVector;
    m_changedKeys = keyVector;
    for (auto& key : keyVector)
        _callbacks->key_update_callback(this, _userData, key.keyId, key.keyIdSize);
    _callbacks->keys_updated_callback(this, _userData);
}

void OpenCDMSession::expirationChanged(cdm::Time newExpiryTime)
{
    TRACE_MARKER;
    m_expiration = newExpiryTime;
    _callbacks->keys_updated_callback(this, _userData);
}

void OpenCDMSession::sessionClosed() { TRACE_MARKER; }

void OpenCDMSession::promiseResolved(uint32_t) { TRACE_MARKER; }

void OpenCDMSession::promiseRejected(uint32_t, const char* message)
{
    if (message)
        _callbacks->error_message_callback(this, _userData, message);
    else {
        const char* emptyErrorMessage = "";
        _callbacks->error_message_callback(this, _userData, emptyErrorMessage);
    }
}
