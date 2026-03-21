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

#include "common.h"
#include "decoder.h"
#include "system.h"
#include <sprkl/sprkl-cdm.h>
#include <string>
#include <vector>

class WVCDMSession final : public SparkleCDMSession {
public:
    WVCDMSession(const char initDataType[],
        const LicenseType licenseType, std::span<const uint8_t> initData,
                 std::span<const uint8_t> CDMData,
            OpenCDMSessionCallbacks* callbacks,
        void* userData);

  ~WVCDMSession();

    optional<std::vector<Key>> changedKeys() const { return m_changedKeys; }

    void setID(std::string&& id)
    {
      _sessionId = std::move(id);
        // _cid = g_strdup(id.data());
    }
    const std::string& getId() const final { return _sessionId; }
    // const char* cid() const { return _cid; }

    KeyStatus status(std::span<const uint8_t> keyId) final;
    uint32_t hasKeyId(std::span<const uint8_t> keyId) final;
    OpenCDMError load() final;
    OpenCDMError update(std::span<const uint8_t> message) final;
    OpenCDMError remove() final;
    OpenCDMError close() final;
    OpenCDMError decrypt(GstBuffer* buffer, GstBuffer* subSamples, const uint32_t subSampleCount,
        GstBuffer* IV, GstBuffer* keyID, uint32_t initWithLast15) final;
    OpenCDMError decryptBuffer(GstBuffer* buffer, GstCaps* caps, GstBuffer* subSamples,
        const uint32_t subSampleCount, GstBuffer* IV, GstBuffer* keyID) final;

    void setCDM(cdm::ContentDecryptionModule_11* cdm) { m_cdm11 = cdm; }
    cdm::ContentDecryptionModule_11* cdm() { return m_cdm11; }

    LicenseType licenseType() const { return m_licenseType; }

    void processMessage(cdm::MessageType&, const char* message,
        uint32_t messageSize);
    void keysChanged(bool hasAdditionalUsableKey,
        const cdm::KeyInformation* keysInfo, uint32_t keysInfoCount);
    void expirationChanged(cdm::Time);
    void sessionClosed();

    bool hasPromise(uint32_t promiseId);
    void promiseResolved(uint32_t promiseId);
    void promiseRejected(uint32_t promiseId, const char* message);

    Decoder* decoder() { return m_decoder; }

private:
    optional<std::vector<Key>> m_changedKeys;
    std::string _sessionId;
    // char* _cid{ nullptr };
    OpenCDMSessionCallbacks* _callbacks;
    void* _userData;
    cdm::ContentDecryptionModule_11* m_cdm11{ nullptr };
    LicenseType m_licenseType;
    cdm::Time m_expiration;
    Decoder* m_decoder;
};
