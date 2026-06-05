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

#include <dlfcn.h>
#include <gst/gst.h>

#include <atomic>
#include <memory>
#include <mutex>
#include <string>
#include <unordered_map>
#include <variant>
#include <vector>
#include <sprkl/sprkl-cdm.h>

#include "common.h"
#include "host.h"

struct Key {
    KeyStatus status;
    std::span<const uint8_t> keyId;
    ContentDecryptionModule cdm;
};

class WideVineState {
    using KeyStore = std::unordered_map<std::string, std::vector<Key>>;

public:
    static WideVineState& singleton();

    KeyStore& keys() { return m_keys; }
    uint32_t generateNewPromise() { return m_currentPromiseId++; }

    ContentDecryptionModule cdm() { return m_cdm; }
    void setCDM(cdm::ContentDecryptionModule_11* cdm) { m_cdm = cdm; }
    void setCDM(cdm::ContentDecryptionModule_10* cdm) { m_cdm = cdm; }
    void clearCDM()
    {
        m_cdm = nullptr;
    }
private:
    WideVineState();
    KeyStore m_keys;
    std::atomic<uint32_t> m_currentPromiseId;
    ContentDecryptionModule m_cdm;
};

class WVCDMSession;

class WVCDMSystem : public SparkleCDMSystem {
public:
    WVCDMSystem();
    virtual ~WVCDMSystem();
    WVCDMSystem(const WVCDMSystem&) = default;
    WVCDMSystem(WVCDMSystem&&) = default;
    WVCDMSystem& operator=(WVCDMSystem&&) = default;
    WVCDMSystem& operator=(const WVCDMSystem&) = default;

    void setCDM(cdm::ContentDecryptionModule_11* cdm)
    {
        m_cdm = cdm;
        auto& state = WideVineState::singleton();
        state.setCDM(cdm);
    }

    void setCDM(cdm::ContentDecryptionModule_10* cdm)
    {
        m_cdm = cdm;
        auto& state = WideVineState::singleton();
        state.setCDM(cdm);
    }

    void destroyCDM();

    void processTimer(void* context);

    // SparkleCDMSystem interface
    OpenCDMBool supportsServerCertificate() final;
    OpenCDMError setServerCertificate(std::span<const uint8_t>) final;
    OpenCDMError constructSession(const LicenseType, const char initDataType[], std::span<const uint8_t> initData, std::span<const uint8_t> cdmData, OpenCDMSessionCallbacks*, void*, SparkleCDMSession**) final;

    void* selectHost(int version);

    std::optional<WVCDMSession*> getSessionWithID(std::string sessionId);
    void registerSession(WVCDMSession* session, std::string&& id);
    void registerSessionLoader(uint32_t promiseId, WVCDMSession* session);
    WVCDMSession* getSessionForPromiseID(uint32_t promiseId);

    void onQueryOutputProtectionStatus(cdm::QueryResult result,
                                       uint32_t link_mask,
                                       uint32_t output_protection_mask);
    void onStorageId(uint32_t version,
        const uint8_t* storage_id,
        uint32_t storage_id_size);
    void onPlatformChallenge();

private:
    ContentDecryptionModule m_cdm;
    WVHost* m_host;

    std::vector<WVCDMSession*> m_sessions;
    struct SessionLoaderMapping {
        uint32_t promiseId;
        WVCDMSession* session;
    };
    std::vector<SessionLoaderMapping> m_sessionLoaderMapping;
};
