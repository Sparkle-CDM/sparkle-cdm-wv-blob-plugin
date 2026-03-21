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
#include <vector>
#include <sprkl/sprkl-cdm.h>

#include "common.h"

struct Key {
    KeyStatus status;
    std::span<const uint8_t> keyId;
    cdm::ContentDecryptionModule_11* cdm11;
};

class WideVineState {
    using KeyStore = std::unordered_map<std::string, std::vector<Key>>;

public:
    static WideVineState& singleton();

    KeyStore& keys() { return m_keys; }
    uint32_t generateNewPromise() { return m_currentPromiseId++; }

    cdm::ContentDecryptionModule_11* cdm() { return m_cdm11; }
    void setCDM(cdm::ContentDecryptionModule_11* cdm) { m_cdm11 = cdm; }

private:
    WideVineState();
    KeyStore m_keys;
    std::atomic<uint32_t> m_currentPromiseId;
    cdm::ContentDecryptionModule_11* m_cdm11{ nullptr };
};

class WVCDMSystem : public SparkleCDMSystem, public cdm::Host_11 {
public:
    WVCDMSystem();
    ~WVCDMSystem();
    WVCDMSystem(const WVCDMSystem&) = default;
    WVCDMSystem(WVCDMSystem&&) = default;
    WVCDMSystem& operator=(WVCDMSystem&&) = default;
    WVCDMSystem& operator=(const WVCDMSystem&) = default;

    cdm::ContentDecryptionModule_11* cdm() { return m_cdm11; }
    void setCDM(cdm::ContentDecryptionModule_11* cdm)
    {
        m_cdm11 = cdm;
        auto& state = WideVineState::singleton();
        state.setCDM(cdm);
    }
    void destroyCDM();

    // SparkleCDMSystem interface
    OpenCDMBool supportsServerCertificate() final;
    OpenCDMError setServerCertificate(std::span<const uint8_t>) final;
    OpenCDMError constructSession(const LicenseType, const char initDataType[], std::span<const uint8_t> initData, std::span<const uint8_t> cdmData, OpenCDMSessionCallbacks*, void*, SparkleCDMSession**) final;

    // Returns a Buffer* containing non-zero members upon success, or nullptr on
    // failure. The caller owns the Buffer* after this call. The buffer is not
    // guaranteed to be zero initialized. The capacity of the allocated Buffer
    // is guaranteed to be not less than |capacity|.
    cdm::Buffer* Allocate(uint32_t capacity) override;

    // Requests the host to call ContentDecryptionModule::TimerFired() |delay_ms|
    // from now with |context|.
    void SetTimer(int64_t delayMs, void* context) override;

    // Returns the current wall time.
    cdm::Time GetCurrentWallTime() override;

    // Called by the CDM when a key status is available in response to
    // GetStatusForPolicy().
    void OnResolveKeyStatusPromise(uint32_t promiseId, cdm::KeyStatus) override;

    // Called by the CDM when a session is created or loaded and the value for the
    // MediaKeySession's sessionId attribute is available (|sessionId|).
    // This must be called before OnSessionMessage() or
    // OnSessionKeysChange() is called for the same session. |sessionIdSize|
    // should not include null termination.
    // When called in response to LoadSession(), the |session_id| must be the
    // same as the |sessionId| passed in LoadSession(), or nullptr if the
    // session could not be loaded.
    void OnResolveNewSessionPromise(uint32_t promiseId, const char* sessionId,
        uint32_t sessionIdSize) override;

    // Called by the CDM when a session is updated or released.
    void OnResolvePromise(uint32_t promiseId) override;

    // Called by the CDM when an error occurs as a result of one of the
    // ContentDecryptionModule calls that accept a |promise_id|.
    // |exception| must be specified. |error_message| and |system_code|
    // are optional. |error_message_size| should not include null termination.
    void OnRejectPromise(uint32_t promiseId, cdm::Exception, uint32_t systemCode,
        const char* errorMessage,
        uint32_t errorMessageSize) override;

    // Called by the CDM when it has a message for session |sessionId|.
    // Size parameters should not include null termination.
    void OnSessionMessage(const char* sessionId, uint32_t sessionIdSize,
        cdm::MessageType, const char* message,
        uint32_t messageSize) override;

    // Called by the CDM when there has been a change in keys or their status for
    // session |sessionId|. |has_additional_usable_key| should be set if a
    // key is newly usable (e.g. new key available, previously expired key has
    // been renewed, etc.) and the browser should attempt to resume playback.
    // |keys_info| is the list of key IDs for this session along with their
    // current status. |keys_info_count| is the number of entries in |keys_info|.
    // Size parameter for |sessionId| should not include null termination.
    void OnSessionKeysChange(const char* sessionId, uint32_t sessionIdSize,
        bool hasAdditionalUsableKey,
        const cdm::KeyInformation*,
        uint32_t keysInfoCount) override;

    // Called by the CDM when there has been a change in the expiration time for
    // session |sessionId|. This can happen as the result of an Update() call
    // or some other event. If this happens as a result of a call to Update(),
    // it must be called before resolving the Update() promise. |new_expiry_time|
    // represents the time after which the key(s) in the session will no longer
    // be usable for decryption. It can be 0 if no such time exists or if the
    // license explicitly never expires. Size parameter should not include null
    // termination.
    void OnExpirationChange(const char* sessionId, uint32_t sessionIdSize,
        cdm::Time) override;

    // Called by the CDM when session |sessionId| is closed. Size
    // parameter should not include null termination.
    void OnSessionClosed(const char* sessionId, uint32_t sessionIdSize) override;

    // The following are optional methods that may not be implemented on all
    // platforms.

    // Sends a platform challenge for the given |service_id|. |challenge| is at
    // most 256 bits of data to be signed. Once the challenge has been completed,
    // the host will call ContentDecryptionModule::OnPlatformChallengeResponse()
    // with the signed challenge response and platform certificate. Size
    // parameters should not include null termination.
    void SendPlatformChallenge(const char* serviceId, uint32_t serviceIdSize,
        const char* challenge,
        uint32_t challengeSize) override;

    // Attempts to enable output protection (e.g. HDCP) on the display link. The
    // |desired_protection_mask| is a bit mask of OutputProtectionMethods. No
    // status callback is issued, the CDM must call QueryOutputProtectionStatus()
    // periodically to ensure the desired protections are applied.
    void EnableOutputProtection(uint32_t desiredProtectionMask) override;

    // Requests the current output protection status. Once the host has the status
    // it will call ContentDecryptionModule::OnQueryOutputProtectionStatus().
    void QueryOutputProtectionStatus() override;

    // Must be called by the CDM if it returned kDeferredInitialization during
    // InitializeAudioDecoder() or InitializeVideoDecoder().
    void OnDeferredInitializationDone(cdm::StreamType, cdm::Status) override;

    // Creates a FileIO object from the host to do file IO operation. Returns
    // nullptr if a FileIO object cannot be obtained. Once a valid FileIO object
    // is returned, |client| must be valid until FileIO::Close() is called. The
    // CDM can call this method multiple times to operate on different files.
    cdm::FileIO* CreateFileIO(cdm::FileIOClient*) override;

    // Requests a specific version of the storage ID. A storage ID is a stable,
    // device specific ID used by the CDM to securely store persistent data. The
    // ID will be returned by the host via ContentDecryptionModule::OnStorageId().
    // If |version| is 0, the latest version will be returned. All |version|s
    // that are greater than or equal to 0x80000000 are reserved for the CDM and
    // should not be supported or returned by the host. The CDM must not expose
    // the ID outside the client device, even in encrypted form.
    void RequestStorageId(uint32_t version) override;

    void ReportMetrics(cdm::MetricName metric_name, uint64_t value) override;

    void processTimer(void* context);

    // Host_11 implementation

    // Called by the CDM with the result after the CDM instance was initialized.
    void OnInitialized(bool success) override;

private:
    cdm::ContentDecryptionModule_11* m_cdm11{ nullptr };
    cdm::Buffer* m_buffer{ nullptr };
    optional<uint32_t> m_outputProtectionMask;
    uint16_t m_timerId{ 0 };
};
