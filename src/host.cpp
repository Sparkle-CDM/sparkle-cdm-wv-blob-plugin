/*
 * Copyright (c) 2026, Sparkle-CDM Developers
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

#include "host.h"

#include "buffer.h"
#include "fileio.h"
#include "session.h"
#include "system.h"

#include <mutex>

GST_DEBUG_CATEGORY(sparkle_host_debug_category);
#define GST_CAT_DEFAULT sparkle_host_debug_category

static std::once_flag s_flag;

WVHost::WVHost(WVCDMSystem* system)
    : m_system(system)
{
    std::call_once(s_flag, [] {
        GST_DEBUG_CATEGORY_INIT(sparkle_host_debug_category, "sprklwvblobhost", 0,
            "Sparkle-CDM Widevine blob host");
    });
}

WVHost::~WVHost()
{
    if (m_timerId) {
        g_source_remove(m_timerId);
        m_timerId = 0;
    }
}

cdm::Buffer* WVHost::Allocate(uint32_t capacity)
{
    return m_buffer ? m_buffer : new CDMWideVineBuffer(capacity);
}

struct TimerCallbackData {
    TimerCallbackData(uint32_t id, WVHost* instance, void* context)
        : id(id)
        , instance(instance)
        , context(context)
    {
    }

    uint32_t id;
    WVHost* instance;
    void* context;
};

static gboolean processTimerCallback(gpointer userData)
{
    std::unique_ptr<TimerCallbackData> data(
        reinterpret_cast<TimerCallbackData*>(userData));
    GST_TRACE("Timer %" G_GUINT32_FORMAT " fired for instance %p", data->id,
        data->instance);
    data->instance->processTimer(data->context);
    return G_SOURCE_REMOVE;
}

void WVHost::processTimer(void* context)
{
    m_system->processTimer(context);
    m_timerId = 0;
}

void WVHost::SetTimer(int64_t delayMs, void* context)
{
    static atomic<uint32_t> timerId;
    if (!m_system) {
        GST_TRACE("CDM gone");
        return;
    }
    auto id = ++timerId;
    auto data = std::make_unique<TimerCallbackData>(id, this, context);
    GST_TRACE("New timer %" G_GUINT32_FORMAT " to trigger in %" G_GINT64_FORMAT
              " ms",
        id, delayMs);
    m_timerId = g_timeout_add(delayMs, G_SOURCE_FUNC(processTimerCallback),
        data.release());
}

cdm::Time WVHost::GetCurrentWallTime()
{
    return g_get_real_time() / 1000000.0;
}

void WVHost::OnInitialized(bool success)
{
    GST_INFO("Initialized: %d", success);
}

void WVHost::OnResolveKeyStatusPromise(uint32_t promiseId,
    cdm::KeyStatus keyStatus)
{
    UNUSED_PARAM(promiseId);
    UNUSED_PARAM(keyStatus);
    TRACE_MARKER;
}

void WVHost::OnResolveNewSessionPromise(uint32_t promiseId,
    const char* sessionIdData,
    uint32_t sessionIdSize)
{
    GST_INFO("Promise %u resolved for session %s", promiseId, sessionIdData);
    string sessionId{ sessionIdData, sessionIdSize };
    auto* session = m_system->getSessionForPromiseID(promiseId);
    if (session)
        m_system->registerSession(session, std::move(sessionId));
}

void WVHost::OnResolvePromise(uint32_t promiseId)
{
    GST_INFO("Promise %u resolved", promiseId);
    auto* session = m_system->getSessionForPromiseID(promiseId);
    if (session)
        session->promiseResolved(promiseId);
}

void WVHost::OnRejectPromise(uint32_t promiseId,
    cdm::Exception exception,
    uint32_t systemCode,
    const char* errorMessage,
    uint32_t errorMessageSize)
{
    UNUSED_PARAM(systemCode);
    UNUSED_PARAM(errorMessageSize);

    GST_ERROR("Promise %u rejected. Error: %s, exception: %s", promiseId,
        errorMessage, cdm_exception(exception));
    auto* session = m_system->getSessionForPromiseID(promiseId);
    if (session)
        session->promiseRejected(promiseId, errorMessage);
    else
        GST_WARNING("No session for promise %u", promiseId);
}

void WVHost::OnSessionMessage(const char* sessionIdData,
    uint32_t sessionIdSize,
    cdm::MessageType messageType,
    const char* message,
    uint32_t messageSize)
{
    string sessionId{ sessionIdData, sessionIdSize };
    GST_MEMDUMP("Message", reinterpret_cast<const uint8_t*>(message),
        messageSize);

    auto session = m_system->getSessionWithID(sessionId);
    if (session)
        session.value()->processMessage(messageType, message, messageSize);
}

void WVHost::OnSessionKeysChange(const char* sessionIdData,
    uint32_t sessionIdSize,
    bool hasAdditionalUsableKey,
    const cdm::KeyInformation* keysInfo,
    uint32_t keysInfoCount)
{
    TRACE_MARKER;
    string sessionId{ sessionIdData, sessionIdSize };
    auto session = m_system->getSessionWithID(sessionId);
    if (session)
        session.value()->keysChanged(hasAdditionalUsableKey, keysInfo,
            keysInfoCount);
}

void WVHost::OnExpirationChange(const char* sessionIdData,
    uint32_t sessionIdSize,
    cdm::Time newExpiryTime)
{
    GST_TRACE("newExpiryTime: %f", static_cast<double>(newExpiryTime));
    if (!newExpiryTime)
        return;

    GstClockTimeDiff delta = (newExpiryTime - GetCurrentWallTime()) * GST_SECOND;
    GST_INFO("expiration changed to %" GST_TIME_FORMAT " from now",
        GST_TIME_ARGS(delta));

    string sessionId{ sessionIdData, sessionIdSize };
    auto session = m_system->getSessionWithID(sessionId);
    if (session)
        (*session)->expirationChanged(newExpiryTime);
}

void WVHost::OnSessionClosed(const char* sessionIdData,
    uint32_t sessionIdSize)
{
    TRACE_MARKER;
    string sessionId{ sessionIdData, sessionIdSize };
    auto session = m_system->getSessionWithID(sessionId);
    if (session)
        session.value()->sessionClosed();
}

void WVHost::SendPlatformChallenge(const char* serviceId,
    uint32_t serviceIdSize,
    const char* challenge,
    uint32_t challengeSize)
{
    UNUSED_PARAM(serviceId);
    UNUSED_PARAM(serviceIdSize);
    UNUSED_PARAM(challenge);
    UNUSED_PARAM(challengeSize);
    TRACE_MARKER;
    m_system->onPlatformChallenge();
}

void WVHost::EnableOutputProtection(uint32_t desiredProtectionMask)
{
    TRACE_MARKER;
    m_outputProtectionMask = desiredProtectionMask;
}

void WVHost::QueryOutputProtectionStatus()
{
    TRACE_MARKER;
}

void WVHost::OnDeferredInitializationDone(cdm::StreamType streamType,
    cdm::Status decoderStatus)
{
    UNUSED_PARAM(streamType);
    UNUSED_PARAM(decoderStatus);
    TRACE_MARKER;
}

cdm::FileIO* WVHost::CreateFileIO(cdm::FileIOClient* client)
{
    return new CDMWideVineFileIO(client);
}

void WVHost::RequestStorageId(uint32_t version)
{
    GST_INFO("Request for storage version %u", version);
    if (m_system && version >= 0x80000000) {
        m_system->onStorageId(version, nullptr, 0);
        return;
    }

    if (m_system)
        m_system->onStorageId(version, (const uint8_t*)"helloworld", 10);
}

void WVHost::ReportMetrics(cdm::MetricName metric_name, uint64_t value)
{
    GST_DEBUG("Reporting metric %u with value %zu", metric_name, value);
}
