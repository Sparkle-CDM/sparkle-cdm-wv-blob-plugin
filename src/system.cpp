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

#include "system.h"

#include <gmodule.h>

#include "buffer.h"
#include "decryptor.h"
#include "decryptor_decoder.h"
#include "fileio.h"
#include "session.h"

GST_DEBUG_CATEGORY(sparkle_debug_category);
#define GST_CAT_DEFAULT sparkle_debug_category

using namespace std;

namespace {
static void* GetCdmHost(int hostInterfaceVersion, void* userData)
{
    if (!userData)
        return nullptr;

    auto* system = static_cast<OpenCDMSystem*>(userData);

    switch (hostInterfaceVersion) {
    case cdm::Host_11::kVersion:
        GST_INFO("Using CDM host version 11");
        return static_cast<cdm::Host_11*>(system);
    default:
        GST_WARNING("GetCdmHost unsupported host version: %d",
            hostInterfaceVersion);
        return nullptr;
    }
}

// Returns a pointer to the requested CDM upon success.
// Returns nullptr if an error occurs or the requested |cdm_interface_version|
// or |key_system| is not supported or another error occurs. The caller should
// cast the returned pointer to the type matching |cdm_interface_version|.
// Caller retains ownership of arguments and must call Destroy() on the returned
// object.
typedef void* (*CreateCdmFunc)(int cdmInterfaceVersion, const char* keySystem,
    uint32_t keySystemSize, GetCdmHostFunc,
    void* userData);

typedef void (*INITIALIZE_CDM_MODULE_FN)();

typedef const char* (*GetCdmVersionFunc)();

static GModule* s_library = nullptr;
static GMutex s_mutex;

static void closeLibrary()
{
    GST_INFO("Closing library");
    INITIALIZE_CDM_MODULE_FN deInitCdmFunction;
    if (!g_module_symbol(s_library, "DeinitializeCdmModule",
            (gpointer*)&deInitCdmFunction))
        GST_ERROR("Error: %s", g_module_error());

    if (deInitCdmFunction)
        deInitCdmFunction();

    g_module_close(s_library);
    g_mutex_clear(&s_mutex);
}

static void loadLibrary(GError** error)
{
    if (!gst_init_check(nullptr, nullptr, error))
       return;

    GST_DEBUG_CATEGORY_INIT(sparkle_debug_category, "sprklwvblob", 0,
        "Sparkle-CDM Widevine blob");

    if (g_str_has_suffix(g_get_prgname(), "WebProcess")) {
        gst_element_register(nullptr, "sprklwvblobdecryptor", GST_RANK_PRIMARY + 399,
            SPKL_TYPE_BLOB_DECRYPTOR);
        gst_element_register(nullptr, "sprklwvblobdecryptordec", GST_RANK_PRIMARY + 400,
            SPKL_TYPE_BLOB_DECRYPTOR_DECODER);
    }

    g_mutex_init(&s_mutex);

    g_autofree gchar* path = g_build_filename(g_get_user_cache_dir(), "widevine", "libwidevinecdm." G_MODULE_SUFFIX, nullptr);

    s_library = g_module_open(path, G_MODULE_BIND_LAZY);
    if (!s_library) {
        if (error)
            g_set_error(error, G_FILE_ERROR, G_FILE_ERROR_INVAL, "Error loading Widevine CDM from %s: %s", path, g_module_error());
        return;
    }

    INITIALIZE_CDM_MODULE_FN initCdmFunction;
    if (!g_module_symbol(s_library, G_STRINGIFY(INITIALIZE_CDM_MODULE),
            (gpointer*)&initCdmFunction)) {
        if (error)
            g_set_error(error, G_FILE_ERROR, G_FILE_ERROR_INVAL, "Widevine CDM init function not found: %s", g_module_error());
        return;
    }

    if (initCdmFunction)
        initCdmFunction();
}

GModule* library()
{
    return s_library;
}
} // namespace

extern "C" {
G_MODULE_EXPORT const gchar* g_module_check_init(GModule* self)
{
    UNUSED_PARAM(self);
    GError* error = nullptr;

    loadLibrary(&error);
    if (error) {
        g_printerr("Unable to initialize blob. Error message: %s\n", error->message);
    }

    g_clear_error(&error);
    return g_module_error();
}

G_MODULE_EXPORT void g_module_unload(GModule* self)
{
    UNUSED_PARAM(self);
    closeLibrary();
}
}

WideVineState& WideVineState::singleton()
{
    static WideVineState s_state;
    return s_state;
}

WideVineState::WideVineState()
    : m_currentPromiseId(0)
{
}

static vector<OpenCDMSession*> s_sessions;
struct SessionLoaderMapping {
    uint32_t promiseId;
    OpenCDMSession* session;
};
static vector<SessionLoaderMapping> s_sessionLoaderMapping;

optional<OpenCDMSession*> getSessionWithID(string sessionId)
{
    for (auto& item : s_sessions) {
        if (item->id() == sessionId)
            return item;
    }
    return nullopt;
}

void registerSession(OpenCDMSession* session, string id)
{
    TRACE_MARKER;
    session->setID(id);
    s_sessions.push_back(session);
}

void registerSessionLoader(uint32_t promiseId, OpenCDMSession* session)
{
    s_sessionLoaderMapping.push_back(SessionLoaderMapping{ promiseId, session });
}

OpenCDMSession* getSessionForPromiseID(uint32_t promiseId)
{
    optional<SessionLoaderMapping> sessionItem;
    size_t position = 0;
    for (auto& item : s_sessionLoaderMapping) {
        if (item.promiseId == promiseId) {
            sessionItem = item;
            break;
        }
        ++position;
    }
    OpenCDMSession* session = nullptr;
    if (sessionItem) {
        session = sessionItem->session;
        s_sessionLoaderMapping.erase(s_sessionLoaderMapping.begin() + position);
    }

    return session;
}

OpenCDMSystem::OpenCDMSystem()
{
    GST_INFO("Initialized Widevine CDM: %p", this);
}

void OpenCDMSystem::destroyCDM()
{
    GST_INFO("Destroying CDM %p", m_cdm11);
    if (m_timerId) {
        g_source_remove(m_timerId);
        m_timerId = 0;
    }
    if (m_cdm11) {
        // FIXME: Re-enable this.
        // m_cdm11->Destroy();
        m_cdm11 = nullptr;
    }
}

OpenCDMError opencdm_is_type_supported(const char keySystem[],
    const char mimeType[])
{
    if (g_strcmp0(keySystem, "com.widevine.alpha") != 0)
        return ERROR_KEYSYSTEM_NOT_SUPPORTED;

    if (!mimeType)
        return ERROR_NONE;

    gchar* codecs_idx = g_strrstr(mimeType, "codecs=\"");
    if (!codecs_idx)
        return ERROR_NONE;

    gchar* codecs = codecs_idx + 8;
    GST_DEBUG("Checking codecs string %s", codecs);

    static std::array<const char*, 5> allowed_codecs{ "avc1", "vp8", "vp9", "mp4a", "opus" };
    bool has_supported_codec = false;
    for (const auto& allowed_codec : allowed_codecs) {
        if (g_str_has_prefix(codecs, allowed_codec)) {
            has_supported_codec = true;
            break;
        }
    }

    if (!has_supported_codec) {
        GST_DEBUG("Codec not supported");
        return ERROR_KEYSYSTEM_NOT_SUPPORTED;
    }
    return ERROR_NONE;
}

struct OpenCDMSystem* opencdm_create_system(const char keySystem[])
{
    g_assert(g_str_equal(keySystem, "com.widevine.alpha"));

    auto* lib = library();
    TRACE_MARKER;
    g_autoptr(GMutexLocker) locker = g_mutex_locker_new(&s_mutex);
    UNUSED_PARAM(locker);

    GST_INFO("Initializing CDM instance");
    CreateCdmFunc createCdmFunc;
    g_module_symbol(lib, "CreateCdmInstance", (gpointer*)&createCdmFunc);

    if (!createCdmFunc) {
        GST_ERROR("%s", g_module_error());
        return nullptr;
    }

    GetCdmVersionFunc getCdmVersionFunc;
    g_module_symbol(lib, "GetCdmVersion", (gpointer*)&getCdmVersionFunc);
    if (!getCdmVersionFunc)
        GST_ERROR("No version func! Error: %s", g_module_error());
    else
        GST_INFO("CDM version: %s", getCdmVersionFunc());

    struct OpenCDMSystem* system = new OpenCDMSystem;
    auto* cdm11 = static_cast<cdm::ContentDecryptionModule_11*>(
        createCdmFunc(11, "com.widevine.alpha", 18, GetCdmHost, system));
    GST_INFO("cdm11: %p", cdm11);
    system->setCDM(cdm11);

    bool allowDistinctiveIndentifier = true;
    bool allowPersistentState = false;
    system->cdm()->Initialize(allowDistinctiveIndentifier, allowPersistentState,
        false);
    return system;
}

OpenCDMError opencdm_destruct_system(struct OpenCDMSystem* system)
{
    TRACE_MARKER;
    if (!system)
        return ERROR_NONE;

    // FIXME: Re-enable this.
    // system->destroyCDM();
    return ERROR_NONE;
}

OpenCDMBool opencdm_system_supports_server_certificate(struct OpenCDMSystem*)
{
    return OPENCDM_BOOL_TRUE;
}

struct OpenCDMSession* opencdm_get_system_session(struct OpenCDMSystem*,
    const uint8_t keyId[],
    const uint8_t length,
    const uint32_t waitTime)
{
    UNUSED_PARAM(keyId);
    UNUSED_PARAM(length);
    UNUSED_PARAM(waitTime);
    TRACE_MARKER;
    return nullptr;
}

OpenCDMError opencdm_system_set_server_certificate(
    struct OpenCDMSystem* system, const uint8_t serverCertificate[],
    const uint16_t serverCertificateLength)
{
    TRACE_MARKER;
    g_autoptr(GMutexLocker) locker = g_mutex_locker_new(&s_mutex);
    UNUSED_PARAM(locker);

    uint32_t promiseId = WideVineState::singleton().generateNewPromise();
    GST_MEMDUMP("server certificate", serverCertificate, serverCertificateLength);

    if (system->cdm())
        system->cdm()->SetServerCertificate(promiseId, serverCertificate,
            serverCertificateLength);
    return ERROR_NONE;
}

cdm::Buffer* OpenCDMSystem::Allocate(uint32_t capacity)
{
    return m_buffer ? m_buffer : new CDMWideVineBuffer(capacity);
}

struct TimerCallbackData {
    TimerCallbackData(uint32_t id, OpenCDMSystem* instance, void* context)
        : id(id)
        , instance(instance)
        , context(context)
    {
    }

    uint32_t id;
    OpenCDMSystem* instance;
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

void OpenCDMSystem::processTimer(void* context)
{
    g_autoptr(GMutexLocker) locker = g_mutex_locker_new(&s_mutex);
    UNUSED_PARAM(locker);
    GST_TRACE("Processing timer on CDM %p", m_cdm11);
    if (m_cdm11)
        m_cdm11->TimerExpired(context);
    m_timerId = 0;
}

void OpenCDMSystem::SetTimer(int64_t delayMs, void* context)
{
    static atomic<uint32_t> timerId;
    if (!m_cdm11) {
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

cdm::Time OpenCDMSystem::GetCurrentWallTime()
{
    return g_get_real_time() / 1100000.0;
}

void OpenCDMSystem::OnInitialized(bool success)
{
    GST_INFO("Initialized: %d", success);
}

void OpenCDMSystem::OnResolveKeyStatusPromise(uint32_t promiseId,
    cdm::KeyStatus keyStatus)
{
    UNUSED_PARAM(promiseId);
    UNUSED_PARAM(keyStatus);
    TRACE_MARKER;
}

void OpenCDMSystem::OnResolveNewSessionPromise(uint32_t promiseId,
    const char* sessionIdData,
    uint32_t sessionIdSize)
{
    GST_INFO("Promise %u resolved for session %s", promiseId, sessionIdData);
    string sessionId{ sessionIdData, sessionIdSize };
    auto* session = getSessionForPromiseID(promiseId);
    if (session)
        registerSession(session, sessionId);
}

void OpenCDMSystem::OnResolvePromise(uint32_t promiseId)
{
    GST_INFO("Promise %u resolved", promiseId);
    auto* session = getSessionForPromiseID(promiseId);
    if (session)
        session->promiseResolved(promiseId);
}

void OpenCDMSystem::OnRejectPromise(uint32_t promiseId,
    cdm::Exception exception,
    uint32_t systemCode,
    const char* errorMessage,
    uint32_t errorMessageSize)
{
    UNUSED_PARAM(systemCode);
    UNUSED_PARAM(errorMessageSize);

    GST_ERROR("Promise %u rejected. Error: %s, exception: %s", promiseId,
        errorMessage, cdm_exception(exception));
    auto* session = getSessionForPromiseID(promiseId);
    if (session)
        session->promiseRejected(promiseId, errorMessage);
    else
        GST_WARNING("No session for promise %u", promiseId);
}

void OpenCDMSystem::OnSessionMessage(const char* sessionIdData,
    uint32_t sessionIdSize,
    cdm::MessageType messageType,
    const char* message,
    uint32_t messageSize)
{
    string sessionId{ sessionIdData, sessionIdSize };
    GST_MEMDUMP("Message", reinterpret_cast<const uint8_t*>(message),
        messageSize);

    auto session = getSessionWithID(sessionId);
    if (session)
        session.value()->processMessage(messageType, message, messageSize);
}

void OpenCDMSystem::OnSessionKeysChange(const char* sessionIdData,
    uint32_t sessionIdSize,
    bool hasAdditionalUsableKey,
    const cdm::KeyInformation* keysInfo,
    uint32_t keysInfoCount)
{
    TRACE_MARKER;
    string sessionId{ sessionIdData, sessionIdSize };
    auto session = getSessionWithID(sessionId);
    if (session)
        session.value()->keysChanged(hasAdditionalUsableKey, keysInfo,
            keysInfoCount);
}

void OpenCDMSystem::OnExpirationChange(const char* sessionIdData,
    uint32_t sessionIdSize,
    cdm::Time newExpiryTime)
{
    TRACE_MARKER;
    if (!newExpiryTime)
        return;

    GstClockTimeDiff delta = (newExpiryTime - GetCurrentWallTime()) * GST_SECOND;
    GST_INFO("expiration changed to %" GST_TIME_FORMAT " from now",
        GST_TIME_ARGS(delta));

    string sessionId{ sessionIdData, sessionIdSize };
    auto session = getSessionWithID(sessionId);
    if (session)
        (*session)->expirationChanged(newExpiryTime);
}

void OpenCDMSystem::OnSessionClosed(const char* sessionIdData,
    uint32_t sessionIdSize)
{
    TRACE_MARKER;
    string sessionId{ sessionIdData, sessionIdSize };
    auto session = getSessionWithID(sessionId);
    if (session)
        session.value()->sessionClosed();
}

void OpenCDMSystem::SendPlatformChallenge(const char* serviceId,
    uint32_t serviceIdSize,
    const char* challenge,
    uint32_t challengeSize)
{
    UNUSED_PARAM(serviceId);
    UNUSED_PARAM(serviceIdSize);
    UNUSED_PARAM(challenge);
    UNUSED_PARAM(challengeSize);
    TRACE_MARKER;
}

void OpenCDMSystem::EnableOutputProtection(uint32_t desiredProtectionMask)
{
    TRACE_MARKER;
    *m_outputProtectionMask = desiredProtectionMask;
    QueryOutputProtectionStatus();
}

void OpenCDMSystem::QueryOutputProtectionStatus()
{
    TRACE_MARKER;
    if (m_cdm11) {
        if (m_outputProtectionMask)
            m_cdm11->OnQueryOutputProtectionStatus(cdm::kQuerySucceeded, cdm::kLinkTypeHDMI, *m_outputProtectionMask);
        else
            m_cdm11->OnQueryOutputProtectionStatus(cdm::kQueryFailed, cdm::kLinkTypeHDMI, 0);
    }
}

void OpenCDMSystem::OnDeferredInitializationDone(cdm::StreamType streamType,
    cdm::Status decoderStatus)
{
    UNUSED_PARAM(streamType);
    UNUSED_PARAM(decoderStatus);
    TRACE_MARKER;
}

cdm::FileIO* OpenCDMSystem::CreateFileIO(cdm::FileIOClient* client)
{
    return new CDMWideVineFileIO(client);
}

void OpenCDMSystem::RequestStorageId(uint32_t version)
{
    GST_INFO("Request for storage version %u", version);
    if (version >= 0x80000000) {
        m_cdm11->OnStorageId(version, nullptr, 0);
        return;
    }

    if (m_cdm11)
      m_cdm11->OnStorageId(version, (const uint8_t*) "helloworld", 10);
}

void OpenCDMSystem::ReportMetrics(cdm::MetricName metric_name, uint64_t value)
{
  GST_DEBUG("Reporting metric %u with value %zu", metric_name, value);
}

OpenCDMError opencdm_construct_session(
    struct OpenCDMSystem* system, const LicenseType licenseType,
    const char initDataType[], const uint8_t initData[],
    const uint16_t initDataLength, const uint8_t CDMData[],
    const uint16_t CDMDataLength, OpenCDMSessionCallbacks* callbacks,
    void* userData, struct OpenCDMSession** session)
{
    TRACE_MARKER;
    g_autoptr(GMutexLocker) locker = g_mutex_locker_new(&s_mutex);
    UNUSED_PARAM(locker);

    *session = new OpenCDMSession(system, initDataType, initData, initDataLength,
        CDMData, CDMDataLength, licenseType, callbacks,
        userData);

    if (memcmp(&initData[12], wideVineCencSystemId, wideVineCencSystemIdSize) != 0) {
        GST_DEBUG("Invalid systemID, skipping internal CDM session creation");
        (*session)->setID("Foo");
        return ERROR_NONE;
    }

    uint32_t promiseId = WideVineState::singleton().generateNewPromise();
    cdm::SessionType sessionType = sessionTypeFromLicenseType(licenseType);
    cdm::InitDataType cdmInitDataType;

    registerSessionLoader(promiseId, *session);

    auto* cdm = (*session)->cdm();
    GST_INFO(
        "Requesting license with CDM instance %p. Init data type: %s, promise: "
        "%u",
        cdm, initDataType, promiseId);
    if (g_str_equal(initDataType, "cenc"))
        cdmInitDataType = cdm::InitDataType::kCenc;
    else if (g_str_equal(initDataType, "keyids"))
        cdmInitDataType = cdm::InitDataType::kKeyIds;
    else if (g_str_equal(initDataType, "webm"))
        cdmInitDataType = cdm::InitDataType::kWebM;
    else {
        GST_ERROR("Unsupported init data type");
        return ERROR_FAIL;
    }

    GST_MEMDUMP("license request data", initData, initDataLength);
    if (cdm)
        cdm->CreateSessionAndGenerateRequest(
            promiseId, sessionType, cdmInitDataType, initData, initDataLength);
    return ERROR_NONE;
}
