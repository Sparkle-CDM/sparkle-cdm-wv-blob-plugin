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

#include "host.h"
#include <gmodule.h>

#include "buffer.h"
#include "fileio.h"
#include "session.h"

#include <gst/base/gstbytereader.h>
#include <gst/base/gstbytewriter.h>
#include <gst/video/video.h>

#if GST_CHECK_VERSION(1, 28, 0)
#include <gst/allocators/gstudmabufallocator.h>
#endif

GST_DEBUG_CATEGORY(sparkle_debug_category);
#define GST_CAT_DEFAULT sparkle_debug_category

using namespace std;

namespace {
static void* GetCdmHost(int hostInterfaceVersion, void* userData)
{
    if (!userData)
        return nullptr;

    auto* system = static_cast<WVCDMSystem*>(userData);
    return system->selectHost(hostInterfaceVersion);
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

    g_mutex_init(&s_mutex);

    g_autofree gchar* path;
    const gchar* custom_path = g_getenv("WIDEVINE_CDM_BLOB");
    if (custom_path)
        path = g_strdup(custom_path);
    else
        path = g_build_filename(g_get_user_cache_dir(), "widevine", "libwidevinecdm." G_MODULE_SUFFIX, nullptr);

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
        g_clear_error(&error);
    } else {
        GST_TRACE("CDM blob loaded");
    }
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

optional<WVCDMSession*> WVCDMSystem::getSessionWithID(string sessionId)
{
    for (auto& item : m_sessions) {
        if (item->getId() == sessionId)
            return item;
    }
    return nullopt;
}

void WVCDMSystem::registerSession(WVCDMSession* session, string&& id)
{
    TRACE_MARKER;
    session->setID(std::move(id));
    m_sessions.push_back(session);
}

void WVCDMSystem::registerSessionLoader(uint32_t promiseId, WVCDMSession* session)
{
    m_sessionLoaderMapping.push_back(SessionLoaderMapping{ promiseId, session });
}

WVCDMSession* WVCDMSystem::getSessionForPromiseID(uint32_t promiseId)
{
    optional<SessionLoaderMapping> sessionItem;
    size_t position = 0;
    for (auto& item : m_sessionLoaderMapping) {
        if (item.promiseId == promiseId) {
            sessionItem = item;
            break;
        }
        ++position;
    }
    WVCDMSession* session = nullptr;
    if (sessionItem) {
        session = sessionItem->session;
        m_sessionLoaderMapping.erase(m_sessionLoaderMapping.begin() + position);
    }

    return session;
}

WVCDMSystem::WVCDMSystem()
{
    GST_INFO("Initialized Widevine CDM: %p", this);
}

WVCDMSystem::~WVCDMSystem()
{
    auto destroyCDM = [](auto cdm) {
        GST_INFO("Destroying CDM %p", cdm);
        cdm->Destroy();
    };
    // clang-format off
    switchOnCDM(m_cdm, [] {}, [&](auto cdm10) {
      destroyCDM(cdm10);
    }, [&](auto cdm11) {
      destroyCDM(cdm11);
    });
    // clang-format on
    WideVineState::singleton().clearCDM();
}

void* WVCDMSystem::selectHost(int hostInterfaceVersion)
{
    switch (hostInterfaceVersion) {
    case cdm::Host_10::kVersion: {
        GST_INFO("Using CDM host version 10");
        auto host10 = new WVHost(this);
        m_host = host10;
        return static_cast<cdm::Host_10*>(host10);
    }
    case cdm::Host_11::kVersion: {
        GST_INFO("Using CDM host version 11");
        auto host11 = new WVHost(this);
        m_host = host11;
        return static_cast<cdm::Host_11*>(host11);
    }
    default:
        GST_WARNING("GetCdmHost unsupported host version: %d",
            hostInterfaceVersion);
        return nullptr;
    }
    return nullptr;
}

void WVCDMSystem::processTimer(void* context)
{
    g_autoptr(GMutexLocker) locker = g_mutex_locker_new(&s_mutex);
    UNUSED_PARAM(locker);

    auto processTimerCallback = [&](auto cdm) {
        GST_TRACE("Processing timer on CDM %p", cdm);
        if (cdm)
            cdm->TimerExpired(context);
    };

    // clang-format off
    switchOnCDM(m_cdm, [] {}, [&](auto cdm10) {
      processTimerCallback(cdm10);
    }, [&](auto cdm11) {
      processTimerCallback(cdm11);
    });
    // clang-format on
}

OpenCDMBool WVCDMSystem::supportsServerCertificate()
{
    return OPENCDM_BOOL_TRUE;
}

OpenCDMError opencdm_is_type_supported(const char keySystem[],
    const char mimeType[])
{
    if (g_strcmp0(keySystem, "com.widevine.alpha") != 0)
        return ERROR_KEYSYSTEM_NOT_SUPPORTED;

    if (!mimeType)
        return ERROR_NONE;

    gchar* codecs = nullptr;
    gchar* codecs_idx = g_strrstr(mimeType, "codecs=\"");
    if (codecs_idx) {
        codecs = codecs_idx + 8;
    } else {
        codecs_idx = g_strrstr(mimeType, "codecs=");
        if (codecs_idx)
            codecs = codecs_idx + 7;
    }

    if (!codecs)
        return ERROR_NONE;

    GST_DEBUG("Checking codecs string %s", codecs);

    static std::array<const char*, 10> allowed_codecs{ "avc1", "vp8", "vp08", "vp9", "vp09", "mp4a", "opus", "av01", "ec-3", "ac3" };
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

OpenCDMError sprkl_cdm_set_decrypted_format(SparkleCDMSystem*, const GstCaps* caps, GstCaps** result)
{
    GstStructure* structure = gst_structure_copy(gst_caps_get_structure(caps, 0));
    const gchar* mediaType = gst_structure_get_string(structure, "original-media-type");
    if (!mediaType) {
        gst_structure_free(structure);
        return ERROR_FAIL;
    }

    if (!g_str_has_prefix(mediaType, "video/")) {
        gst_structure_free(structure);
        return ERROR_FAIL;
    }

    if (!result) {
        GST_ERROR("Invalid GstCaps output pointer");
        gst_structure_free(structure);
        return ERROR_FAIL;
    }

    gst_structure_set_name(structure, "video/x-raw");

    GstCapsFeatures* features = nullptr;
#if 0 // GST_CHECK_VERSION(1, 28, 0)
    if (GstAllocator* allocator = gst_udmabuf_allocator_get()) {
        uint64_t modifier;
        if (uint32_t drmFormat = gst_video_dma_drm_format_from_gst_format(GST_VIDEO_FORMAT_I420, &modifier)) {
            g_autofree gchar* formatString = gst_video_dma_drm_fourcc_to_string(drmFormat, modifier);
            gst_structure_set(structure, "format", G_TYPE_STRING, "DMA_DRM", "drm-format", G_TYPE_STRING, formatString, nullptr);
            features = gst_caps_features_from_string("memory:DMABuf");
        }
        gst_clear_object(&allocator);
    }
#endif

    if (!features)
        gst_structure_set(structure, "format", G_TYPE_STRING, "I420", nullptr);

    // Remove codec-specific fields.
    gst_structure_remove_fields(structure, "profile", "bit-depth-luma", "bit-depth-chroma", "chroma-format", "chroma-site", nullptr);
    gst_structure_remove_fields(structure, "base-profile", "codec_data", "stream-format", "alignment", "level", nullptr);

    *result = gst_caps_new_full(structure, nullptr);
    return ERROR_NONE;
}

SparkleCDMSystem* sprkl_cdm_create_system(const char keySystem[])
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

    bool allowDistinctiveIdentifier = true;
    bool allowPersistentState = true;
    bool useHardwareSecureCodecs = false;

    auto system = new WVCDMSystem;
    auto* cdm11 = static_cast<cdm::ContentDecryptionModule_11*>(
        createCdmFunc(11, "com.widevine.alpha", 18, GetCdmHost, system));
    if (cdm11) {
        GST_INFO("cdm11: %p", cdm11);
        system->setCDM(cdm11);
        cdm11->Initialize(allowDistinctiveIdentifier, allowPersistentState,
            useHardwareSecureCodecs);
    } else {
        auto* cdm10 = static_cast<cdm::ContentDecryptionModule_10*>(
            createCdmFunc(10, "com.widevine.alpha", 18, GetCdmHost, system));
        if (!cdm10) {
            GST_ERROR("Widevine blob doesn't implement ContentDecryptionModule_10");
            return nullptr;
        }
        GST_INFO("cdm10: %p", cdm10);
        system->setCDM(cdm10);
        cdm10->Initialize(allowDistinctiveIdentifier, allowPersistentState,
            useHardwareSecureCodecs);
    }
    return static_cast<SparkleCDMSystem*>(system);
}

OpenCDMError sprkl_cdm_destruct_system(SparkleCDMSystem* system)
{
    TRACE_MARKER;
    if (!system)
        return ERROR_NONE;

    delete static_cast<WVCDMSystem*>(system);
    return ERROR_NONE;
}

OpenCDMError WVCDMSystem::setServerCertificate(std::span<const uint8_t> certificate)
{
    TRACE_MARKER;
    g_autoptr(GMutexLocker) locker = g_mutex_locker_new(&s_mutex);
    UNUSED_PARAM(locker);

    uint32_t promiseId = WideVineState::singleton().generateNewPromise();

    auto setCertificate = [&](auto cdm) {
        cdm->SetServerCertificate(promiseId, certificate.data(), certificate.size_bytes());
    };

    // clang-format off
    switchOnCDM(m_cdm, [] {}, [&](auto cdm10) {
      setCertificate(cdm10);
    }, [&](auto cdm11) {
      setCertificate(cdm11);
    });
    // clang-format on

    return ERROR_NONE;
}

static GstBuffer* findFirstWidevinePSSHBox(std::span<const uint8_t> initData)
{
    GstByteReader reader;

    gst_byte_reader_init(&reader, initData.data(), initData.size());

    static const uint8_t pssh_box_type[] = { 0x70, 0x73, 0x73, 0x68 };
    while (gst_byte_reader_get_remaining(&reader)) {
        gint32 size;
        if (!gst_byte_reader_get_int32_be(&reader, &size)) {
            GST_WARNING("Unable to get MP4 box size");
            break;
        }

        const uint8_t* box_type;
        if (!gst_byte_reader_get_data(&reader, 4, &box_type)) {
            GST_WARNING("Unable to get MP4 box type");
            break;
        }

        if (memcmp(box_type, pssh_box_type, 4) != 0) {
            GST_WARNING("Detected non-PSSH box");
            break;
        }

        uint8_t version;
        if (!gst_byte_reader_peek_uint8(&reader, &version)) {
            GST_WARNING("Unable to get version");
            break;
        }

        g_autofree uint8_t* version_and_flags = nullptr;
        if (!gst_byte_reader_dup_data(&reader, 4, &version_and_flags)) {
            GST_WARNING("Unable to get version and flags");
            break;
        }

        g_autofree uint8_t* sys_id = nullptr;
        if (!gst_byte_reader_dup_data(&reader, 16, &sys_id)) {
            GST_WARNING("Unable to get system ID");
            break;
        }

        gint32 pssh_data_size;
        if (!gst_byte_reader_get_int32_be(&reader, &pssh_data_size)) {
            GST_WARNING("Unable to get PSSH data size");
            break;
        }

        g_autofree uint8_t* pssh_data = nullptr;
        if (pssh_data_size) {
            if (!gst_byte_reader_dup_data(&reader, pssh_data_size, &pssh_data)) {
                GST_WARNING("Unable to get PSSH data");
                break;
            }
        }

        gint32 kid_count = 0;
        g_autofree uint8_t* kids = nullptr;
        if (version == 1) {
            if (!gst_byte_reader_get_int32_be(&reader, &kid_count)) {
                GST_WARNING("Unable to get keyid count");
                break;
            }

            if (kid_count) {
                if (!gst_byte_reader_dup_data(&reader, 16 * kid_count, &kids)) {
                    GST_WARNING("Unable to get keyids");
                    break;
                }
            }
        }

        if (!memcmp(sys_id, wideVineCencSystemId, wideVineCencSystemIdSize)) {
            GstByteWriter* writer = gst_byte_writer_new();
            gint32 box_size = 4 + 4 + 4 + 16 + 4 + pssh_data_size;
            if (version == 1)
                box_size += 4 + (16 * kid_count);
            gst_byte_writer_put_int32_be(writer, box_size);
            gst_byte_writer_put_data(writer, pssh_box_type, 4);
            gst_byte_writer_put_data(writer, version_and_flags, 4);
            gst_byte_writer_put_data(writer, sys_id, 16);
            gst_byte_writer_put_int32_be(writer, pssh_data_size);
            if (pssh_data_size)
                gst_byte_writer_put_data(writer, pssh_data, pssh_data_size);
            if (version == 1) {
                gst_byte_writer_put_int32_be(writer, kid_count);
                if (kid_count)
                    gst_byte_writer_put_data(writer, kids, 16 * kid_count);
            }
            return gst_byte_writer_free_and_get_buffer(writer);
        }
    }

    return nullptr;
}

OpenCDMError WVCDMSystem::constructSession(const LicenseType licenseType,
    const char initDataType[], std::span<const uint8_t> initData,
    std::span<const uint8_t> CDMData, OpenCDMSessionCallbacks* callbacks, void* userData,
    SparkleCDMSession** sprklSession)
{
    TRACE_MARKER;
    g_autoptr(GMutexLocker) locker = g_mutex_locker_new(&s_mutex);
    UNUSED_PARAM(locker);

    auto initDataBuffer = findFirstWidevinePSSHBox(initData);
    if (!initDataBuffer) {
        GST_WARNING("Unable to find Widevine PSSH box in init data");
        return ERROR_FAIL;
    }

    auto session = new WVCDMSession(initDataType, licenseType,
        CDMData, callbacks,
        userData);

    uint32_t promiseId = WideVineState::singleton().generateNewPromise();
    cdm::SessionType sessionType = sessionTypeFromLicenseType(licenseType);
    cdm::InitDataType cdmInitDataType;

    registerSessionLoader(promiseId, session);

    if (g_str_equal(initDataType, "cenc"))
        cdmInitDataType = cdm::InitDataType::kCenc;
    else if (g_str_equal(initDataType, "keyids"))
        cdmInitDataType = cdm::InitDataType::kKeyIds;
    else if (g_str_equal(initDataType, "webm"))
        cdmInitDataType = cdm::InitDataType::kWebM;
    else {
        GST_ERROR("Unsupported init data type");
        gst_buffer_unref(initDataBuffer);
        return ERROR_FAIL;
    }

    GstMapInfo mapInfo = GST_MAP_INFO_INIT;
    gst_buffer_map(initDataBuffer, &mapInfo, GST_MAP_READ);

    GST_MEMDUMP("license request data", mapInfo.data, mapInfo.size);

    auto requestLicenseCallback = [&](auto cdm) {
        GST_INFO(
            "Requesting license with CDM instance %p. Init data type: %s, promise: "
            "%u",
            cdm, initDataType, promiseId);
        cdm->CreateSessionAndGenerateRequest(promiseId, sessionType, cdmInitDataType, mapInfo.data, mapInfo.size);
    };

    session->setCDM(m_cdm);

    // clang-format off
    switchOnCDM(m_cdm, [] {}, [&](auto cdm10) {
      requestLicenseCallback(cdm10);
    }, [&](auto cdm11) {
      requestLicenseCallback(cdm11);
    });
    // clang-format on

    gst_buffer_unmap(initDataBuffer, &mapInfo);
    gst_buffer_unref(initDataBuffer);

    *sprklSession = static_cast<SparkleCDMSession*>(session);
    return ERROR_NONE;
}

void WVCDMSystem::onQueryOutputProtectionStatus(cdm::QueryResult result,
    uint32_t link_mask,
    uint32_t output_protection_mask)
{
    auto callback = [&](auto cdm) {
        GST_DEBUG("result: %d, link_mask: %u output_protection_mask: %u", result, link_mask, output_protection_mask);
        cdm->OnQueryOutputProtectionStatus(result, link_mask, output_protection_mask);
    };

    // clang-format off
    switchOnCDM(m_cdm, [] {}, [&](auto cdm10) {
      callback(cdm10);
    }, [&](auto cdm11) {
      callback(cdm11);
    });
    // clang-format on
}

void WVCDMSystem::onStorageId(uint32_t version,
    const uint8_t* storage_id,
    uint32_t storage_id_size)
{
    auto callback = [&](auto cdm) {
        cdm->OnStorageId(version, storage_id, storage_id_size);
    };

    // clang-format off
    switchOnCDMUnlocked(m_cdm, [] {}, [&](auto cdm10) {
      callback(cdm10);
    }, [&](auto cdm11) {
      callback(cdm11);
    });
    // clang-format on
}

void WVCDMSystem::onPlatformChallenge()
{
    auto callback = [&](auto cdm) {
        cdm->OnPlatformChallengeResponse({});
    };

    // clang-format off
    switchOnCDM(m_cdm, [] {}, [&](auto cdm10) {
      callback(cdm10);
    }, [&](auto cdm11) {
      callback(cdm11);
    });
    // clang-format on
}
