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

#include "input_buffer.h"

#include <atomic>
#include <gst/base/gstbytereader.h>
#include <gst/pbutils/codec-utils.h>

#define GST_CAT_DEFAULT sparkle_debug_category

#define ADTS_HEADERS_LENGTH 7UL

static bool hasADTSHeader(GstBuffer* buffer)
{
    GstMapInfo mapInfo = GST_MAP_INFO_INIT;
    gst_buffer_map(buffer, &mapInfo, GST_MAP_READ);

    const uint8_t* data = mapInfo.data;
    bool result = mapInfo.size > ADTS_HEADERS_LENGTH && data[0] == 0xff && data[1] == 0xf1 && data[6] == 0xfc;
    gst_buffer_unmap(buffer, &mapInfo);
    return result;
}

GstBuffer* InputBufferHolder::prependADTSHeaders(GstBuffer* inputBuffer, GstCaps* caps)
{
    GstBuffer* result = gst_buffer_copy(inputBuffer);

    if (hasADTSHeader(inputBuffer)) {
        GST_DEBUG_ID(id(), "ADTS header found. Not adding a new one");
        return result;
    }

    GstMemory* mem;
    guint8* adts_headers;
    gsize buf_size;
    gsize frame_size;
    int channels, rate;
    const GstStructure* structure = gst_caps_get_structure(caps, 0);
    guint8 channelConfiguration;
    const char* profileString;
    gst_structure_get(structure, "channels", G_TYPE_INT, &channels,
        "profile", G_TYPE_STRING, &profileString,
        "rate", G_TYPE_INT, &rate, nullptr);

    if (channels >= 1 && channels <= 6)
        channelConfiguration = (guint8)channels;
    else if (channels == 8)
        channelConfiguration = (guint8)7U;
    else
        channelConfiguration = G_MAXUINT8;

    int8_t profile = 0;
    if (!strcmp(profileString, "main")) {
        profile = 1;
    } else if (!strcmp(profileString, "lc")) {
        profile = 2;
    } else if (!strcmp(profileString, "ssr")) {
        profile = 3;
    } else if (!strcmp(profileString, "ltp")) {
        profile = 4;
    } else {
        GST_WARNING_ID(id(), "Unsupported AAC profile: %s", profileString);
        return nullptr;
    }

    int8_t frequencyIndex = gst_codec_utils_aac_get_index_from_sample_rate(rate);

    buf_size = gst_buffer_get_size(result);
    frame_size = buf_size + ADTS_HEADERS_LENGTH;

    adts_headers = (guint8*)g_malloc0(ADTS_HEADERS_LENGTH);
    adts_headers[0] = 0xFFU;
    adts_headers[1] = 0xF1U;
    adts_headers[2] = ((profile - 1) << 6) + (frequencyIndex << 2) + (channelConfiguration >> 2);
    adts_headers[3] = ((channelConfiguration & 0x3U) << 6) + (guint8)(frame_size >> 11);
    adts_headers[4] = (guint8)((frame_size & 0x7ff) >> 3);
    adts_headers[5] = (guint8)(((frame_size & 7) << 5) + 0x1FU);
    adts_headers[6] = 0xFCU;

    mem = gst_memory_new_wrapped(static_cast<GstMemoryFlags>(0), adts_headers, ADTS_HEADERS_LENGTH, 0,
        ADTS_HEADERS_LENGTH, adts_headers, g_free);
    gst_buffer_prepend_memory(result, mem);
    m_adtsHeaderAdded = true;
    return result;
}

void InputBufferHolder::removeADTSHeader(GstBuffer* buffer)
{
    if (!hasADTSHeader(buffer)) {
        GST_DEBUG("ADTS header not found");
        return;
    }

    gst_buffer_resize(buffer, ADTS_HEADERS_LENGTH, -1);
    GST_TRACE("ADTS header removed from buffer %p", buffer);
}

InputBufferHolder::InputBufferHolder(GstCaps* caps, GstBuffer* keyID, GstBuffer* ivBuffer,
    GstBuffer* buffer, unsigned subSampleCount,
    GstBuffer* subSamplesBuffer)
{
    GstStructure* structure = nullptr;
    const gchar* mediaType = nullptr;
    m_isAAC = false;

    auto encryptionScheme = cdm::EncryptionScheme::kCenc;

    if (caps && !gst_caps_is_empty(caps)) {
        structure = gst_caps_get_structure(caps, 0);
        mediaType = gst_structure_get_string(structure, "original-media-type");

        const gchar* cipher_mode = gst_structure_get_string(structure, "cipher-mode");
        if (!g_strcmp0(cipher_mode, "cbcs")) {
            encryptionScheme = cdm::EncryptionScheme::kCbcs;
        }
    }

    static std::atomic<uint64_t> s_id;
    static std::atomic<uint64_t> s_audioId;
    static std::atomic<uint64_t> s_videoId;

    std::ostringstream sstream;
    if (mediaType) {
        auto tokens = g_strsplit(mediaType, "/", 2);
        uint64_t id;
        if (g_str_equal(tokens[0], "audio"))
            id = s_audioId.fetch_add(1);
        else
            id = s_videoId.fetch_add(1);

        sstream << tokens[0] << "-inputbuf-" << id;
        g_strfreev(tokens);
    } else {
        sstream << "inputbuf-" << s_id.fetch_add(1);
    }

    m_id = sstream.str();

    GST_TRACE_ID(id(), "Input caps: %" GST_PTR_FORMAT, caps);
    GST_TRACE_ID(id(), "Encrypted buffer: %" GST_PTR_FORMAT, buffer);

    GstBuffer* inputBuffer = buffer;
    g_autoptr(GstBuffer) transformedBuffer = nullptr;

    if (!g_strcmp0(mediaType, "audio/mpeg")) {
        int mpegVersion = 0;
        if (gst_structure_get_int(structure, "mpegversion", &mpegVersion) && mpegVersion == 4) {
            m_isAAC = true;
            transformedBuffer = prependADTSHeaders(buffer, caps);
            inputBuffer = reinterpret_cast<GstBuffer*>(g_steal_pointer(&transformedBuffer));
        }
    }

    m_subSamples = nullptr;
    m_keyID = gst_buffer_ref(keyID);

    m_keyIDMapped = gst_buffer_map(m_keyID, &m_keyIDMap, GST_MAP_READ);
    if (!m_keyIDMapped) {
        GST_ERROR_ID(id(), "keyID buffer can't be mapped");
        return;
    }

    m_iv = gst_buffer_ref(ivBuffer);
    m_ivMapped = gst_buffer_map(m_iv, &m_ivMap, GST_MAP_READ);
    if (!m_ivMapped) {
        GST_ERROR_ID(id(), "IV buffer can't be mapped");
        return;
    }

    GstProtectionMeta* protectionMeta = reinterpret_cast<GstProtectionMeta*>(
        gst_buffer_get_protection_meta(buffer));
    GST_TRACE_ID(id(), "Protection meta: %" GST_PTR_FORMAT, protectionMeta->info);
    gint headerSize = 0;
    gst_structure_get_int(protectionMeta->info, "codec-data-size", &headerSize);
    if (headerSize) {
        GST_TRACE_ID(id(), "Header size: %d", headerSize);
        m_buffer = gst_buffer_ref(inputBuffer);
    } else
        m_buffer = m_isAAC ? inputBuffer : gst_buffer_ref(inputBuffer);

    unsigned cryptByteBlock = 0;
    unsigned skipByteBlock = 0;
    if (encryptionScheme == cdm::EncryptionScheme::kCbcs) {
        gst_structure_get_uint(protectionMeta->info, "crypt_byte_block", &cryptByteBlock);
        gst_structure_get_uint(protectionMeta->info, "skip_byte_block", &skipByteBlock);
    }

    m_bufferMapped = gst_buffer_map(m_buffer, &m_bufferMap, GST_MAP_READ);
    if (!m_bufferMapped) {
        GST_ERROR_ID(id(), "Encrypted buffer can't be mapped");
        return;
    }

    GST_TRACE_ID(id(), "Parsing %u sub-samples", subSampleCount);
    m_inputBuffer2.num_subsamples = subSampleCount;
    if (subSampleCount) {
        if (!subSamplesBuffer) {
            GST_ERROR_ID(id(), "No sub-samples buffer");
            return;
        }

        m_subSamplesBuffer = gst_buffer_ref(subSamplesBuffer);
        m_subSamplesBufferMapped = gst_buffer_map(
            m_subSamplesBuffer, &m_subSamplesBufferMap, GST_MAP_READ);
        if (!m_subSamplesBufferMapped) {
            GST_ERROR_ID(id(), "Sub-samples buffer can't be mapped");
            return;
        }

        GstByteReader reader;
        gst_byte_reader_init(&reader, m_subSamplesBufferMap.data,
            m_subSamplesBufferMap.size);
        unsigned position = 0;
        unsigned sampleIndex = 0;
        m_subSamples = g_new0(cdm::SubsampleEntry, subSampleCount);
        while (position < m_bufferMap.size) {
            guint16 nBytesClear = 0;
            guint32 nBytesEncrypted = 0;

            if (sampleIndex < subSampleCount) {
                if (!gst_byte_reader_get_uint16_be(&reader, &nBytesClear) || !gst_byte_reader_get_uint32_be(&reader, &nBytesEncrypted)) {
                    GST_ERROR_ID(id(), "Invalid sub-sample detected, aborting decryption");
                    return;
                }

            } else {
                nBytesClear = 0;
                nBytesEncrypted = m_bufferMap.size - position;
            }

            if (sampleIndex == 0)
                nBytesClear += headerSize;

            if (sampleIndex > subSampleCount - 1)
                break;
            GST_TRACE_ID(id(), "Sample %u: %" G_GUINT16_FORMAT " clear bytes, %" G_GUINT32_FORMAT " encrypted bytes",
                sampleIndex, nBytesClear, nBytesEncrypted);
            m_subSamples[sampleIndex].clear_bytes = nBytesClear;
            m_subSamples[sampleIndex].cipher_bytes = nBytesEncrypted;
            position += nBytesClear + nBytesEncrypted;
            sampleIndex++;
        }
        m_inputBuffer2.num_subsamples = subSampleCount;
    } else if (m_isAAC) {
        m_subSamples = g_new0(cdm::SubsampleEntry, 1);
        m_subSamples[0].clear_bytes = ADTS_HEADERS_LENGTH;
        m_subSamples[0].cipher_bytes = m_bufferMap.size - ADTS_HEADERS_LENGTH;
        GST_TRACE_ID(id(), "AAC sample: %" G_GUINT32_FORMAT " clear bytes, %" G_GUINT32_FORMAT " encrypted bytes",
                     m_subSamples[0].clear_bytes, m_subSamples[0].cipher_bytes);
        m_inputBuffer2.num_subsamples = 1;
    }

    m_inputBuffer2.encryption_scheme = encryptionScheme;
    if (encryptionScheme == cdm::EncryptionScheme::kCbcs) {
        m_inputBuffer2.pattern.crypt_byte_block = 0;
        m_inputBuffer2.pattern.skip_byte_block = 0;
        gst_structure_get_uint(protectionMeta->info, "crypt_byte_block", &m_inputBuffer2.pattern.crypt_byte_block);
        gst_structure_get_uint(protectionMeta->info, "skip_byte_block", &m_inputBuffer2.pattern.skip_byte_block);
        GST_TRACE_ID(id(), "CBCS input buffer, crypt_byte_block: %u, skip_byte_block: %u", m_inputBuffer2.pattern.crypt_byte_block, m_inputBuffer2.pattern.skip_byte_block);
    }

    m_isValid = true;
    m_inputBuffer2.data = m_bufferMap.data;
    m_inputBuffer2.data_size = m_bufferMap.size;
    m_inputBuffer2.key_id = m_keyIDMap.data;
    m_inputBuffer2.key_id_size = m_keyIDMap.size;
    m_inputBuffer2.iv = m_ivMap.data;
    m_inputBuffer2.iv_size = m_ivMap.size;
    m_inputBuffer2.subsamples = m_subSamples;
    m_inputBuffer2.timestamp = GST_TIME_AS_USECONDS(GST_BUFFER_PTS(buffer));
}

InputBufferHolder::~InputBufferHolder()
{
    if (m_subSamples) {
        g_free(m_subSamples);
        m_subSamples = nullptr;
    }

    if (m_bufferMapped)
        gst_buffer_unmap(m_buffer, &m_bufferMap);

    if (m_ivMapped)
        gst_buffer_unmap(m_iv, &m_ivMap);

    if (m_keyIDMapped)
        gst_buffer_unmap(m_keyID, &m_keyIDMap);

    if (m_subSamplesBufferMapped)
        gst_buffer_unmap(m_subSamplesBuffer, &m_subSamplesBufferMap);

    if (m_buffer)
        gst_buffer_unref(m_buffer);

    if (m_iv)
        gst_buffer_unref(m_iv);

    if (m_subSamplesBuffer)
        gst_buffer_unref(m_subSamplesBuffer);

    if (m_keyID)
        gst_buffer_unref(m_keyID);
}
