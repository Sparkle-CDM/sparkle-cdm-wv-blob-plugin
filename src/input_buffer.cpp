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

#include <gst/base/gstbytereader.h>

#define GST_CAT_DEFAULT sparkle_debug_category

InputBufferHolder::InputBufferHolder(GstCaps* caps, GstBuffer* keyID, GstBuffer* ivBuffer,
    GstBuffer* buffer, unsigned subSampleCount,
    GstBuffer* subSamplesBuffer, unsigned cryptByteBlock, unsigned skipByteBlock)
{
    m_subSamples = nullptr;
    m_keyID = gst_buffer_ref(keyID);

    m_keyIDMapped = gst_buffer_map(m_keyID, &m_keyIDMap, GST_MAP_READ);
    if (!m_keyIDMapped) {
        GST_ERROR("keyID buffer can't be mapped");
        return;
    }

    m_iv = gst_buffer_ref(ivBuffer);
    m_ivMapped = gst_buffer_map(m_iv, &m_ivMap, GST_MAP_READ);
    if (!m_ivMapped) {
        GST_ERROR("IV buffer can't be mapped");
        return;
    }

    GstProtectionMeta* protectionMeta = reinterpret_cast<GstProtectionMeta*>(
        gst_buffer_get_protection_meta(buffer));
    gint headerSize = 0;
    gst_structure_get_int(protectionMeta->info, "codec-data-size", &headerSize);
    if (headerSize) {
        GST_TRACE("Header size: %d", headerSize);
        m_buffer = gst_buffer_make_writable(buffer);
        gst_buffer_remove_meta(m_buffer,
            reinterpret_cast<GstMeta*>(protectionMeta));
    } else
        m_buffer = gst_buffer_ref(buffer);

    m_bufferMapped = gst_buffer_map(m_buffer, &m_bufferMap, GST_MAP_READ);
    if (!m_bufferMapped) {
        GST_ERROR("Encrypted buffer can't be mapped");
        return;
    }

    GST_TRACE("Parsing %u sub-samples", subSampleCount);
    if (subSampleCount) {
        if (!subSamplesBuffer) {
            GST_ERROR("No sub-samples buffer");
            return;
        }

        m_subSamplesBuffer = gst_buffer_ref(subSamplesBuffer);
        m_subSamplesBufferMapped = gst_buffer_map(
            m_subSamplesBuffer, &m_subSamplesBufferMap, GST_MAP_READ);
        if (!m_subSamplesBufferMapped) {
            GST_ERROR("Sub-samples buffer can't be mapped");
            return;
        }

        GstByteReader* reader = gst_byte_reader_new(m_subSamplesBufferMap.data,
            m_subSamplesBufferMap.size);
        unsigned position = 0;
        unsigned sampleIndex = 0;
        m_subSamples = g_new0(cdm::SubsampleEntry, subSampleCount);
        while (position < m_bufferMap.size) {
            guint16 nBytesClear = 0;
            guint32 nBytesEncrypted = 0;

            if (sampleIndex < subSampleCount) {
                if (!gst_byte_reader_get_uint16_be(reader, &nBytesClear) || !gst_byte_reader_get_uint32_be(reader, &nBytesEncrypted)) {
                    gst_byte_reader_free(reader);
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
            GST_TRACE("Sample %u: %" G_GUINT16_FORMAT
                      " clear bytes, %" G_GUINT32_FORMAT " encrypted bytes",
                sampleIndex, nBytesClear, nBytesEncrypted);
            m_subSamples[sampleIndex].clear_bytes = nBytesClear;
            m_subSamples[sampleIndex].cipher_bytes = nBytesEncrypted;
            position += nBytesClear + nBytesEncrypted;
            sampleIndex++;
        }
        gst_byte_reader_free(reader);
        m_inputBuffer2.encryption_scheme = cdm::EncryptionScheme::kCenc;
    } else {
        m_inputBuffer2.encryption_scheme = cdm::EncryptionScheme::kCbcs;
        m_inputBuffer2.pattern.crypt_byte_block = cryptByteBlock;
        m_inputBuffer2.pattern.skip_byte_block = skipByteBlock;
    }

    m_inputBuffer2.data = m_bufferMap.data;
    m_inputBuffer2.data_size = m_bufferMap.size;
    m_inputBuffer2.key_id = m_keyIDMap.data;
    m_inputBuffer2.key_id_size = m_keyIDMap.size;
    m_inputBuffer2.iv = m_ivMap.data;
    m_inputBuffer2.iv_size = m_ivMap.size;
    m_inputBuffer2.subsamples = m_subSamples;
    m_inputBuffer2.num_subsamples = subSampleCount;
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
