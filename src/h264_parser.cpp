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

#include "h264_parser.h"

#include <gst/base/gstbytewriter.h>

#include "common.h"

#define GST_CAT_DEFAULT sparkle_debug_category

H264Parser::H264Parser() { m_nalParser = gst_h264_nal_parser_new(); }

H264Parser::~H264Parser()
{
    if (m_nalParser) {
        gst_h264_nal_parser_free(m_nalParser);
        m_nalParser = nullptr;
    }
}

GstBuffer* H264Parser::convertCodecDataToAnnexB(GstBuffer* codecData)
{
    GstMapInfo mapInfo = GST_MAP_INFO_INIT;
    gst_buffer_map(codecData, &mapInfo, GST_MAP_READ);

    gsize size = mapInfo.size;
    guint8* data = mapInfo.data;
    guint i;
    unsigned off;
    GstH264NalUnit nalu;
    GstH264ParserResult result;
    GstByteWriter* writer = gst_byte_writer_new();

    if (!gst_byte_writer_put_data(writer, s_annexBDelimiter, 4)) {
        gst_byte_writer_free(writer);
        return gst_buffer_ref(codecData);
    }

    int nalLenSize = (data[4] & 3) + 1;
    GST_TRACE("NAL length size: %d", nalLenSize);

    bool error = false;
    m_numSPS = data[5] & 0x1f;
    off = 6;
    GST_TRACE("Parsing %u SPS units", m_numSPS);
    for (i = 0; i < m_numSPS; i++) {
        result = gst_h264_parser_identify_nalu_avc(m_nalParser, data, off, size, 2,
            &nalu);
        if (result != GST_H264_PARSER_OK) {
            error = true;
            break;
        }

        gst_h264_parser_parse_nal(m_nalParser, &nalu);
        if (!gst_byte_writer_put_data(writer, data + nalu.offset, nalu.size)) {
            error = true;
            break;
        }
        off = nalu.offset + nalu.size;
    }

    if (!error) {
        m_numPPS = data[off];
        off++;
        GST_TRACE("Parsing %u PPS units", m_numPPS);
        for (i = 0; i < m_numPPS; i++) {
            result = gst_h264_parser_identify_nalu_avc(m_nalParser, data, off, size,
                2, &nalu);
            if (result != GST_H264_PARSER_OK) {
                error = true;
                break;
            }

            gst_h264_parser_parse_nal(m_nalParser, &nalu);
            if (!gst_byte_writer_put_data(writer, s_annexBDelimiter, 4)) {
                error = true;
                break;
            }
            if (!gst_byte_writer_put_data(writer, data + nalu.offset, nalu.size)) {
                error = true;
                break;
            }
            off = nalu.offset + nalu.size;
        }
    }

    gst_buffer_unmap(codecData, &mapInfo);

    if (error) {
        gst_byte_writer_free(writer);
        return gst_buffer_ref(codecData);
    } else
        return gst_byte_writer_free_and_get_buffer(writer);
}

GstBuffer* H264Parser::convertToAnnexB(GstBuffer* buffer, GstCaps* caps)
{
    const GstStructure* structure = gst_caps_get_structure(caps, 0);
    const gchar* streamFormat = gst_structure_get_string(structure, "stream-format");
    if (!streamFormat || g_strcmp0(streamFormat, "avc") != 0)
        return gst_buffer_ref(buffer);

    bool error = false;
    GstByteWriter* writer = gst_byte_writer_new();
    GstBuffer* codecData;
    gsize headerSize = 0;
    guint8 nalLengthSize = 4;
    if (gst_structure_get(structure, "codec_data", GST_TYPE_BUFFER, &codecData,
            nullptr)) {
        GstBuffer* extraData = convertCodecDataToAnnexB(codecData);
        headerSize = gst_buffer_get_size(extraData);
        if (!gst_byte_writer_put_buffer(writer, extraData, 0, headerSize))
            error = true;

        gst_buffer_unref(extraData);
    }

    if (error) {
        gst_byte_writer_free(writer);
        return gst_buffer_ref(buffer);
    }

    GstMapInfo mapInfo = GST_MAP_INFO_INIT;
    if (!gst_buffer_map(buffer, &mapInfo, GST_MAP_READ)) {
        gst_byte_writer_free(writer);
        return gst_buffer_ref(buffer);
    }

    GST_TRACE("Parsing NAL units. Total buffer size: %" G_GSIZE_FORMAT,
        mapInfo.size);
    GstH264NalUnit nalu;
    guint offset = 0;
    GstH264ParserResult result = gst_h264_parser_identify_nalu_avc(
        m_nalParser, mapInfo.data, offset, mapInfo.size, nalLengthSize, &nalu);
    gsize copied = 0;

    // TODO: This needs more debugging, the resulting buffer doesn't seem to
    // always map with the sub-sample clear/encrypted passed to the CDM.
    while (result == GST_H264_PARSER_OK) {
        gst_h264_parser_parse_nal(m_nalParser, &nalu);
        GST_TRACE(
            "New iteration, size: %u, offset: %u, sc_offset: %u, header_bytes: %u",
            nalu.size, nalu.offset, nalu.sc_offset, nalu.header_bytes);
        if (!gst_byte_writer_put_data(writer, s_annexBDelimiter, 4)) {
            error = true;
            break;
        }
        copied += 4;
        if (!gst_byte_writer_put_data(writer, mapInfo.data + nalu.offset,
                nalu.size)) {
            error = true;
            break;
        }
        copied += nalu.size;

        offset = nalu.offset + nalu.size;
        result = gst_h264_parser_identify_nalu_avc(
            m_nalParser, mapInfo.data, offset, mapInfo.size, nalLengthSize, &nalu);
    }
    gst_buffer_unmap(buffer, &mapInfo);

    if (error) {
        gst_byte_writer_free(writer);
        return gst_buffer_ref(buffer);
    }

    GST_TRACE("Copied %" G_GSIZE_FORMAT " bytes", copied + headerSize);

    GstProtectionMeta* protectionMeta = reinterpret_cast<GstProtectionMeta*>(
        gst_buffer_get_protection_meta(buffer));
    GstStructure* meta = gst_structure_copy(protectionMeta->info);
    gst_structure_set(meta, "codec-data-size", G_TYPE_INT, headerSize, nullptr);

    GstBuffer* annexBBuffer = gst_byte_writer_free_and_get_buffer(writer);
    gst_buffer_add_protection_meta(annexBBuffer, meta);
    GST_BUFFER_PTS(annexBBuffer) = GST_BUFFER_PTS(buffer);
    GST_BUFFER_DTS(annexBBuffer) = GST_BUFFER_DTS(buffer);
    GST_BUFFER_DURATION(annexBBuffer) = GST_BUFFER_DURATION(buffer);
    return annexBBuffer;
}
