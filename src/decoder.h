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

#include "content_decryption_module.h"
#include <gst/gst.h>

#include <functional>
#include <string>
#include <variant>
#include <vector>

#include "common.h"
#include "decoded_frame.h"
#include "h264_parser.h"

class Decoder {
public:
    Decoder() = default;
    ~Decoder() = default;

    GstStructure* preferredFormat(GstStructure*, const char*);
    bool ensureAudioDecoderInitialized(const GstStructure*, const char*);
    bool ensureVideoDecoderInitialized(const GstStructure*, const char*);
    void resetDecoder(const char* mediaType);

    bool provisioned(GstBuffer* keyIDBuffer) const;

    cdm::Status decrypt(GstCaps*, GstBuffer* keyIDBuffer, GstBuffer* ivBuffer,
        GstBuffer* buffer, unsigned subSampleCount,
        GstBuffer* subSamplesBuffer, unsigned cryptByteBlock, unsigned skipByteBlock);
    cdm::Status decryptAndDecode(GstCaps*, GstBuffer* keyIDBuffer, GstBuffer* ivBuffer,
        GstBuffer* buffer, unsigned subSampleCount,
        GstBuffer* subSamplesBuffer, unsigned cryptByteBlock, unsigned skipByteBlock);

private:
    cdm::Status decryptAndDecodeSamples(GstCaps* caps, GstBuffer* keyIDBuffer,
        GstBuffer* ivBuffer, GstBuffer* buffer,
        unsigned subSampleCount,
        GstBuffer* subSamplesBuffer, unsigned cryptByteBlock, unsigned skipByteBlock);
    cdm::Status decryptAndDecodeFrame(GstCaps*, GstBuffer* keyIDBuffer,
        GstBuffer* ivBuffer, GstBuffer* buffer,
        unsigned subSampleCount,
        GstBuffer* subSamplesBuffer, unsigned cryptByteBlock, unsigned skipByteBlock);

    ContentDecryptionModule m_cdm;
    bool m_prerolled;
    GstClockTime m_lastKnownPTS;

    std::vector<CDMWideVineVideoFrame> m_videoFrames;

    cdm::Buffer* m_buffer{ nullptr };
    cdm::Size m_videoSize;

    cdm::Status m_audioDecoderInitStatus;
    cdm::Status m_videoDecoderInitStatus;
    H264Parser m_h264Parser;
};
