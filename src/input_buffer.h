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

#include <gst/gst.h>
#include <string>
#include <sstream>
#include "common.h"

class InputBufferHolder {
public:
    InputBufferHolder(GstCaps*, GstBuffer* keyID, GstBuffer* ivBuffer, GstBuffer* buffer,
        unsigned subSampleCount, GstBuffer* subSamplesBuffer);
    ~InputBufferHolder();

    InputBufferHolder(const InputBufferHolder&) = delete;
    InputBufferHolder& operator=(const InputBufferHolder&) = delete;
    InputBufferHolder(InputBufferHolder&&) = delete;
    InputBufferHolder& operator=(InputBufferHolder&&) = delete;

    const cdm::InputBuffer_2* inputBuffer2() const { return &m_inputBuffer2; }

    bool adtsHeaderAdded() const { return m_adtsHeaderAdded; }
    static void removeADTSHeader(GstBuffer*);

    const char* id() const { return m_id.c_str(); }

    bool isValid() const { return m_isValid; }

private:
    GstBuffer* prependADTSHeaders(GstBuffer*, GstCaps*);

    std::string m_id;
    cdm::SubsampleEntry* m_subSamples{ nullptr };
    GstBuffer* m_buffer{ nullptr };
    GstBuffer* m_subSamplesBuffer{ nullptr };
    GstBuffer* m_keyID{ nullptr };
    GstBuffer* m_iv{ nullptr };

    bool m_isValid { false };
    bool m_isAAC{ false };
    bool m_adtsHeaderAdded{ false };

    bool m_bufferMapped{ false };
    bool m_subSamplesBufferMapped{ false };
    bool m_keyIDMapped{ false };
    bool m_ivMapped{ false };
    GstMapInfo m_bufferMap GST_MAP_INFO_INIT;
    GstMapInfo m_subSamplesBufferMap GST_MAP_INFO_INIT;
    GstMapInfo m_keyIDMap GST_MAP_INFO_INIT;
    GstMapInfo m_ivMap GST_MAP_INFO_INIT;

    cdm::InputBuffer_2 m_inputBuffer2;
};
