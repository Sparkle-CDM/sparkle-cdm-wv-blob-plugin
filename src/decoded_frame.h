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

#include "content_decryption_module.h"

class CDMWideVineAudioFrames : public cdm::AudioFrames {
public:
    void SetFrameBuffer(cdm::Buffer* buffer) override { m_buffer = buffer; }

    cdm::Buffer* FrameBuffer() override { return m_buffer; }

    void SetFormat(cdm::AudioFormat format) override { m_format = format; }

    cdm::AudioFormat Format() const override { return m_format; }

private:
    cdm::AudioFormat m_format;
    cdm::Buffer* m_buffer;
};

class CDMWideVineVideoFrame : public cdm::VideoFrame {
public:
    CDMWideVineVideoFrame()
        : m_format(cdm::VideoFormat::kUnknownVideoFormat)
        , m_buffer(nullptr)
        , m_size()
        , m_pts(0)
    {
        memset(m_planeOffsets, 0, sizeof(m_planeOffsets));
        memset(m_stride, 0, sizeof(m_stride));
    };

    void SetFormat(cdm::VideoFormat format) override { m_format = format; }
    void SetSize(cdm::Size size) override { m_size = size; }
    void SetFrameBuffer(cdm::Buffer* frameBuffer) override
    {
        m_buffer = frameBuffer;
    }
    void SetPlaneOffset(cdm::VideoPlane plane, uint32_t offset) override
    {
        m_planeOffsets[plane] = offset;
    }
    void SetStride(cdm::VideoPlane plane, uint32_t stride) override
    {
        m_stride[plane] = stride;
    }
    void SetTimestamp(int64_t timestamp) override { m_pts = timestamp; }

    cdm::VideoFormat Format() const override { return m_format; }
    cdm::Size Size() const override { return m_size; }
    cdm::Buffer* FrameBuffer() override { return m_buffer; }
    uint32_t PlaneOffset(cdm::VideoPlane plane) override
    {
        return m_planeOffsets[plane];
    }
    uint32_t Stride(cdm::VideoPlane plane) override { return m_stride[plane]; }
    int64_t Timestamp() const override { return m_pts; }

    void makeItBlack(cdm::Size size, int64_t timestamp);
    void updateGstBuffer(GstBuffer*);

private:
    cdm::VideoFormat m_format;
    cdm::Buffer* m_buffer;
    cdm::Size m_size;
    uint32_t m_planeOffsets[cdm::kMaxPlanes];
    uint32_t m_stride[cdm::kMaxPlanes];
    int64_t m_pts;
};
