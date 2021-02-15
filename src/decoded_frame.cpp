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

#include "decoded_frame.h"

#include <gst/video/video.h>

#include "buffer.h"

void CDMWideVineVideoFrame::makeItBlack(cdm::Size size, int64_t timestamp)
{
    size_t ySize = size.width * size.height;
    size_t stride = (size.width + 1) / 2;
    size_t uSize = stride * ((size.height + 1) / 2);

    SetFormat(cdm::VideoFormat::kI420);
    SetSize(size);
    SetTimestamp(timestamp);

    CDMWideVineBuffer* buffer = new CDMWideVineBuffer(ySize + uSize);
    memset(buffer->Data(), 0, ySize);
    memset(buffer->Data() + ySize, 128, uSize);

    if (m_buffer)
        m_buffer->Destroy();
    SetFrameBuffer(buffer);

    SetPlaneOffset(cdm::VideoPlane::kYPlane, 0);
    SetPlaneOffset(cdm::VideoPlane::kUPlane, ySize);
    SetPlaneOffset(cdm::VideoPlane::kVPlane, ySize);
    SetStride(cdm::VideoPlane::kYPlane, size.width);
    SetStride(cdm::VideoPlane::kUPlane, stride);
    SetStride(cdm::VideoPlane::kVPlane, stride);
}

void CDMWideVineVideoFrame::updateGstBuffer(GstBuffer* buffer)
{
    GstMemory* mem = reinterpret_cast<CDMWideVineBuffer*>(m_buffer)->gstMemory();
    gst_buffer_replace_all_memory(buffer, gst_memory_copy(mem, 0, -1));

    gsize offsets[3] = { m_planeOffsets[cdm::VideoPlane::kYPlane],
        m_planeOffsets[cdm::VideoPlane::kUPlane],
        m_planeOffsets[cdm::VideoPlane::kVPlane] };
    gint strides[3] = { static_cast<gint>(m_stride[cdm::VideoPlane::kYPlane]),
        static_cast<gint>(m_stride[cdm::VideoPlane::kUPlane]),
        static_cast<gint>(m_stride[cdm::VideoPlane::kVPlane]) };

    gst_buffer_add_video_meta_full(buffer, GST_VIDEO_FRAME_FLAG_NONE,
        GST_VIDEO_FORMAT_I420, m_size.width,
        m_size.height, 3, offsets, strides);
    GST_BUFFER_PTS(buffer) = m_pts * GST_USECOND;

    m_buffer->Destroy();
}
