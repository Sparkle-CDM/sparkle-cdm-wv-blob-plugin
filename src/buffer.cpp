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

#include "buffer.h"

#include <gst/gst.h>
#if GST_CHECK_VERSION(1, 28, 0)
#include <gst/allocators/gstudmabufallocator.h>
#endif

#include "common.h"

#define UDMABUF_ALIGNMENT_MASK (256 - 1)

CDMWideVineBuffer::CDMWideVineBuffer(unsigned long size)
{
  GstAllocator* allocator = nullptr;
#if 0 // GST_CHECK_VERSION(1, 28, 0)
  allocator = gst_udmabuf_allocator_get();
#endif
  GstAllocationParams params;
  gst_allocation_params_init(&params);
  if (allocator) {
      params.align |= UDMABUF_ALIGNMENT_MASK;
  }
  // FIXME: use GST_MEMORY_FLAG_ZERO_PREFIXED | GST_MEMORY_FLAG_ZERO_PADDED ?
    m_memory = gst_allocator_alloc(allocator, size, &params);
    m_mapped = false;
    m_mapInfo = GST_MAP_INFO_INIT;

    gst_clear_object(&allocator);
}

CDMWideVineBuffer::~CDMWideVineBuffer()
{
    TRACE_MARKER;
    Destroy();
}

void CDMWideVineBuffer::Destroy()
{
    if (!m_memory)
        return;

    if (m_mapped)
        gst_memory_unmap(m_memory, &m_mapInfo);

    gst_memory_unref(m_memory);
    m_memory = nullptr;
    m_mapped = false;
}

GstMemory* CDMWideVineBuffer::stealGstMemory()
{
    if (m_mapped)
        gst_memory_unmap(m_memory, &m_mapInfo);

    GstMemory* result = m_memory;
    m_memory = nullptr;
    m_mapped = false;
    return result;
}

uint32_t CDMWideVineBuffer::Capacity() const
{
    if (!m_memory)
        return 0;

    gsize maxSize = 0;
    gst_memory_get_sizes(m_memory, nullptr, &maxSize);
    return maxSize;
}

uint8_t* CDMWideVineBuffer::Data()
{
    if (!m_memory)
        return nullptr;
    if (!m_mapped)
        m_mapped = gst_memory_map(m_memory, &m_mapInfo, GST_MAP_READWRITE);
    if (m_mapped)
        return m_mapInfo.data;
    return nullptr;
}

void CDMWideVineBuffer::SetSize(uint32_t size)
{
    if (!m_memory)
        return;
    if (m_mapped) {
        gst_memory_unmap(m_memory, &m_mapInfo);
        m_mapped = false;
    }
    gst_memory_resize(m_memory, 0, size);
}

uint32_t CDMWideVineBuffer::Size() const
{
    if (!m_memory)
        return 0;
    return gst_memory_get_sizes(m_memory, nullptr, nullptr);
}
