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

#include "fileio.h"

#define GST_CAT_DEFAULT sparkle_debug_category

CDMWideVineFileIO::CDMWideVineFileIO(cdm::FileIOClient* client)
    : m_client(client)
    , m_path(nullptr)
{
}

CDMWideVineFileIO::~CDMWideVineFileIO()
{
    g_free(m_path);
}

void CDMWideVineFileIO::Open(const char* filename, uint32_t filenameSize)
{
    UNUSED_PARAM(filenameSize);
    if (m_path)
        g_free(m_path);
    m_path = g_build_filename(g_get_user_cache_dir(), "widevine", filename, nullptr);
    GST_INFO("Open %s", m_path);
    m_client->OnOpenComplete(cdm::FileIOClient::Status::kSuccess);
}

void CDMWideVineFileIO::Read()
{
    cdm::FileIOClient::Status status = cdm::FileIOClient::Status::kError;
    if (!m_path) {
        m_client->OnReadComplete(status, nullptr, 0);
        return;
    }

    g_autofree gchar* contents;
    gsize length;
    g_autoptr(GError) error = nullptr;
    if (g_file_get_contents(m_path, &contents, &length, &error)) {
        GST_INFO("File size: %lu", length);
        status = cdm::FileIOClient::Status::kSuccess;
        m_client->OnReadComplete(status, reinterpret_cast<const uint8_t*>(contents),
            length);
    } else {
        if (g_error_matches(error, G_FILE_ERROR, G_FILE_ERROR_NOENT))
            status = cdm::FileIOClient::Status::kSuccess;
        else if (error)
            GST_WARNING("read error: %s", error->message);
        m_client->OnReadComplete(status, nullptr, 0);
    }
}

void CDMWideVineFileIO::Write(const uint8_t* data, uint32_t dataSize)
{
    TRACE_MARKER;
    cdm::FileIOClient::Status status = cdm::FileIOClient::Status::kError;
    if (!m_path) {
        m_client->OnWriteComplete(status);
        return;
    }
    if (!dataSize) {
        m_client->OnWriteComplete(cdm::FileIOClient::Status::kSuccess);
        return;
    }

    g_autoptr(GError) error = nullptr;
    if (g_file_set_contents(m_path, reinterpret_cast<const char*>(data), dataSize,
            &error)) {
        status = cdm::FileIOClient::Status::kSuccess;
        GST_INFO("%u bytes written to %s", dataSize, m_path);
        m_client->OnWriteComplete(status);
    } else {
        if (error)
            GST_WARNING("write error: %s", error->message);
    }
}

void CDMWideVineFileIO::Close()
{
    TRACE_MARKER;
    g_free(m_path);
    m_path = nullptr;
}
