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

#include "decoder.h"

#include <glib.h>
#include <gst/audio/audio.h>
#include <gst/base/gstbitreader.h>
#include <gst/base/gstbytewriter.h>
#include <gst/pbutils/codec-utils.h>
#include <gst/video/video.h>
#include <sprkl/sprklgst.h>

#include <algorithm>

#include "buffer.h"
#include "common.h"
#include "decrypted_block.h"
#include "input_buffer.h"
#include "system.h"

#define GST_CAT_DEFAULT sparkle_debug_category

static ContentDecryptionModule cdmForKey(GstBuffer* keyIDBuffer)
{
    ContentDecryptionModule result;
    auto& state = WideVineState::singleton();
    const auto& keymap = state.keys();

    if (keyIDBuffer) {
        GstMapInfo mapInfo = GST_MAP_INFO_INIT;
        gst_buffer_map(keyIDBuffer, &mapInfo, GST_MAP_READ);
        for (auto& it : keymap) {
            auto& keyVector = it.second;
            auto it2 = std::find_if(keyVector.begin(), keyVector.end(),
                [&mapInfo](const Key& containedKey) {
                    return containedKey.keyId.size() == mapInfo.size && !memcmp(containedKey.keyId.data(), mapInfo.data, containedKey.keyId.size_bytes());
                });
            if (it2 != keyVector.end()) {
                result = it2->cdm;
                break;
            }
        }
        gst_buffer_unmap(keyIDBuffer, &mapInfo);
    } else {
        if (keymap.empty())
            return state.cdm();

        const auto& item = keymap.begin();
        auto& keyVector = item->second;
        const auto& key = keyVector.begin();
        result = key->cdm;
    }
    return result;
}

void Decoder::resetDecoder(const char* mediaType)
{
    if (!m_prerolled || m_decoderWasReset)
        return;

    if (!g_str_has_prefix(mediaType, "audio") && !g_str_has_prefix(mediaType, "video"))
        return;

    GST_INFO("Resetting decoder");

    cdm::StreamType streamType;
    if (g_str_has_prefix(mediaType, "audio")) {
        streamType = cdm::StreamType::kStreamTypeAudio;
    } else {
        streamType = cdm::StreamType::kStreamTypeVideo;
        GST_INFO("Flushing %zu video frames", m_videoFrames.size());
        while (!m_videoFrames.empty()) {
            auto& frame = m_videoFrames.back();
            frame.FrameBuffer()->Destroy();
            m_videoFrames.pop_back();
        }
        m_lastKnownPTS = GST_CLOCK_TIME_NONE;
    }

    auto callback = [&](auto cdm) {
        cdm->ResetDecoder(streamType);
        m_decoderWasReset = true;
    };

    // clang-format off
    switchOnCDM(m_cdm, [] {}, [&](auto cdm10) {
      callback(cdm10);
    }, [&](auto cdm11) {
      callback(cdm11);
    });
    // clang-format on
}

GstStructure* Decoder::preferredFormat(GstStructure* structure, cdm::EncryptionScheme encryptionScheme)
{
    const char* mediaType = gst_structure_get_name(structure);
    GST_INFO("Caps: %" GST_PTR_FORMAT, structure);

#if 0
    if (g_str_equal(mediaType, "audio/mpeg")) {
      int mpegVersion = 0;
      if (gst_structure_get_int(structure, "mpegversion", &mpegVersion) &&
      mpegVersion == 4)
        mediaType = "audio/mp4";
    }
#endif
    if (!hasValidCDM(m_cdm))
        m_cdm = cdmForKey(nullptr);

    if (g_str_has_prefix(mediaType, "video")) {
        int width, height, framerateNumerator, framerateDenumerator;
        int parNumerator = 0;
        int parDenumerator = 0;
        gst_structure_get(structure, "width", G_TYPE_INT, &width, "height",
            G_TYPE_INT, &height, "framerate", GST_TYPE_FRACTION,
            &framerateNumerator, &framerateDenumerator,
            "pixel-aspect-ratio", GST_TYPE_FRACTION, &parNumerator,
            &parDenumerator, nullptr);
        if ((m_videoSize.width != width) || (m_videoSize.height != height)) {
            m_videoSize.width = width;
            m_videoSize.height = height;
            resetDecoder(mediaType);
            m_videoDecoderInitStatus = cdm::Status::kDecodeError;
        }
        if (ensureVideoDecoderInitialized(structure, encryptionScheme)) {
            GstStructure* result = gst_structure_new(
                "video/x-raw", "format", G_TYPE_STRING, "I420", "width", G_TYPE_INT,
                width, "height", G_TYPE_INT, height, nullptr);
            if (framerateNumerator)
                gst_structure_set(result, "framerate", GST_TYPE_FRACTION,
                    framerateNumerator, framerateDenumerator, nullptr);
            if (parDenumerator)
                gst_structure_set(result, "pixel-aspect-ratio", GST_TYPE_FRACTION,
                    parNumerator, parDenumerator, nullptr);
            return result;
        }
#if 0
    } else {
      if (ensureAudioDecoderInitialized(structure)) {
        int channels, rate;
        gst_structure_get(structure, "channels", G_TYPE_INT, &channels,
                          "rate", G_TYPE_INT, &rate, nullptr);
        return gst_structure_new("audio/x-raw", "layout", G_TYPE_STRING,
                                 "interleaved",
                                 "channels", G_TYPE_INT, channels, "rate", G_TYPE_INT, rate,
                                 "format", G_TYPE_STRING, "F32LE", nullptr);
      }
#endif
    }

    return nullptr;
}

bool Decoder::ensureAudioDecoderInitialized(const GstStructure* structure, cdm::EncryptionScheme encryptionScheme)
{
    if (m_audioDecoderInitStatus == cdm::Status::kSuccess)
        return true;

    GST_INFO("Initializing audio decoder for %" GST_PTR_FORMAT, structure);
    cdm::AudioDecoderConfig_2 audioDecoderConfig;
    const char* mediaType = gst_structure_get_name(structure);
    int mpegVersion = 0;
    if (!strcmp(mediaType, "audio/mpeg") && gst_structure_get(structure, "mpegversion", G_TYPE_INT, &mpegVersion, nullptr)) {
        if (mpegVersion == 4) {
            audioDecoderConfig.codec = cdm::AudioCodec::kCodecAac;
        }
    } else {
        GST_INFO("TODO support %s codec", mediaType);
        return false;
    }

    GstAudioInfo info;
    gst_audio_info_init(&info);
    int channels, rate;
    gst_structure_get(structure, "channels", G_TYPE_INT, &channels, "rate",
        G_TYPE_INT, &rate, nullptr);
    gst_audio_info_set_format(&info, GST_AUDIO_FORMAT_F32LE, rate, channels,
        nullptr);
    audioDecoderConfig.channel_count = GST_AUDIO_INFO_CHANNELS(&info);
    audioDecoderConfig.bits_per_channel = GST_AUDIO_INFO_WIDTH(&info) / audioDecoderConfig.channel_count;
    audioDecoderConfig.samples_per_second = GST_AUDIO_INFO_RATE(&info);
    audioDecoderConfig.encryption_scheme = encryptionScheme;

    GST_INFO("%d channels, %d bits per channel, %d samples per second",
        audioDecoderConfig.channel_count,
        audioDecoderConfig.bits_per_channel,
        audioDecoderConfig.samples_per_second);
    cdm::Status status = cdm::Status::kInitializationError;

    auto callback = [&](auto cdm) {
        status = cdm->InitializeAudioDecoder(audioDecoderConfig);
    };

    // clang-format off
    switchOnCDM(m_cdm, [] {}, [&](auto cdm10) {
      callback(cdm10);
    }, [&](auto cdm11) {
      callback(cdm11);
    });
    // clang-format on
    GST_INFO("Audio decoder init result: %s", cdm_status(status));
    m_audioDecoderInitStatus = status;
    return m_audioDecoderInitStatus == cdm::Status::kSuccess;
}

bool Decoder::ensureVideoDecoderInitialized(const GstStructure* structure, cdm::EncryptionScheme encryptionScheme)
{
    if (m_videoDecoderInitStatus == cdm::Status::kSuccess)
        return true;

    GST_INFO("Encryption scheme: %s, encoded format: %" GST_PTR_FORMAT, encryptionScheme == cdm::EncryptionScheme::kCenc ? "cenc" : "cbcs", structure);
    cdm::VideoDecoderConfig_2 videoDecoderConfig;
    videoDecoderConfig.format = cdm::VideoFormat::kI420;
    videoDecoderConfig.encryption_scheme = encryptionScheme;

    cdm::Status status;

    const char* mediaType = gst_structure_get_name(structure);
    if (!strcmp(mediaType, "video/x-h264")) {
        videoDecoderConfig.codec = cdm::VideoCodec::kCodecH264;

        const char* profile;
        if (gst_structure_get(structure, "profile", G_TYPE_STRING, &profile,
                nullptr)) {
            if (!strcmp(profile, "main"))
                videoDecoderConfig.profile = cdm::VideoCodecProfile::kH264ProfileMain;
            else if (!strcmp(profile, "constrained-baseline"))
                videoDecoderConfig.profile = cdm::VideoCodecProfile::kH264ProfileBaseline;
            else if (!strcmp(profile, "high"))
                videoDecoderConfig.profile = cdm::VideoCodecProfile::kH264ProfileHigh;
            else
                GST_INFO("TODO support %s H.264 profile", profile);
        } else
            GST_INFO("No H.264 profile");

        GstBuffer* codecData;
        if (gst_structure_get(structure, "codec_data", GST_TYPE_BUFFER, &codecData,
                nullptr)) {
            GstBuffer* extraData = m_h264Parser.convertCodecDataToAnnexB(codecData);
            GstMapInfo mapInfo = GST_MAP_INFO_INIT;

            if (gst_buffer_map(extraData, &mapInfo, GST_MAP_READ)) {
                videoDecoderConfig.extra_data = reinterpret_cast<uint8_t*>(mapInfo.data);
                videoDecoderConfig.extra_data_size = mapInfo.size;
                gst_buffer_unmap(extraData, &mapInfo);
            }
            gst_buffer_unref(extraData);
        }
    } else if (!strcmp(mediaType, "video/x-vp9")) {
        GST_INFO("Preparing to decode VP9");
        videoDecoderConfig.codec = cdm::VideoCodec::kCodecVp9;
        videoDecoderConfig.extra_data = nullptr;
        videoDecoderConfig.extra_data_size = 0;
        const char* profile;
        if (gst_structure_get(structure, "profile", G_TYPE_STRING, &profile,
                nullptr)) {
            if (!strcmp(profile, "0"))
                videoDecoderConfig.profile = cdm::VideoCodecProfile::kVP9Profile0;
            else if (!strcmp(profile, "1"))
                videoDecoderConfig.profile = cdm::VideoCodecProfile::kVP9Profile1;
            else if (!strcmp(profile, "2"))
                videoDecoderConfig.profile = cdm::VideoCodecProfile::kVP9Profile2;
            else if (!strcmp(profile, "3"))
                videoDecoderConfig.profile = cdm::VideoCodecProfile::kVP9Profile3;
        } else
            videoDecoderConfig.profile = cdm::VideoCodecProfile::kProfileNotNeeded;
    } else if (!strcmp(mediaType, "video/x-av1")) {
        GST_INFO("Preparing to decode AV1");
        videoDecoderConfig.codec = cdm::VideoCodec::kCodecAv1;
        GstBuffer* codecData;
        if (gst_structure_get(structure, "codec_data", GST_TYPE_BUFFER, &codecData,
                nullptr)) {
            GstMapInfo mapInfo = GST_MAP_INFO_INIT;

            if (gst_buffer_map(codecData, &mapInfo, GST_MAP_READ)) {
                GstBitReader br;
                guint32 value;
                guint8 profile = 0;
                gst_bit_reader_init(&br, mapInfo.data, mapInfo.size);
                gst_bit_reader_get_bits_uint32(&br, &value, 1); // marker
                gst_bit_reader_get_bits_uint32(&br, &value, 7); // version
                gst_bit_reader_get_bits_uint8(&br, &profile, 3); // seq_profile
                switch (profile) {
                case 0:
                    videoDecoderConfig.profile = cdm::VideoCodecProfile::kAv1ProfileMain;
                    break;
                case 1:
                    videoDecoderConfig.profile = cdm::VideoCodecProfile::kAv1ProfileHigh;
                    break;
                case 2:
                    videoDecoderConfig.profile = cdm::VideoCodecProfile::kAv1ProfilePro;
                    break;
                }
                videoDecoderConfig.extra_data = reinterpret_cast<uint8_t*>(mapInfo.data);
                videoDecoderConfig.extra_data_size = mapInfo.size;
                gst_buffer_unmap(codecData, &mapInfo);
            }
            gst_buffer_unref(codecData);
        } else {
            videoDecoderConfig.extra_data = nullptr;
            videoDecoderConfig.extra_data_size = 0;
            videoDecoderConfig.profile = cdm::VideoCodecProfile::kProfileNotNeeded;
        }
    } else {
        GST_FIXME("Missing support for %s codec", mediaType);
        return false;
    }

    int width, height;
    if (gst_structure_get(structure, "width", G_TYPE_INT, &width, "height",
            G_TYPE_INT, &height, nullptr)) {
        GST_INFO("Coded size: %dx%d", width, height);
        videoDecoderConfig.coded_size.width = width;
        videoDecoderConfig.coded_size.height = height;
    }

    auto callback = [&](auto cdm) {
        GST_TRACE("Initializing video decoder on CDM %p", cdm);
        cdm->ResetDecoder(cdm::StreamType::kStreamTypeVideo);
        status = cdm->InitializeVideoDecoder(videoDecoderConfig);
        GST_INFO("Video decoder init result: %s", cdm_status(status));
        m_videoDecoderInitStatus = status;
    };

    // clang-format off
    switchOnCDM(m_cdm, [] {}, [&](auto cdm10) {
      callback(cdm10);
    }, [&](auto cdm11) {
      callback(cdm11);
    });
    // clang-format on

    return m_videoDecoderInitStatus == cdm::Status::kSuccess;
}

cdm::Status Decoder::decryptAndDecode(GstCaps* caps, GstBuffer* keyIDBuffer,
    GstBuffer* ivBuffer, GstBuffer* buffer,
    unsigned subSampleCount,
    GstBuffer* subSamplesBuffer)
{
    GstStructure* structure = gst_caps_get_structure(caps, 0);
    const char* mediaType = gst_structure_get_name(structure);

    m_decoderWasReset = false;

    if (g_str_has_prefix(mediaType, "audio"))
        return decryptAndDecodeSamples(caps, keyIDBuffer, ivBuffer, buffer,
            subSampleCount, subSamplesBuffer);
    else
        return decryptAndDecodeFrame(caps, keyIDBuffer, ivBuffer, buffer,
            subSampleCount, subSamplesBuffer);
}

cdm::Status Decoder::decryptAndDecodeSamples(GstCaps* caps, GstBuffer* keyIDBuffer,
    GstBuffer* ivBuffer, GstBuffer* buffer,
    unsigned subSampleCount,
    GstBuffer* subSamplesBuffer)
{
    UNUSED_PARAM(caps);
    TRACE_MARKER;

    // TODO: Lazily update m_cdm depending on keyIDBuffer value.
    CDMWideVineAudioFrames audioFrames;
    cdm::Status decryptionResult = cdm::Status::kDecodeError;

    auto callback = [&](auto cdm) {
        InputBufferHolder bufferHolder(caps, keyIDBuffer, ivBuffer, buffer,
            subSampleCount, subSamplesBuffer);
        const cdm::InputBuffer_2* encryptedBuffer = bufferHolder.inputBuffer2();
        decryptionResult = cdm->DecryptAndDecodeSamples(*encryptedBuffer, &audioFrames);
        // FIXME: Do something with decrypted audioFrames.
    };

    // clang-format off
    switchOnCDM(m_cdm, [] {}, [&](auto cdm10) {
      callback(cdm10);
    }, [&](auto cdm11) {
      callback(cdm11);
    });
    // clang-format on

    GST_TRACE("Decoded audio sample PTS: %" GST_TIME_FORMAT
              " DTS: %" GST_TIME_FORMAT " decoder status: %s",
        GST_TIME_ARGS(GST_BUFFER_PTS(buffer)),
        GST_TIME_ARGS(GST_BUFFER_DTS(buffer)),
        cdm_status(decryptionResult));

    return decryptionResult;
}

cdm::Status Decoder::decryptAndDecodeFrame(GstCaps* caps, GstBuffer* keyIDBuffer,
    GstBuffer* ivBuffer, GstBuffer* buffer,
    unsigned subSampleCount,
    GstBuffer* subSamplesBuffer)
{
    cdm::Status decryptionResult = cdm::Status::kDecodeError;
    GstClockTime duration = 40 * GST_MSECOND;
    GstClockTime fakePTS = m_lastKnownPTS + duration;
    CDMWideVineVideoFrame videoFrame;
    GstStructure* structure = gst_caps_get_structure(caps, 0);
    int width, height;
    if (gst_structure_get(structure, "width", G_TYPE_INT, &width, "height",
            G_TYPE_INT, &height, nullptr)) {
        if ((width != m_videoSize.width) || (height != m_videoSize.height)) {
            GST_INFO("Dumping old frame with size: %dx%d (config: %dx%d)", width,
                height, m_videoSize.width, m_videoSize.height);
            videoFrame.makeItBlack(cdm::Size{ width, height }, fakePTS);
            videoFrame.updateGstBuffer(buffer);
            m_lastKnownPTS = GST_BUFFER_PTS(buffer);
            m_buffer = nullptr;
            return decryptionResult;
        }
    }

    GstBuffer* inputBuffer;
    const gchar* mediaType = gst_structure_get_string(structure, "original-media-type");

    if (!g_strcmp0(mediaType, "video/x-h264")) {
        inputBuffer = m_h264Parser.convertToAnnexB(buffer, caps);
    } else {
        inputBuffer = gst_buffer_ref(buffer);
    }

    decryptionResult = cdm::Status::kDecodeError;

    {
        InputBufferHolder bufferHolder(caps, keyIDBuffer, ivBuffer, inputBuffer, subSampleCount,
            subSamplesBuffer);
        if (!bufferHolder.isValid()) {
            GST_WARNING_ID(bufferHolder.id(), "Invalid encrypted buffer");
            return decryptionResult;
        }

        const cdm::InputBuffer_2* encryptedBuffer = bufferHolder.inputBuffer2();

        auto callback = [&](auto cdm) {
            GST_TRACE_ID(bufferHolder.id(), "Decrypting input buffer");
            decryptionResult = cdm->DecryptAndDecodeFrame(*encryptedBuffer, &videoFrame);
        };

        // clang-format off
        switchOnCDM(m_cdm, [] {}, [&](auto cdm10) {
            GST_TRACE_ID(bufferHolder.id(), "Decrypting input buffer with cdm10 %p", cdm10);
            callback(cdm10);
        }, [&](auto cdm11) {
            GST_TRACE_ID(bufferHolder.id(), "Decrypting input buffer with cdm11 %p", cdm11);
            callback(cdm11);
        });
        // clang-format on

        GST_TRACE_ID(bufferHolder.id(), "Decryption result: %s", cdm_status(decryptionResult));
        gst_buffer_unref(inputBuffer);
    }

    CDMWideVineVideoFrame firstFrame;
    bool remove = false;
    if (decryptionResult != cdm::Status::kSuccess) {
        firstFrame.makeItBlack(m_videoSize, GST_TIME_AS_USECONDS(fakePTS));
    } else {
        GstClockTime decodedFramePTS = videoFrame.Timestamp() * GST_USECOND;
        if (GST_CLOCK_TIME_IS_VALID(m_lastKnownPTS) && (decodedFramePTS < m_lastKnownPTS) && ((m_lastKnownPTS - decodedFramePTS) > duration)) {
            GST_TRACE("Dropping OLD frame, PTS: %" GST_TIME_FORMAT
                      " delta: %" GST_TIME_FORMAT,
                GST_TIME_ARGS(decodedFramePTS),
                GST_TIME_ARGS(m_lastKnownPTS - decodedFramePTS));
            videoFrame.makeItBlack(m_videoSize, GST_TIME_AS_USECONDS(fakePTS));
            videoFrame.updateGstBuffer(buffer);
            GST_TRACE("Decoded frame PTS: %" GST_TIME_FORMAT " DTS: %" GST_TIME_FORMAT
                      " size: %dx%d",
                GST_TIME_ARGS(GST_BUFFER_PTS(buffer)),
                GST_TIME_ARGS(GST_BUFFER_DTS(buffer)), videoFrame.Size().width,
                videoFrame.Size().height);
            m_lastKnownPTS = decodedFramePTS;
            m_buffer = nullptr;
            return decryptionResult;
        }

        std::vector<CDMWideVineVideoFrame>::iterator it = m_videoFrames.begin();
        for (; it < m_videoFrames.end(); it++) {
            CDMWideVineVideoFrame f = *it;
            if (f.Timestamp() >= videoFrame.Timestamp())
                break;
        }
        m_videoFrames.insert(it, videoFrame);

        if (m_videoFrames.size() >= 4) {
            firstFrame = m_videoFrames[0];
            remove = true;
        } else
            firstFrame.makeItBlack(m_videoSize, GST_TIME_AS_USECONDS(fakePTS));
    }

    firstFrame.updateGstBuffer(buffer);

    g_autofree gchar* valid = nullptr;
    if (GST_CLOCK_TIME_IS_VALID(m_lastKnownPTS)) {
        if (GST_BUFFER_PTS(buffer) > m_lastKnownPTS)
            valid = g_strdup("valid");
        else {
            valid = gst_info_strdup_printf(
                "DELTA: %" GST_TIME_FORMAT,
                GST_TIME_ARGS(m_lastKnownPTS - GST_BUFFER_PTS(buffer)));
            GST_TRACE("lastKnownPTS: %" GST_TIME_FORMAT, GST_TIME_ARGS(m_lastKnownPTS));
        }
    } else
        valid = g_strdup("valid");

    if (decryptionResult == cdm::Status::kNeedMoreData)
        m_lastKnownPTS = GST_CLOCK_TIME_NONE;
    else
        m_lastKnownPTS = GST_BUFFER_PTS(buffer);

    GST_TRACE("Decoded frame PTS: %" GST_TIME_FORMAT " DTS: %" GST_TIME_FORMAT
              " %s decoder status: %s size: %dx%d",
        GST_TIME_ARGS(GST_BUFFER_PTS(buffer)),
        GST_TIME_ARGS(GST_BUFFER_DTS(buffer)), valid,
        cdm_status(decryptionResult), firstFrame.Size().width,
        firstFrame.Size().height);
    m_prerolled = true;

    m_buffer = nullptr;
    if (remove) {
        auto& frame = m_videoFrames[0];
        frame.FrameBuffer()->Destroy();
        m_videoFrames.erase(m_videoFrames.begin());
    }
    return decryptionResult;
}

cdm::Status Decoder::decrypt(GstCaps* caps, GstBuffer* keyIDBuffer, GstBuffer* ivBuffer,
    GstBuffer* buffer, unsigned subSampleCount,
    GstBuffer* subSamplesBuffer)
{
    cdm::Status decryptionResult = cdm::Status::kDecryptError;

    m_cdm = cdmForKey(keyIDBuffer);
    if (!hasValidCDM(m_cdm)) {
        GST_ERROR("Missing CDM");
        return decryptionResult;
    }

    if (!caps) {
        auto* meta = sprkl_gst_buffer_get_caps_meta(buffer);
        if (meta)
            caps = meta->caps;
    }

    CDMWideVineDecryptedBlock decryptedBlock;
    bool adtsHeaderAdded = false;
    {
        InputBufferHolder bufferHolder(caps, keyIDBuffer, ivBuffer, buffer, subSampleCount, subSamplesBuffer);
        if (!bufferHolder.isValid()) {
            GST_WARNING_ID(bufferHolder.id(), "Invalid encrypted buffer");
            return decryptionResult;
        }

        const cdm::InputBuffer_2* encryptedBuffer = bufferHolder.inputBuffer2();

        auto callback = [&](auto cdm) {
            GST_TRACE_ID(bufferHolder.id(), "Decrypting input buffer");
            decryptionResult = cdm->Decrypt(*encryptedBuffer, &decryptedBlock);
        };

        // clang-format off
        switchOnCDM(m_cdm, [] {}, [&](auto cdm10) {
            GST_TRACE_ID(bufferHolder.id(), "Decrypting input buffer with cdm10 %p", cdm10);
            callback(cdm10);
        }, [&](auto cdm11) {
            GST_TRACE_ID(bufferHolder.id(), "Decrypting input buffer with cdm11 %p", cdm11);
            callback(cdm11);
        });
        // clang-format on

        adtsHeaderAdded = bufferHolder.adtsHeaderAdded();

        GST_TRACE_ID(bufferHolder.id(), "Decryption result: %s", cdm_status(decryptionResult));
        if (decryptionResult != cdm::Status::kSuccess) {
            GST_ERROR_ID(bufferHolder.id(), "Decryption failed");
        }
    }

    if (decryptionResult == cdm::Status::kSuccess) {
        cdm::Buffer* decryptedBuffer = decryptedBlock.DecryptedBuffer();
        gst_buffer_replace_all_memory(buffer, reinterpret_cast<CDMWideVineBuffer*>(decryptedBuffer)->gstMemory());
    }

    if (adtsHeaderAdded)
        InputBufferHolder::removeADTSHeader(buffer);

    return decryptionResult;
}

bool Decoder::provisioned(GstBuffer* keyIDBuffer) const
{
    bool result = false;
    const auto& keymap = WideVineState::singleton().keys();

    for (const auto& [_, keyVector] : keymap) {
        auto it2 = std::find_if(keyVector.begin(), keyVector.end(),
            [&](const Key& containedKey) {
                return !gst_buffer_memcmp(keyIDBuffer, 0, containedKey.keyId.data(), containedKey.keyId.size()) && (containedKey.status == Usable || containedKey.status == OutputRestricted);
            });
        if (it2 != keyVector.end()) {
            result = true;
            break;
        }
    }
    return result;
}
