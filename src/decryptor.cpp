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

#include "decryptor.h"

#include "common.h"
#include "decryptor_decoder.h"

GST_DEBUG_CATEGORY_STATIC(spkl_decryptor_debug_category);
#define GST_CAT_DEFAULT spkl_decryptor_debug_category

static GstStaticPadTemplate sinkTemplate = GST_STATIC_PAD_TEMPLATE(
    "sink", GST_PAD_SINK, GST_PAD_ALWAYS,
    GST_STATIC_CAPS("application/x-cenc, original-media-type=(string)audio/mp4, "
                    "protection-system=(string)" WIDEVINE_UUID ";"
                    "application/x-cenc, original-media-type=(string)video/x-h264, "
                    "protection-system=(string)" WIDEVINE_UUID ";"
                    "application/x-cenc, original-media-type=(string)video/x-vp8, "
                    "protection-system=(string)" WIDEVINE_UUID ";"
                    "application/x-cenc, original-media-type=(string)video/x-vp9, "
                    "protection-system=(string)" WIDEVINE_UUID ";"
                    "application/x-cenc, original-media-type=(string)audio/mpeg, "
                    "protection-system=(string)" WIDEVINE_UUID ";"
                    "application/x-cenc, original-media-type=(string)audio/x-opus, "
                    "protection-system=(string)" WIDEVINE_UUID ";"
                    "application/x-cenc, original-media-type=(string)video/x-av1, "
                    "protection-system=(string)" WIDEVINE_UUID ";"
                    "application/x-cenc, original-media-type=(string)audio/mp4; "
                    "application/x-cenc, original-media-type=(string)video/x-h264; "
                    "application/x-cenc, original-media-type=(string)video/x-vp8; "
                    "application/x-cenc, original-media-type=(string)video/x-vp9; "
                    "application/x-cenc, original-media-type=(string)audio/mpeg; "
                    "application/x-cenc, original-media-type=(string)audio/x-opus;"
                    "application/x-cenc, original-media-type=(string)video/x-av1"));

static GstStaticPadTemplate srcTemplate = GST_STATIC_PAD_TEMPLATE(
    "src", GST_PAD_SRC, GST_PAD_ALWAYS,
    GST_STATIC_CAPS("video/x-vp8; video/x-vp9; audio/mp4; audio/x-opus; audio/mpeg; video/x-h264; video/x-av1; video/x-raw, "
                    "format=(string)I420;"));

#define spkl_decryptor_parent_class parent_class
G_DEFINE_TYPE_WITH_CODE(SparkleBlobDecryptor, spkl_decryptor,
    GST_TYPE_BASE_TRANSFORM,
    GST_DEBUG_CATEGORY_INIT(spkl_decryptor_debug_category,
        "sprklwvdecryptor", 0,
        "Sparkle decryptor"););

static void spkl_decryptor_init(SparkleBlobDecryptor* self)
{
    GstBaseTransform* base = GST_BASE_TRANSFORM(self);
    gst_base_transform_set_in_place(base, TRUE);
    gst_base_transform_set_passthrough(base, FALSE);
    gst_base_transform_set_gap_aware(base, FALSE);

    self->shuttingDown = FALSE;
    self->decoder = nullptr;
    self->currentSrcCaps = nullptr;
    g_cond_init(&self->cdmAttachmentCondition);
    g_mutex_init(&self->cdmAttachmentMutex);
}

static gboolean proposeAllocation(GstBaseTransform*, GstQuery*, GstQuery*)
{
    return FALSE;
}

static GstStructure* preferredFormat(SparkleBlobDecryptor* self,
    GstStructure* structure, const char* encryptionScheme)
{
    if (!self->decoder)
        return nullptr;

    if (SPKL_IS_DECRYPTOR_DECODER(GST_OBJECT_PARENT(self))) {
        auto* decoder = SPKL_DECRYPTOR_DECODER(GST_OBJECT_PARENT(self));
        const char* formatName = gst_structure_get_name(structure);
        GST_DEBUG_OBJECT(self, "asking for a preferred format, current format: %s",
            formatName);

        if (spkl_decryptor_decoder_decoding_protected_frames(decoder)) {
            GST_DEBUG_OBJECT(self,
                "processing encrypted %s frames, ask CDMInstance to "
                "setup decode units",
                formatName);
            return self->decoder->preferredFormat(structure, encryptionScheme);
        } else
            return nullptr;
    }

    return self->decoder->preferredFormat(structure, encryptionScheme);
}

static GstCaps* transformCaps(GstBaseTransform* base, GstPadDirection direction,
    GstCaps* caps, GstCaps* filter)
{
    if (direction == GST_PAD_UNKNOWN)
        return nullptr;

    GST_DEBUG_OBJECT(
        base, "direction: %s, caps: %" GST_PTR_FORMAT " filter: %" GST_PTR_FORMAT,
        (direction == GST_PAD_SRC) ? "src" : "sink", caps, filter);

    GstCaps* transformedCaps = gst_caps_new_empty();
    auto* self = SPKL_DECRYPTOR(base);

    unsigned size = gst_caps_get_size(caps);
    for (unsigned i = 0; i < size; ++i) {
        GstStructure* incomingStructure = gst_caps_get_structure(caps, i);
        const char* encryptionScheme = gst_structure_get_name(incomingStructure);
        g_autoptr(GstStructure) outgoingStructure = nullptr;

        if (direction == GST_PAD_SINK) {
            bool canDoPassthrough = false;
            if (!gst_structure_has_field(incomingStructure, "original-media-type")) {
                // Let's check compatibility with src pad caps to see if we can do passthrough.
                g_autoptr(GstCaps) srcPadTemplateCaps = gst_pad_get_pad_template_caps(GST_BASE_TRANSFORM_SRC_PAD(base));
                unsigned srcPadTemplateCapsSize = gst_caps_get_size(srcPadTemplateCaps);
                for (unsigned j = 0; !canDoPassthrough && j < srcPadTemplateCapsSize; ++j)
                    canDoPassthrough = gst_structure_can_intersect(incomingStructure, gst_caps_get_structure(srcPadTemplateCaps, j));

                if (!canDoPassthrough)
                    continue;
            }

            outgoingStructure = gst_structure_copy(incomingStructure);

            if (!canDoPassthrough) {
                gst_structure_set_name(
                    outgoingStructure,
                    gst_structure_get_string(outgoingStructure, "original-media-type"));
            }

            // Filter out the DRM related fields from the down-stream caps.
            gst_structure_remove_fields(outgoingStructure, "protection-system",
                "original-media-type", "encryption-algorithm",
                "encoding-scope", "cipher-mode", nullptr);

            GstStructure* format = preferredFormat(self, outgoingStructure, encryptionScheme);
            GST_DEBUG_OBJECT(self,
                "outgoingStructure: %" GST_PTR_FORMAT
                " preferred: %" GST_PTR_FORMAT,
                outgoingStructure, format);

            if (format)
                outgoingStructure = format;
        } else {
            outgoingStructure = gst_structure_copy(incomingStructure);
            if (!gst_base_transform_is_passthrough(base)) {
                // Filter out the video related fields from the up-stream caps,
                // because they are not relevant to the input caps of this element and
                // can cause caps negotiation failures with adaptive bitrate streams.
                gst_structure_remove_fields(outgoingStructure, "base-profile",
                    "codec_data", "height", "level",
                    "pixel-aspect-ratio", "profile", "rate",
                    "width", nullptr);

                gst_structure_set(outgoingStructure, "protection-system", G_TYPE_STRING,
                    WIDEVINE_UUID, "original-media-type", G_TYPE_STRING,
                    gst_structure_get_name(incomingStructure), nullptr);

                gst_structure_set_name(outgoingStructure, encryptionScheme);
            }
        }
        bool duplicate = false;
        unsigned size = gst_caps_get_size(transformedCaps);

        for (unsigned index = 0; !duplicate && index < size; ++index) {
            GstStructure* structure = gst_caps_get_structure(transformedCaps, index);
            if (gst_structure_has_name(structure, gst_structure_get_name(outgoingStructure)))
                duplicate = true;
        }

        if (!duplicate)
            gst_caps_append_structure(
                transformedCaps,
                reinterpret_cast<GstStructure*>(g_steal_pointer(&outgoingStructure)));
    }

    if (filter) {
        GstCaps* intersection;

        GST_DEBUG_OBJECT(base, "Using filter caps %" GST_PTR_FORMAT, filter);
        intersection = gst_caps_intersect_full(transformedCaps, filter,
            GST_CAPS_INTERSECT_FIRST);
        gst_caps_unref(transformedCaps);
        transformedCaps = intersection;
    }

    GST_DEBUG_OBJECT(base, "current src caps: %" GST_PTR_FORMAT,
        self->currentSrcCaps);
    GST_DEBUG_OBJECT(base, "transformedCaps:  %" GST_PTR_FORMAT, transformedCaps);
    if (!self->currentSrcCaps) {
        self->currentSrcCaps = gst_caps_ref(transformedCaps);
        gst_base_transform_update_src_caps(base, transformedCaps);
    } else if (!gst_caps_is_equal(self->currentSrcCaps, transformedCaps)) {
        self->currentSrcCaps = gst_caps_ref(transformedCaps);
        gst_base_transform_update_src_caps(base, transformedCaps);
    }

    GST_DEBUG_OBJECT(base, "returning %" GST_PTR_FORMAT, transformedCaps);
    return transformedCaps;
}

static GstFlowReturn transformInPlace(GstBaseTransform* base,
    GstBuffer* buffer)
{
    auto* self = SPKL_DECRYPTOR(base);
    auto* protectionMeta = reinterpret_cast<GstProtectionMeta*>(
        gst_buffer_get_protection_meta(buffer));

    if (!protectionMeta) {
        GST_TRACE_OBJECT(
            self, "Buffer %p does not contain protection meta, not decrypting",
            buffer);
        return GST_FLOW_OK;
    }

    g_mutex_lock(&self->cdmAttachmentMutex);

    unsigned ivSize;
    if (!gst_structure_get_uint(protectionMeta->info, "iv_size", &ivSize)) {
        GST_ERROR_OBJECT(self, "Failed to get iv_size");
        g_mutex_unlock(&self->cdmAttachmentMutex);
        return GST_FLOW_NOT_SUPPORTED;
    }

    gboolean encrypted;
    if (!gst_structure_get_boolean(protectionMeta->info, "encrypted",
            &encrypted)) {
        GST_ERROR_OBJECT(self, "Failed to get encrypted flag");
        g_mutex_unlock(&self->cdmAttachmentMutex);
        return GST_FLOW_NOT_SUPPORTED;
    }

    if (!ivSize || !encrypted) {
        g_mutex_unlock(&self->cdmAttachmentMutex);
        return GST_FLOW_OK;
    }

    unsigned subSampleCount;
    if (!gst_structure_get_uint(protectionMeta->info, "subsample_count",
            &subSampleCount)) {
        GST_ERROR_OBJECT(self, "Failed to get subsample_count");
        g_mutex_unlock(&self->cdmAttachmentMutex);
        return GST_FLOW_NOT_SUPPORTED;
    }

    const GValue* value;
    GstBuffer* subSamplesBuffer = nullptr;
    if (subSampleCount) {
        value = gst_structure_get_value(protectionMeta->info, "subsamples");
        if (!value) {
            GST_ERROR_OBJECT(self, "Failed to get subsamples");
            g_mutex_unlock(&self->cdmAttachmentMutex);
            return GST_FLOW_NOT_SUPPORTED;
        }
        subSamplesBuffer = gst_value_get_buffer(value);
        if (!subSamplesBuffer) {
            GST_ERROR_OBJECT(
                self,
                "There is no subsamples buffer, but a positive subsample count");
            g_mutex_unlock(&self->cdmAttachmentMutex);
            return GST_FLOW_NOT_SUPPORTED;
        }
    }

    value = gst_structure_get_value(protectionMeta->info, "kid");
    if (!value) {
        GST_ERROR_OBJECT(self, "Failed to get key id for buffer");
        g_mutex_unlock(&self->cdmAttachmentMutex);
        return GST_FLOW_NOT_SUPPORTED;
    }
    GstBuffer* keyIDBuffer = gst_value_get_buffer(value);

    value = gst_structure_get_value(protectionMeta->info, "iv");
    if (!value) {
        GST_ERROR_OBJECT(self, "Failed to get IV for sample");
        g_mutex_unlock(&self->cdmAttachmentMutex);
        return GST_FLOW_NOT_SUPPORTED;
    }

    GstBuffer* ivBuffer = gst_value_get_buffer(value);

    auto* srcPad = GST_BASE_TRANSFORM_SRC_PAD(self);
    g_autoptr(GstCaps) outputCaps = gst_pad_get_current_caps(srcPad);
    if (!outputCaps) {
        GST_ERROR_OBJECT(self, "src pad has no caps");
        g_mutex_unlock(&self->cdmAttachmentMutex);
        return GST_FLOW_NOT_SUPPORTED;
    }
    auto* sinkPad = GST_BASE_TRANSFORM_SINK_PAD(self);
    g_autoptr(GstCaps) inputCaps = gst_pad_get_current_caps(sinkPad);
    auto* structure = gst_caps_get_structure(outputCaps, 0);
    const char* mediaType = gst_structure_get_name(structure);

    unsigned cryptByteBlock = 0;
    unsigned skipByteBlock = 0;
    const char* encryptionScheme = gst_structure_get_name(protectionMeta->info);

    if (g_str_equal(encryptionScheme, "application/x-cbcs")) {
        gst_structure_get_uint(protectionMeta->info, "crypt_byte_block", &cryptByteBlock);
        gst_structure_get_uint(protectionMeta->info, "skip_byte_block", &skipByteBlock);
    }

    // The CDM instance needs to be negotiated before we can begin decryption.
    if (!self->decoder || !self->decoder->provisioned(keyIDBuffer)) {
        GST_DEBUG_OBJECT(self, "CDM not available, going to wait for it, decoder: %p", self->decoder);

        auto timeout = g_get_monotonic_time() + 5000000;
        while (g_get_monotonic_time() < timeout) {
            if (self->decoder && self->decoder->provisioned(keyIDBuffer))
                break;
            if (self->shuttingDown) {
                g_mutex_unlock(&self->cdmAttachmentMutex);
                return GST_FLOW_EOS;
            }
        }
        GST_DEBUG_OBJECT(self, "CDM now available with address %p", self->decoder);
    }

    cdm::Status result;

    // FIXME: decryptAndDecode audio doesn't work properly.
    if (g_str_equal(mediaType, "video/x-raw") || g_str_equal(mediaType, "audio/x-raw")) {
        result = self->decoder->decryptAndDecode(inputCaps, keyIDBuffer, ivBuffer, buffer,
            subSampleCount, subSamplesBuffer, cryptByteBlock, skipByteBlock);
    } else
        result = self->decoder->decrypt(inputCaps, keyIDBuffer, ivBuffer, buffer,
            subSampleCount, subSamplesBuffer, cryptByteBlock, skipByteBlock);

    g_mutex_unlock(&self->cdmAttachmentMutex);

    GstFlowReturn flowReturn;
    if (result == cdm::Status::kSuccess) {
        gst_buffer_remove_meta(buffer, reinterpret_cast<GstMeta*>(protectionMeta));
        flowReturn = GST_FLOW_OK;
    } else {
        GST_WARNING_OBJECT(self,
            "Decryption failed for %s (caps: %" GST_PTR_FORMAT ") status: %s",
            mediaType, inputCaps, cdm_status(result));
        switch (result) {
        case cdm::Status::kNoKey:
            GST_ELEMENT_ERROR(GST_ELEMENT_CAST(self), STREAM, DECRYPT_NOKEY, ("Decryption error, no key"), (NULL));
            flowReturn = GST_FLOW_CUSTOM_ERROR;
            break;
        case cdm::Status::kNeedMoreData:
        case cdm::Status::kDeferredInitialization:
            flowReturn = GST_FLOW_OK;
            break;
        default:
            flowReturn = GST_FLOW_NOT_SUPPORTED;
            break;
        };
    }

    return flowReturn;
}

static void createDecoder(SparkleBlobDecryptor* self)
{
    g_mutex_lock(&self->cdmAttachmentMutex);
    if (self->decoder) {
        g_mutex_unlock(&self->cdmAttachmentMutex);
        return;
    }
    self->decoder = new Decoder();
    g_cond_signal(&self->cdmAttachmentCondition);
    g_mutex_unlock(&self->cdmAttachmentMutex);
}

static gboolean sinkEventHandler(GstBaseTransform* trans, GstEvent* event)
{
    auto* self = SPKL_DECRYPTOR(trans);
    gboolean result = FALSE;
    gboolean forward = TRUE;

    switch (GST_EVENT_TYPE(event)) {
    case GST_EVENT_FLUSH_START: {
        auto* srcPad = GST_BASE_TRANSFORM_SRC_PAD(self);
        g_autoptr(GstCaps) outputCaps = gst_pad_get_current_caps(srcPad);
        if (!outputCaps)
            break;
        auto* structure = gst_caps_get_structure(outputCaps, 0);
        if (self->decoder)
            self->decoder->resetDecoder(gst_structure_get_name(structure));
        break;
    }
    case GST_EVENT_CUSTOM_DOWNSTREAM_OOB: {
        if (gst_event_has_name(event, "attempt-to-decrypt")) {
            GST_DEBUG_OBJECT(self, "Handling attempt-to-decrypt");
            createDecoder(self);
            result = TRUE;
            forward = FALSE;
            gst_event_unref(event);
        }
        break;
    }
    default:
        break;
    }

    if (forward)
        result = GST_BASE_TRANSFORM_CLASS(parent_class)->sink_event(trans, event);
    return result;
}

static GstStateChangeReturn changeState(GstElement* element,
    GstStateChange transition)
{
    auto* self = SPKL_DECRYPTOR(element);

    switch (transition) {
    case GST_STATE_CHANGE_READY_TO_PAUSED:
        self->shuttingDown = FALSE;
        break;
    case GST_STATE_CHANGE_PAUSED_TO_READY:
        GST_DEBUG_OBJECT(self, "PAUSED->READY");
        self->shuttingDown = TRUE;
        g_cond_signal(&self->cdmAttachmentCondition);
        break;
    default:
        break;
    }

    GstStateChangeReturn result = GST_ELEMENT_CLASS(parent_class)->change_state(element, transition);
    return result;
}

static void setContext(GstElement* element, GstContext* context)
{
    auto* self = SPKL_DECRYPTOR(element);

    if (gst_context_has_context_type(context, "drm-cdm-proxy")) {
        const GValue* value = gst_structure_get_value(
            gst_context_get_structure(context), "cdm-proxy");
        if (!G_VALUE_HOLDS_POINTER(value))
            return;

        auto* v = g_value_get_pointer(value);
        GST_DEBUG_OBJECT(self, "context value: %p", v);
        if (v) {
            createDecoder(self);
            return;
        }
    }

    GST_ELEMENT_CLASS(parent_class)->set_context(element, context);
}

static void spkl_decryptor_dispose(GObject* object)
{
    auto* self = SPKL_DECRYPTOR(object);

    if (self->decoder) {
        if (self->currentSrcCaps && !gst_caps_is_empty(self->currentSrcCaps)) {
            auto* structure = gst_caps_get_structure(self->currentSrcCaps, 0);
            const char* mediaType = gst_structure_get_name(structure);
            self->decoder->resetDecoder(mediaType);
        }
        delete self->decoder;
    }

    gst_clear_caps(&self->currentSrcCaps);
    g_cond_clear(&self->cdmAttachmentCondition);
    g_mutex_clear(&self->cdmAttachmentMutex);
}

static gboolean acceptCaps(GstBaseTransform* trans, GstPadDirection direction, GstCaps* caps)
{
    gboolean result = GST_BASE_TRANSFORM_CLASS(parent_class)->accept_caps(trans, direction, caps);

    if (result || direction == GST_PAD_SRC)
        return result;

    g_autoptr(GstCaps) srcPadTemplateCaps = gst_pad_get_pad_template_caps(GST_BASE_TRANSFORM_SRC_PAD(trans));
    result = gst_caps_can_intersect(caps, srcPadTemplateCaps);
    GST_TRACE_OBJECT(trans, "attempted to match %" GST_PTR_FORMAT " with the src pad template caps %" GST_PTR_FORMAT " to see if we can go passthrough mode, result %d",
        caps, srcPadTemplateCaps, result);

    return result;
}

static void spkl_decryptor_class_init(SparkleBlobDecryptorClass* klass)
{
    GObjectClass* gobjectClass = G_OBJECT_CLASS(klass);
    gobjectClass->dispose = spkl_decryptor_dispose;

    GstBaseTransformClass* baseTransformClass = GST_BASE_TRANSFORM_CLASS(klass);
    baseTransformClass->transform_ip = GST_DEBUG_FUNCPTR(transformInPlace);
    baseTransformClass->transform_caps = GST_DEBUG_FUNCPTR(transformCaps);
    baseTransformClass->transform_ip_on_passthrough = FALSE;
    baseTransformClass->sink_event = GST_DEBUG_FUNCPTR(sinkEventHandler);
    baseTransformClass->propose_allocation = GST_DEBUG_FUNCPTR(proposeAllocation);
    baseTransformClass->passthrough_on_same_caps = TRUE;
    baseTransformClass->accept_caps = GST_DEBUG_FUNCPTR(acceptCaps);

    GstElementClass* elementClass = GST_ELEMENT_CLASS(klass);
    gst_element_class_add_pad_template(
        elementClass, gst_static_pad_template_get(&sinkTemplate));
    gst_element_class_add_pad_template(elementClass,
        gst_static_pad_template_get(&srcTemplate));
    elementClass->change_state = GST_DEBUG_FUNCPTR(changeState);
    elementClass->set_context = GST_DEBUG_FUNCPTR(setContext);

    gst_element_class_set_static_metadata(
        elementClass, "Decrypt content encrypted using Widevine encryption",
        GST_ELEMENT_FACTORY_KLASS_DECRYPTOR,
        "Decrypts media that has been encrypted using Widevine encryption",
        "Sparkle-CDM Developers");
}
