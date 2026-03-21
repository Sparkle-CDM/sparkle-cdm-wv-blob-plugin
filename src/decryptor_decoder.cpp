
#include "decryptor_decoder.h"

#include "common.h"

GST_DEBUG_CATEGORY_STATIC(spkl_decryptor_decoder_debug_category);
#define GST_CAT_DEFAULT spkl_decryptor_decoder_debug_category

#define spkl_decryptor_decoder_parent_class parent_class
G_DEFINE_TYPE_WITH_CODE(
    SparkleDecryptorDecoder, spkl_decryptor_decoder, GST_TYPE_BIN,
    GST_DEBUG_CATEGORY_INIT(spkl_decryptor_decoder_debug_category,
        "sprklwvdecryptordec", 0,
        "Sparkle CDM decryptor bin"););

static GstStaticPadTemplate sinkTemplate = GST_STATIC_PAD_TEMPLATE(
    "sink", GST_PAD_SINK, GST_PAD_ALWAYS,
    GST_STATIC_CAPS(
        "application/x-cenc, original-media-type=(string)video/x-h264, "
        "protection-system=(string)" WIDEVINE_UUID ";"
        "application/x-cenc, original-media-type=(string)video/x-av1, "
        "protection-system=(string)" WIDEVINE_UUID ";"
        "application/x-cenc, original-media-type=(string)video/x-vp9, "
        "protection-system=(string)" WIDEVINE_UUID ";"
        "application/x-cbcs, original-media-type=(string)video/x-h264, "
        "protection-system=(string)" WIDEVINE_UUID ";"
        "application/x-cbcs, original-media-type=(string)video/x-vp9, "
        "protection-system=(string)" WIDEVINE_UUID ";"
        //    "application/x-cenc, original-media-type=(string)audio/mpeg,
        //    protection-system=(string)" WIDEVINE_UUID ";"
        ));

static GstStaticPadTemplate srcTemplate = GST_STATIC_PAD_TEMPLATE(
    "src", GST_PAD_SRC, GST_PAD_ALWAYS,
    GST_STATIC_CAPS("video/x-raw, format=(string)I420;"));

static void exposePad(SparkleDecryptorDecoder* self, GstPad* pad)
{
    g_autoptr(GstPad) currentTarget = gst_ghost_pad_get_target(GST_GHOST_PAD_CAST(self->ghostSrcPad));
    if (currentTarget == pad)
        return;

    g_autoptr(GstCaps) caps = gst_pad_get_current_caps(pad);
    GST_DEBUG_OBJECT(
        self, "Ghosting pad %" GST_PTR_FORMAT " (caps %" GST_PTR_FORMAT ")", pad,
        caps);
    if (!gst_ghost_pad_set_target(GST_GHOST_PAD_CAST(self->ghostSrcPad), pad)) {
        GST_ERROR_OBJECT(self, "failed to set ghost pad target to %" GST_PTR_FORMAT,
            pad);
        return;
    }

    if (!gst_pad_is_active(self->ghostSrcPad))
        gst_pad_set_active(self->ghostSrcPad, TRUE);
}

static void spkl_decryptor_decoder_init(SparkleDecryptorDecoder* self)
{
    self->decryptor = gst_element_factory_make("sprklwvblobdecryptor", nullptr);
    gst_bin_add(GST_BIN_CAST(self), self->decryptor);

    self->ghostSrcPad = gst_ghost_pad_new_no_target_from_template(
        "src", gst_static_pad_template_get(&srcTemplate));
    self->ghostSinkPad = gst_ghost_pad_new_no_target_from_template(
        "sink", gst_static_pad_template_get(&sinkTemplate));

    g_autoptr(GstPad) decryptorSinkPad = gst_element_get_static_pad(self->decryptor, "sink");
    gst_ghost_pad_set_target(GST_GHOST_PAD(self->ghostSinkPad), decryptorSinkPad);

    gst_pad_set_active(self->ghostSinkPad, TRUE);
    gst_element_add_pad(GST_ELEMENT_CAST(self), self->ghostSinkPad);

    gst_element_add_pad(GST_ELEMENT_CAST(self), self->ghostSrcPad);

    gst_pad_add_probe(
        self->ghostSinkPad, GST_PAD_PROBE_TYPE_BLOCK_DOWNSTREAM,
        [](GstPad* pad, GstPadProbeInfo* info, gpointer userData) {
            auto* self = SPKL_DECRYPTOR_DECODER(userData);

            if (!GST_IS_BUFFER(info->data))
                return GST_PAD_PROBE_PASS;

            auto* buffer = gst_pad_probe_info_get_buffer(info);
            auto* protectionMeta = reinterpret_cast<GstProtectionMeta*>(
                gst_buffer_get_protection_meta(buffer));
            if (protectionMeta) {
                g_autoptr(GstCaps) caps = gst_pad_get_current_caps(pad);
                auto* structure = gst_caps_get_structure(caps, 0);
                const char* mediaType = gst_structure_get_string(structure, "original-media-type");

                GST_TRACE_OBJECT(self, "The media type is %s", mediaType);
                if (g_str_has_prefix(mediaType, "audio")) {
                    GST_TRACE_OBJECT(
                        self, "Processing protected audio frames, skip CDM decode");
                    return GST_PAD_PROBE_PASS;
                }

                g_autoptr(GstPad) decryptorSrcPad = gst_element_get_static_pad(self->decryptor, "src");
                if (self->decodebin) {
                    GST_DEBUG_OBJECT(
                        self, "Switched to protected buffers, decoding with CDM");
                    gst_element_set_locked_state(self->decodebin, true);
                    gst_element_set_state(self->decodebin, GST_STATE_NULL);

                    g_autoptr(GstPad) decodebinSinkPad = gst_element_get_static_pad(self->decodebin, "sink");
                    gst_pad_unlink(decryptorSrcPad, decodebinSinkPad);
                    gst_bin_remove(GST_BIN_CAST(self), self->decodebin);
                    self->decodebin = nullptr;
                }
                exposePad(self, decryptorSrcPad);

            } else if (!self->decodebin) {
                self->decodebin = gst_element_factory_make("decodebin", nullptr);
                if (self->decodebin) {
                    GST_DEBUG_OBJECT(
                        self,
                        "Switched to un-protected buffers, decoding with decodebin");
                    g_signal_connect(self->decodebin, "pad-added",
                        G_CALLBACK(+[](GstElement*, GstPad* srcPad,
                                        SparkleDecryptorDecoder* self) {
                            exposePad(self, srcPad);
                        }),
                        self);
                    gst_bin_add(GST_BIN_CAST(self), self->decodebin);
                    gst_element_sync_state_with_parent(self->decodebin);
                    gst_element_link(self->decryptor, self->decodebin);
                }
            }
            return GST_PAD_PROBE_PASS;
        },
        self, nullptr);
}

static void spkl_decryptor_decoder_class_init(
    SparkleDecryptorDecoderClass* klass)
{
    GstElementClass* elementClass = GST_ELEMENT_CLASS(klass);

    gst_element_class_add_pad_template(
        elementClass, gst_static_pad_template_get(&sinkTemplate));
    gst_element_class_add_pad_template(elementClass,
        gst_static_pad_template_get(&srcTemplate));
    gst_element_class_set_static_metadata(
        elementClass,
        "Bin to manage switching decoders for the Widevine CDM blob",
        "Decryptor/Decoder",
        "Decrypts media that has been encrypted using Widevine encryption",
        "Sparkle-CDM Developers");
}

bool spkl_decryptor_decoder_decoding_protected_frames(
    SparkleDecryptorDecoder* self)
{
    return !self->decodebin;
}
