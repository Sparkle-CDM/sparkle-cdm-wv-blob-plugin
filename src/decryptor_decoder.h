
#pragma once

#include <glib.h>
#include <gst/gst.h>

G_BEGIN_DECLS

#define SPKL_TYPE_BLOB_DECRYPTOR_DECODER (spkl_decryptor_decoder_get_type())
#define SPKL_DECRYPTOR_DECODER(obj)                                      \
    (G_TYPE_CHECK_INSTANCE_CAST((obj), SPKL_TYPE_BLOB_DECRYPTOR_DECODER, \
        SparkleDecryptorDecoder))
#define SPKL_DECRYPTOR_DECODER_CLASS(klass)                             \
    (G_TYPE_CHECK_CLASS_CAST((klass), SPKL_TYPE_BLOB_DECRYPTOR_DECODER, \
        SparkleDecryptorDecoderClass))
#define SPKL_IS_DECRYPTOR_DECODER(obj) \
    (G_TYPE_CHECK_INSTANCE_TYPE((obj), SPKL_TYPE_BLOB_DECRYPTOR_DECODER))

GType spkl_decryptor_decoder_get_type(void);

struct SparkleDecryptorDecoder {
    GstBin parent;

    GstElement* decryptor;
    GstElement* decodebin;
    GstPad* ghostSinkPad;
    GstPad* ghostSrcPad;
};

struct SparkleDecryptorDecoderClass {
    GstBinClass parentClass;
};

bool spkl_decryptor_decoder_decoding_protected_frames(SparkleDecryptorDecoder*);

G_END_DECLS
