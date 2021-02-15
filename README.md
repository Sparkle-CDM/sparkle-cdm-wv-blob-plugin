This Sparkle-CDM plugin dynamically loads the Firefox Widevine GMP plugin and
exposes an OpenCDM interface wrapping calls to the underlying blob library.

**Warning**: This plugin does not download nor ships any blob. It is up to the
end-user to explicitely agree the Widevine licensing terms, download the blob
file and place it in `~/.cache/widevine/`. The Sparkle-CDM plugin expects the
blob file to be located at `~/.cache/widevine/libwidevinecdm.so`.
