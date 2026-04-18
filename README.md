
# What is this?

This Sparkle-CDM plugin dynamically loads the Firefox Widevine GMP plugin and
exposes an OpenCDM interface wrapping calls to the underlying blob library.

This plugin does not download nor ships any blob. It is up to the end-user to
explicitely agree the Widevine licensing terms, download the blob file and place
it in `~/.cache/widevine/`. The Sparkle-CDM plugin expects the blob file to be
located at `~/.cache/widevine/libwidevinecdm.so`.

# Runtime notes

0. If using a local build of this plugin, don't forget to set the
   `WEBKIT_SPARKLE_CDM_MODULE_PATH` env var storing the absolute path to this
   plugin's .so file. Otherwise Sparkle-CDM will look for the plugin in
   `/usr/lib/sparkle-cdm`.
1. The WebProcess sandbox needs to be disabled for this to work.
2. Don't forget to enable the `encrypted-media` web-setting.

# Gathering debug logs

```shell
$ export GST_DEBUG="3,webkit*:9,sprkl*:9"
$ export GST_DEBUG_FILE=/path/to/gst.log
```
