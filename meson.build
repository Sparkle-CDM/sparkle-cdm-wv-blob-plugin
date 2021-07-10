
project('sparkle-cdm-widevine-blob', 'cpp',
        version: '0.1.0',
        default_options: [ 'warning_level=2',
                           'cpp_std=c++17',
                           'buildtype=debugoptimized'
                         ],
       )

if add_languages('cpp', required: false)
  cpp = meson.get_compiler('cpp')
  code = '''
#include <optional>

int main(void) {
std::optional<int> foo;
return 0;
}
'''
  optional_ok = cpp.run(code, name: 'C++ optional').returncode() == 0
  if optional_ok == false
    add_project_arguments(['-DEXPERIMENTAL_OPTIONAL'], language: 'cpp')
  endif
endif

the_files = [
  'buffer.cpp',
  'common.cpp',
  'decoded_frame.cpp',
  'decoder.cpp',
  'decryptor.cpp',
  'decryptor_decoder.cpp',
  'fileio.cpp',
  'h264_parser.cpp',
  'input_buffer.cpp',
  'session.cpp',
  'system.cpp',
]

sources = []
foreach f: the_files
  sources += 'src' / f
endforeach

dependencies = [
  dependency('gmodule-2.0'),
  dependency('gstreamer-audio-1.0'),
  dependency('gstreamer-base-1.0'),
  dependency('gstreamer-codecparsers-1.0'),
  dependency('gstreamer-pbutils-1.0'),
  dependency('gstreamer-video-1.0'),
  dependency('sprkl-gst-1.0'),
]

shared_library('sparkle-cdm-widevine-blob',
  sources,
  dependencies: dependencies,
  install_dir: get_option('prefix') / get_option('libdir') / 'sparkle-cdm',
  install: true)
