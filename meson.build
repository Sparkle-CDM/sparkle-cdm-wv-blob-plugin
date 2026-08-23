
project(
  'sparkle-cdm-widevine-blob',
  'cpp',
  version: '0.1.0',
  default_options: [
    'warning_level=2',
    'cpp_std=c++20',
    'buildtype=debugoptimized',
  ],
)

the_files = [
  'buffer.cpp',
  'common.cpp',
  'decoded_frame.cpp',
  'decoder.cpp',
  'decryptor.cpp',
  'decryptor_decoder.cpp',
  'fileio.cpp',
  'h264_parser.cpp',
  'host.cpp',
  'input_buffer.cpp',
  'session.cpp',
  'system.cpp',
]

sources = []
foreach f : the_files
  sources += 'src' / f
endforeach

cdm_proj = subproject('chromium-cdm')
cdm_inc_dir = cdm_proj.get_variable('inc_dir')

thunder_dep = dependency('thunder')

dependencies = [
  dependency('gmodule-2.0'),
  dependency('gstreamer-audio-1.0'),
  dependency('gstreamer-base-1.0'),
  dependency('gstreamer-codecparsers-1.0'),
  dependency('gstreamer-pbutils-1.0'),
  dependency('gstreamer-video-1.0'),
  thunder_dep,
  dependency('sprkl-gst-1.0'),
]


compiler = meson.get_compiler('cpp')
if compiler.has_function(
  'opencdm_system_supported_robustness',
  prefix: '#include <open_cdm.h>',
  dependencies: thunder_dep,
)
  extra_cpp_args = ['-DTHUNDER_HAS_OCDM_SUPPORTED_ROBUSTNESS=1']
else
  extra_cpp_args = ['-DTHUNDER_HAS_OCDM_SUPPORTED_ROBUSTNESS=0']
endif

shared_library(
  'sparkle-cdm-widevine-blob',
  sources,
  cpp_args: extra_cpp_args,
  dependencies: dependencies,
  include_directories: [cdm_inc_dir],
  install_dir: get_option('prefix') / get_option('libdir') / 'sparkle-cdm',
  install: true,
)
