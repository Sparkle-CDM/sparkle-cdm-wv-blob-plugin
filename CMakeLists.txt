cmake_minimum_required(VERSION 3.10)
project(sparkle-cdm-widevine-blob VERSION 0.1.0)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED True)
set(CMAKE_BUILD_TYPE Release)

set(CMAKE_CXX_FLAGS "${CMAKE_CXX_FLAGS} -stdlib=libc++")
set(CMAKE_EXE_LINKER_FLAGS "${CMAKE_EXE_LINKER_FLAGS} -stdlib=libc++ -lc++abi")

find_package(PkgConfig)
pkg_check_modules(GMODULE REQUIRED gmodule-2.0)
pkg_check_modules(GST REQUIRED gstreamer-1.0)
pkg_check_modules(GST_BASE REQUIRED gstreamer-base-1.0)
pkg_check_modules(GST_AUDIO REQUIRED gstreamer-audio-1.0)
pkg_check_modules(GST_VIDEO REQUIRED gstreamer-video-1.0)
pkg_check_modules(GST_CODEC_PARSERS REQUIRED gstreamer-codecparsers-1.0)
pkg_check_modules(GST_PBUTILS REQUIRED gstreamer-pbutils-1.0)
pkg_check_modules(THUNDER REQUIRED thunder)
pkg_check_modules(SPRKL_GST REQUIRED sprkl-gst-1.0)

file(GLOB SRC_FILES "src/*.cpp")
add_library(sparkle-cdm-widevine-blob SHARED ${SRC_FILES})

target_include_directories(sparkle-cdm-widevine-blob PUBLIC
  ${GMODULE_INCLUDE_DIRS}
  ${GST_INCLUDE_DIRS}
  ${GST_BASE_INCLUDE_DIRS}
  ${GST_AUDIO_INCLUDE_DIRS}
  ${GST_VIDEO_INCLUDE_DIRS}
  ${GST_CODEC_PARSERS_INCLUDE_DIRS}
  ${GST_PBUTILS_INCLUDE_DIRS}
  ${THUNDER_INCLUDE_DIRS}
  ${SPRKL_GST_INCLUDE_DIRS}
)
target_link_libraries(sparkle-cdm-widevine-blob
  ${GMODULE_LIBRARIES}
  ${GST_LIBRARIES}
  ${GST_BASE_LIBRARIES}
  ${GST_AUDIO_LIBRARIES}
  ${GST_VIDEO_LIBRARIES}
  ${GST_CODEC_PARSERS_LIBRARIES}
  ${GST_PBUTILS_LIBRARIES}
  ${THUNDER_LIBRARIES}
  ${SPRKL_GST_LDFLAGS} ${SPRKL_GST_LIBRARIES}
)

install(TARGETS sparkle-cdm-widevine-blob DESTINATION lib/sparkle-cdm)
