cmake_minimum_required(VERSION 3.10)
project(sparkle-cdm-widevine-blob VERSION 0.1.0)
set(CMAKE_MODULE_PATH "${CMAKE_SOURCE_DIR}/cmake")
set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED True)

find_package(PkgConfig)
pkg_check_modules(GMODULE REQUIRED gmodule-2.0)
pkg_check_modules(GST REQUIRED gstreamer-1.0)
pkg_check_modules(GST_ALLOCATORS REQUIRED gstreamer-allocators-1.0)
pkg_check_modules(GST_BASE REQUIRED gstreamer-base-1.0)
pkg_check_modules(GST_AUDIO REQUIRED gstreamer-audio-1.0)
pkg_check_modules(GST_VIDEO REQUIRED gstreamer-video-1.0)
pkg_check_modules(GST_CODEC_PARSERS REQUIRED gstreamer-codecparsers-1.0)
pkg_check_modules(GST_PBUTILS REQUIRED gstreamer-pbutils-1.0)
pkg_check_modules(THUNDER REQUIRED thunder)
pkg_check_modules(SPRKL_GST REQUIRED sprkl-gst-1.0)

include(CheckCXXSymbolExists)
set(CMAKE_REQUIRED_LIBRARIES ocdm)
check_cxx_symbol_exists(opencdm_system_supported_robustness WPEFramework/ocdm/open_cdm.h HAS_OCDM_SUPPORTED_ROBUSTNESS)
if (HAS_OCDM_SUPPORTED_ROBUSTNESS)
  add_definitions(-DTHUNDER_HAS_OCDM_SUPPORTED_ROBUSTNESS=1)
else ()
  add_definitions(-DTHUNDER_HAS_OCDM_SUPPORTED_ROBUSTNESS=0)
endif ()

include(ExternalProject)
include(generate-patch-commands/GeneratePatchCommands)

generate_patch_commands(
	patch_commands USE_GIT_AM PATCHES
	"${CMAKE_CURRENT_SOURCE_DIR}/subprojects/packagefiles/*.patch"
)

ExternalProject_Add(chromium-cdm
  GIT_REPOSITORY "https://chromium.googlesource.com/chromium/cdm"
  GIT_TAG "d6c4e1ea4c8fc3dcd98ac3ab5a981f63067223a4"
  SOURCE_DIR "${CMAKE_SOURCE_DIR}/subprojects/chromium-cdm"
  PATCH_COMMAND git reset --hard ${git_tag}
	${patch_commands}
  INSTALL_COMMAND ""
)

file(GLOB SRC_FILES "src/*.cpp")
add_library(sparkle-cdm-widevine-blob SHARED ${SRC_FILES})
add_dependencies(sparkle-cdm-widevine-blob chromium-cdm)

target_include_directories(sparkle-cdm-widevine-blob PUBLIC
  ${GMODULE_INCLUDE_DIRS}
  ${GST_INCLUDE_DIRS}
  ${GST_ALLOCATORS_INCLUDE_DIRS}
  ${GST_BASE_INCLUDE_DIRS}
  ${GST_AUDIO_INCLUDE_DIRS}
  ${GST_VIDEO_INCLUDE_DIRS}
  ${GST_CODEC_PARSERS_INCLUDE_DIRS}
  ${GST_PBUTILS_INCLUDE_DIRS}
  ${THUNDER_INCLUDE_DIRS}
  ${SPRKL_GST_INCLUDE_DIRS}
  ${CMAKE_SOURCE_DIR}/subprojects/chromium-cdm
)
target_link_libraries(sparkle-cdm-widevine-blob
  ${GMODULE_LIBRARIES}
  ${GST_LIBRARIES}
  ${GST_ALLOCATORS_LIBRARIES}
  ${GST_BASE_LIBRARIES}
  ${GST_AUDIO_LIBRARIES}
  ${GST_VIDEO_LIBRARIES}
  ${GST_CODEC_PARSERS_LIBRARIES}
  ${GST_PBUTILS_LIBRARIES}
  ${THUNDER_LIBRARIES}
  ${SPRKL_GST_LDFLAGS} ${SPRKL_GST_LIBRARIES}
)

install(TARGETS sparkle-cdm-widevine-blob DESTINATION lib/sparkle-cdm)
