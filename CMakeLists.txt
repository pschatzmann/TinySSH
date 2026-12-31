cmake_minimum_required(VERSION 3.16)
project(TinySSH VERSION 0.1.0 LANGUAGES C CXX)

include(FetchContent)

# TinyTLS is taken from the directory next to this one (the libraries folder of Arduino) if it
# is installed there, and from GitHub otherwise. Use -DFETCHCONTENT_SOURCE_DIR_TINYTLS=<path>
# for another location. Only the headers are needed, so its CMakeLists.txt is not used.
get_filename_component(TINYTLS_SIBLING ${CMAKE_CURRENT_SOURCE_DIR}/../TinyTLS ABSOLUTE)
if(NOT FETCHCONTENT_SOURCE_DIR_TINYTLS AND EXISTS ${TINYTLS_SIBLING}/src/tinytls/ed25519.h)
  set(FETCHCONTENT_SOURCE_DIR_TINYTLS ${TINYTLS_SIBLING} CACHE PATH "Location of TinyTLS" FORCE)
endif()
FetchContent_Declare(TinyTLS GIT_REPOSITORY https://github.com/pschatzmann/TinyTLS.git
  GIT_TAG v0.2.0 SOURCE_SUBDIR not-used)
FetchContent_MakeAvailable(TinyTLS)

# Header-only library target. It needs an Arduino API, e.g. the target arduino_emulator.
add_library(TinySSH INTERFACE)
add_library(TinySSH::TinySSH ALIAS TinySSH)
target_include_directories(TinySSH INTERFACE ${CMAKE_CURRENT_SOURCE_DIR}/src)
target_include_directories(TinySSH SYSTEM INTERFACE ${tinytls_SOURCE_DIR}/src)
target_compile_features(TinySSH INTERFACE cxx_std_11)

if(CMAKE_SOURCE_DIR STREQUAL PROJECT_SOURCE_DIR)
  set(TINYSSH_TOP_LEVEL ON)
else()
  set(TINYSSH_TOP_LEVEL OFF)
endif()
option(TINYSSH_BUILD_TESTS "Build the TinySSH tests" ${TINYSSH_TOP_LEVEL})
option(TINYSSH_BUILD_EXAMPLES "Build the TinySSH examples for the desktop" ${TINYSSH_TOP_LEVEL})

if(TINYSSH_BUILD_TESTS OR TINYSSH_BUILD_EXAMPLES)
  # The Arduino API on the desktop. HTTPS is switched off: it would add another TinyTLS version
  if(NOT TARGET arduino_emulator)
    set(USE_HTTPS OFF CACHE BOOL "Https support of the emulator" FORCE)
    FetchContent_Declare(arduino_emulator
      GIT_REPOSITORY https://github.com/pschatzmann/Arduino-Emulator.git GIT_TAG main)
    FetchContent_MakeAvailable(arduino_emulator)
  endif()
  find_package(Threads REQUIRED)
  add_library(tinyssh_desktop INTERFACE)
  target_link_libraries(tinyssh_desktop INTERFACE TinySSH arduino_emulator Threads::Threads)
  # The warnings of the emulator are not relevant here
  target_include_directories(tinyssh_desktop SYSTEM INTERFACE
    $<TARGET_PROPERTY:arduino_emulator,INTERFACE_INCLUDE_DIRECTORIES>)
  target_compile_definitions(tinyssh_desktop INTERFACE ARDUINO=10800)
endif()

if(TINYSSH_BUILD_EXAMPLES)
  add_subdirectory(examples)
endif()
if(TINYSSH_BUILD_TESTS)
  enable_testing()
  add_subdirectory(tests)
endif()
