cmake_minimum_required(VERSION 3.24)
project(outbound_demo_agent LANGUAGES CXX)

if(NOT WIN32)
  message(FATAL_ERROR "The TCP snapshot agent requires Windows.")
endif()

include(FetchContent)
FetchContent_Declare(nlohmann_json
  URL https://github.com/nlohmann/json/releases/download/v3.11.3/json.tar.xz
  URL_HASH SHA256=d6c65aca6b1ed68e7a182f4757257b107ae403032760ed6ef121c9d55e81757d
  DOWNLOAD_EXTRACT_TIMESTAMP TRUE)
FetchContent_MakeAvailable(nlohmann_json)

add_executable(outbound-agent src/main.cpp src/capture.cpp src/uploader.cpp src/identity.cpp src/checkpoint.cpp src/network_trace.cpp src/event.cpp src/full_capture.cpp src/context_capture.cpp src/capture_status.cpp)
target_compile_features(outbound-agent PRIVATE cxx_std_17)
target_compile_definitions(outbound-agent PRIVATE WIN32_LEAN_AND_MEAN NOMINMAX _WIN32_WINNT=0x0A00)
target_link_libraries(outbound-agent PRIVATE nlohmann_json::nlohmann_json iphlpapi ws2_32 winhttp bcrypt advapi32 tdh)
if(MSVC)
  target_compile_options(outbound-agent PRIVATE /W4 /utf-8)
endif()

include(CTest)
if(BUILD_TESTING)
  add_executable(observations-test tests/observations.cpp)
  target_include_directories(observations-test PRIVATE src)
  target_compile_features(observations-test PRIVATE cxx_std_17)
  add_test(NAME observations COMMAND observations-test)
  add_executable(lifecycle-test tests/lifecycle.cpp src/full_capture.cpp src/checkpoint.cpp src/event.cpp src/uploader.cpp src/capture.cpp)
  target_include_directories(lifecycle-test PRIVATE src)
  target_compile_features(lifecycle-test PRIVATE cxx_std_17)
  target_compile_definitions(lifecycle-test PRIVATE WIN32_LEAN_AND_MEAN NOMINMAX _WIN32_WINNT=0x0A00)
  target_link_libraries(lifecycle-test PRIVATE nlohmann_json::nlohmann_json iphlpapi ws2_32 winhttp bcrypt)
  add_test(NAME lifecycle COMMAND lifecycle-test)
endif()
