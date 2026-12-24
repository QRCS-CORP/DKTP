cmake_minimum_required(VERSION 3.21)
project(DKTP_Complete LANGUAGES C)

set(CMAKE_C_STANDARD 17)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)

if(NOT CMAKE_CONFIGURATION_TYPES AND NOT CMAKE_BUILD_TYPE)
    set(CMAKE_BUILD_TYPE Release CACHE STRING "Build type" FORCE)
endif()
if(MSVC)
    set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
endif()

include(FetchContent)
FetchContent_Declare(
    QSC
    GIT_REPOSITORY https://github.com/QRCS-CORP/QSC.git
    GIT_TAG master
)
FetchContent_MakeAvailable(QSC)

set(DKTP_CORE_SOURCES DKTP/dktp.c DKTP/kex.c DKTP/logger.c)
add_library(dktp STATIC DKTP/client.c ${DKTP_CORE_SOURCES})
target_include_directories(dktp PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}/DKTP")
target_compile_definitions(dktp PUBLIC DKTP_CONFIG_DILITHIUM_KYBER)
target_link_libraries(dktp PUBLIC qsc)

# The public distribution contains the native regression harness, not the
# former standalone Listener and Sender applications.
enable_testing()
add_executable(dktptest Tests/dktptest.c Tests/dktptest_client.c ${DKTP_CORE_SOURCES})
target_include_directories(dktptest PRIVATE DKTP Tests)
target_compile_definitions(dktptest PRIVATE DKTP_CONFIG_DILITHIUM_KYBER)
target_link_libraries(dktptest PRIVATE qsc)
if(MSVC)
    target_link_options(dktptest PRIVATE /STACK:16777216)
elseif(CMAKE_SYSTEM_NAME STREQUAL "Linux")
    target_compile_definitions(dktp PRIVATE _GNU_SOURCE)
    target_compile_definitions(dktptest PRIVATE _GNU_SOURCE)
endif()
add_test(NAME DILITHIUM_KYBER COMMAND dktptest)
set_tests_properties(DILITHIUM_KYBER PROPERTIES TIMEOUT 600 RUN_SERIAL TRUE)

foreach(target dktp dktptest)
    if(MSVC)
        target_compile_options(${target} PRIVATE /W4 /WX)
    else()
        target_compile_options(${target} PRIVATE -Wall -Wextra -Wpedantic -Werror)
    endif()
endforeach()
