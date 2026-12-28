cmake_minimum_required(VERSION 3.16)
project(KrysoboyAVSW LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

add_executable(Krysoboy
    src/main.cpp
    src/Signature.cpp
    src/Heuristic.cpp
    src/Network.cpp
)
target_include_directories(Krysoboy PRIVATE include)

# Stable runtime paths: independent of Visual Studio's working directory.
file(TO_CMAKE_PATH "${CMAKE_CURRENT_SOURCE_DIR}/benchmark-data/small_100"
     KRYSOBOY_DEFAULT_TEST_DIR)
file(TO_CMAKE_PATH "${CMAKE_CURRENT_BINARY_DIR}/signatures.db"
     KRYSOBOY_DEFAULT_SIGNATURE_DB)
target_compile_definitions(Krysoboy PRIVATE
    KRYSOBOY_DEFAULT_TEST_DIR="${KRYSOBOY_DEFAULT_TEST_DIR}"
    KRYSOBOY_DEFAULT_SIGNATURE_DB="${KRYSOBOY_DEFAULT_SIGNATURE_DB}"
)

if(WIN32)
    target_link_libraries(Krysoboy PRIVATE wintrust crypt32 psapi)

    option(KRYSOBOY_ENABLE_NPCAP "Enable live packet capture through Npcap" ON)
    set(NPCAP_SDK_ROOT "" CACHE PATH "Root directory of the Npcap SDK (for example C:/WpdPack)")

    if(KRYSOBOY_ENABLE_NPCAP)
        find_path(NPCAP_INCLUDE_DIR
            NAMES pcap.h
            HINTS
                "${NPCAP_SDK_ROOT}/Include"
                "$ENV{NPCAP_SDK_ROOT}/Include"
                "C:/WpdPack/Include"
                "C:/Program Files/Npcap/SDK/Include"
        )
        find_library(NPCAP_WPCAP_LIBRARY
            NAMES wpcap
            HINTS
                "${NPCAP_SDK_ROOT}/Lib/x64"
                "${NPCAP_SDK_ROOT}/Lib"
                "$ENV{NPCAP_SDK_ROOT}/Lib/x64"
                "C:/WpdPack/Lib/x64"
                "C:/WpdPack/Lib"
        )
        if(NPCAP_INCLUDE_DIR AND NPCAP_WPCAP_LIBRARY)
            target_include_directories(Krysoboy PRIVATE "${NPCAP_INCLUDE_DIR}")
            target_link_libraries(Krysoboy PRIVATE
                "${NPCAP_WPCAP_LIBRARY}"
                ws2_32
            )
            target_compile_definitions(Krysoboy PRIVATE KRYSOBOY_WITH_PCAP=1)
            if(MSVC)
                target_link_options(Krysoboy PRIVATE "/DELAYLOAD:wpcap.dll")
                target_link_libraries(Krysoboy PRIVATE delayimp)
            endif()
            message(STATUS "Krysoboy network capture: Npcap enabled")
        else()
            message(WARNING
                "Npcap SDK not found. Krysoboy will build, but live network capture "
                "will be disabled. Set -DNPCAP_SDK_ROOT=<Npcap SDK root>."
            )
        endif()
    endif()
endif()

if(MSVC)
    target_compile_options(Krysoboy PRIVATE /W4 /permissive- /utf-8)
else()
    target_compile_options(Krysoboy PRIVATE -Wall -Wextra -Wpedantic)
endif()

# Copy the sample signature database to the build directory.
if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/signatures.db")
    configure_file(signatures.db signatures.db COPYONLY)
elseif(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/signatures.db.example")
    configure_file(signatures.db.example signatures.db COPYONLY)
endif()
