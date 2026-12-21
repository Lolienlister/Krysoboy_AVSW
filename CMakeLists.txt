cmake_minimum_required(VERSION 3.16)
project(KrysoboySignatureModule LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

add_executable(Krysoboy
    src/main.cpp
    src/Signature.cpp
    src/Heuristic.cpp
)
target_include_directories(Krysoboy PRIVATE include)

if(WIN32)
    target_link_libraries(Krysoboy PRIVATE wintrust crypt32)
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
