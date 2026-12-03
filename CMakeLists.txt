cmake_minimum_required(VERSION 3.16)

project(packet_inspector
        VERSION 0.1.0
        LANGUAGES C
)

# C language configuration
set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)

# Export compile commands for tooling
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

# ---------------------------------------
# Library
# ---------------------------------------

add_library(packet_inspector STATIC
        src/core/version.c
)

target_include_directories(packet_inspector
        PUBLIC
        ${PROJECT_SOURCE_DIR}/include
)

# ---------------------------------------
# Compiler warnings
# ---------------------------------------

function(enable_project_warnings target)

    if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")

        target_compile_options(${target}
                PRIVATE
                -Wall
                -Wextra
                -Wpedantic
                -Wconversion
                -Wshadow
        )

    endif()

endfunction()

enable_project_warnings(packet_inspector)

# ---------------------------------------
# CLI application
# ---------------------------------------

add_executable(packet-inspector
        app/main.c
)

target_link_libraries(packet-inspector
        PRIVATE
        packet_inspector
)

enable_project_warnings(packet-inspector)

# ---------------------------------------
# Testing
# ---------------------------------------

include(CTest)

if(BUILD_TESTING)

    add_executable(test_version
            tests/unit/test_version.c
            tests/unit/test_version.c
    )

    target_link_libraries(test_version
            PRIVATE
            packet_inspector
    )

    enable_project_warnings(test_version)

    add_test(
            NAME version_api
            COMMAND test_version
    )

endif()