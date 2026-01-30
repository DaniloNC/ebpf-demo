cmake_minimum_required(VERSION 3.16)
project(block_cidrs C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)

find_package(PkgConfig REQUIRED)
pkg_check_modules(LIBBPF REQUIRED libbpf)

if(CMAKE_SYSTEM_PROCESSOR MATCHES "x86_64|amd64")
    set(BPF_ARCH x86)
elseif(CMAKE_SYSTEM_PROCESSOR MATCHES "aarch64")
    set(BPF_ARCH arm64)
elseif(CMAKE_SYSTEM_PROCESSOR MATCHES "armv7")
    set(BPF_ARCH arm)
else()
    message(FATAL_ERROR "Unsupported architecture: ${CMAKE_SYSTEM_PROCESSOR}")
endif()

add_custom_command(
    OUTPUT block_cidrs.bpf.o
    COMMAND clang -g -O2 -target bpf -D__TARGET_ARCH_${BPF_ARCH}
            -I${LIBBPF_INCLUDE_DIRS}
            -c ${CMAKE_CURRENT_SOURCE_DIR}/block_cidrs.bpf.c
            -o ${CMAKE_CURRENT_BINARY_DIR}/block_cidrs.bpf.o
    DEPENDS block_cidrs.bpf.c
    VERBATIM
)

add_custom_target(bpf_obj ALL DEPENDS block_cidrs.bpf.o)

add_executable(block_cidrs block_cidrs.c)
add_dependencies(block_cidrs bpf_obj)

target_include_directories(block_cidrs PRIVATE ${LIBBPF_INCLUDE_DIRS})
target_link_libraries(block_cidrs PRIVATE ${LIBBPF_LIBRARIES} elf z)
