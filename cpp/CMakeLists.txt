cmake_minimum_required(VERSION 3.10)
project(NetworkMonitorCore)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_POSITION_INDEPENDENT_CODE ON)

# Find required packages
find_package(PkgConfig REQUIRED)
pkg_check_modules(WIRESHARK REQUIRED wireshark)
pkg_check_modules(GLIB2 REQUIRED glib-2.0)

# Find Python and pybind11
find_package(Python3 COMPONENTS Interpreter Development REQUIRED)
find_package(pybind11 REQUIRED)

# Include directories
include_directories(
    ${WIRESHARK_INCLUDE_DIRS}
    ${GLIB2_INCLUDE_DIRS}
    ${CMAKE_CURRENT_SOURCE_DIR}/include
    /usr/include/wireshark
    /usr/include/wireshark/epan
    /usr/include/wireshark/wsutil
    /usr/include/wireshark/wiretap
)

# Source files
set(SOURCES
    src/packet_analyzer.cpp
    src/protocol_dissector.cpp
    src/stream_analyzer.cpp
    src/statistics_collector.cpp
    src/python_bindings.cpp
)

# Create the Python module
pybind11_add_module(wireshark_core ${SOURCES})

# Link libraries
target_link_libraries(wireshark_core PRIVATE
    ${WIRESHARK_LIBRARIES}
    ${GLIB2_LIBRARIES}
    pcap
    wireshark
    wiretap
    wsutil
)

# Compiler flags
target_compile_options(wireshark_core PRIVATE
    ${WIRESHARK_CFLAGS_OTHER}
    ${GLIB2_CFLAGS_OTHER}
    -Wall -Wextra -O2
)

# Installation
install(TARGETS wireshark_core
    LIBRARY DESTINATION ${CMAKE_CURRENT_SOURCE_DIR}/../backend
)