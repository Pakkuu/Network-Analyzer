cmake_minimum_required(VERSION 3.15)
project(NetworkAnalyzer VERSION 1.0.0 LANGUAGES CXX)

# Set C++ standard
set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

# Compiler flags
set(CMAKE_CXX_FLAGS "${CMAKE_CXX_FLAGS} -Wall -Wextra")
set(CMAKE_CXX_FLAGS_RELEASE "-O3")

# Include directories
include_directories(${PROJECT_SOURCE_DIR}/include)

# Find libpcap
find_library(PCAP_LIBRARY pcap REQUIRED)
if(NOT PCAP_LIBRARY)
    message(FATAL_ERROR "libpcap not found. Please install Xcode Command Line Tools.")
endif()

# Source files
file(GLOB SOURCES "src/*.cpp")

# Executable
add_executable(network_monitor ${SOURCES})

# Link libraries
target_link_libraries(network_monitor ${PCAP_LIBRARY})

# Set output directory
set_target_properties(network_monitor PROPERTIES
    RUNTIME_OUTPUT_DIRECTORY ${PROJECT_SOURCE_DIR}
)
