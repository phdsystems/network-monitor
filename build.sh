#!/bin/bash

echo "Building Wireshark C++ core library..."

# Install system dependencies
echo "Installing system dependencies..."
sudo apt-get update
sudo apt-get install -y \
    libwireshark-dev \
    libpcap-dev \
    wireshark-dev \
    libglib2.0-dev \
    cmake \
    build-essential \
    python3-dev

# Create build directory
cd cpp
mkdir -p build
cd build

# Configure with CMake
echo "Configuring with CMake..."
cmake ..

# Build the library
echo "Building..."
make -j$(nproc)

# Install the Python module
echo "Installing Python module..."
make install

echo "Build complete! The wireshark_core module is now available."