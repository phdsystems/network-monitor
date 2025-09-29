# Network Monitor - User-Friendly UI

A simple, non-technical network monitoring tool that explains network activity in plain English.

## Features

- **Simple Language**: Converts technical packet data into understandable descriptions
  - "Visiting website: google.com" instead of "TCP SYN/ACK to 142.250.80.46:443"
  - "Streaming video from Netflix" instead of "QUIC protocol traffic"

- **Visual Dashboard**: 
  - Colorful charts showing what's using your network
  - Real-time activity feed
  - Important alerts in plain language

- **Categories**: Automatically groups traffic into:
  - Web Browsing
  - Video Streaming  
  - File Transfer
  - Email
  - Gaming
  - System operations

## Installation

```bash
# Install dependencies
make install

# Run the application (requires sudo for packet capture)
make run
```

## Usage

1. Open your browser to `http://localhost:5000`
2. Click "Start Monitoring" 
3. Watch your network activity in real-time

## Requirements

- Python 3.8+
- Root/admin privileges for packet capture
- Modern web browser

## How It Works

The app uses:
- **pyshark**: Captures network packets
- **Flask + SocketIO**: Real-time web interface
- **Chart.js**: Visual traffic breakdown

The backend analyzes packets and translates them into user-friendly descriptions, while the frontend displays everything with intuitive visuals.