# DNS over HTTPS Proxy (dohproxy)

A lightweight (~1k LoC) macOS system tray application that encrypts your DNS queries using DNS over HTTPS (DoH).

![dohproxy menu bar interface](Screenshot-v1.0.png)

## What It Does

Typical DNS queries are unencrypted, allowing your ISP, network administrators, and savvy wifi peers to track your online activity. This application encrypts all DNS traffic through HTTPS, increasing your privacy and limiting observability.

The app runs in your menu bar and shows real-time statistics about DNS queries being processed.

## Features

- Encrypts DNS queries via DNS over HTTPS (DoH)
- System tray interface with live statistics
- Supports both UDP and TCP DNS inbound requests
- Optional automatic startup on login
- Uses Cloudflare's 1.1.1.1 over IPv4

## Requirements

- macOS 10.14 or later
- Administrator privileges for installation

## How It Works

The application uses a privilege-separated architecture:

- A system tray app provides the user interface
- A helper suid binary listens for DNS requests on 127.0.0.1:53
- DNS queries are forwarded to upstream DoH servers over HTTPS

## Usage

1. Launch the application from your Applications folder. A DNS icon appears in your menu bar showing the proxy status and query statistics.

2. Manually configure 127.0.0.1 as your DNS server in network settings or run the following after connecting to a wifi network for the first time:
    ```
    networksetup -setdnsservers Wi-Fi 127.0.0.1
    ```

## Building & Installation

Requires Go 1.24.4 or later:

```bash
make
sudo make install
```

## License

MIT License

Copyright (c) 2025 Binary Lattice
