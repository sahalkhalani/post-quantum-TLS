# Post-Quantum TLS Client for Raspberry Pi

This implementation creates a persistent TLS connection with post-quantum cryptography support for Raspberry Pi. It establishes a secure connection that remains open and continuously retrieves data from an API endpoint.

## Features

- Post-quantum key exchange using KYBER (implemented in wolfSSL)
- Persistent TLS connection that stays open for continuous data retrieval
- Robust error handling and automatic reconnection
- Configurable refresh interval and certificate verification
- Comprehensive logging

## Requirements

- Raspberry Pi (any model) with Python 3.6+
- wolfSSL library installed on the Raspberry Pi
- wolfSSL-py Python bindings

## Installation

1. Install wolfSSL on your Raspberry Pi:

```bash
# Install build dependencies
sudo apt-get update
sudo apt-get install -y git autoconf automake libtool make

# Clone and build wolfSSL
git clone https://github.com/wolfSSL/wolfssl.git
cd wolfssl

# Configure with post-quantum support
./autogen.sh
./configure --enable-opensslall --enable-opensslextra --enable-keygen --enable-certgen \
            --enable-certreq --enable-psk --enable-hkdf --enable-kyber --enable-aes-keywrap

# Build and install
make
sudo make install

# Update linker cache
sudo ldconfig
```

2. Install wolfSSL-py Python bindings:

```bash
pip install wolfssl-py
```

## Usage

Run the client with the following command:

```bash
python3 wolfssl_pq_client.py --url https://your-api-endpoint.com/data --interval 5000
```

### Command Line Options

- `--url`: The API endpoint URL (required)
- `--interval`: Refresh interval in milliseconds (default: 5000)
- `--no-verify`: Disable certificate verification (not recommended for production)

## How It Works

1. The client initializes wolfSSL with post-quantum cryptography support
2. It establishes a TLS connection to the specified API endpoint
3. The connection remains persistent (using HTTP keep-alive)
4. Data is fetched at regular intervals defined by the refresh interval
5. The client handles errors and automatically reconnects if the connection is lost

## Security Considerations

- This implementation uses KYBER for post-quantum key exchange
- Certificate verification is enabled by default and should not be disabled in production
- The connection uses TLS 1.3 with post-quantum extensions
- All data is transmitted securely through the encrypted TLS channel

## Logs

Logs are written to both the console and `pq_tls_client.log` file in the same directory.

## Troubleshooting

If you encounter issues:

1. Ensure wolfSSL is properly installed with post-quantum support
2. Check that the API endpoint is accessible from the Raspberry Pi
3. Verify network connectivity and firewall settings
4. Examine the log file for detailed error messages