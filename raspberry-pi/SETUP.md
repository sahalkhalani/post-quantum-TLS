# Post-Quantum TLS Setup Guide

This guide explains how to set up and run the post-quantum TLS client and server implementation.

## Prerequisites

1. Install wolfSSL with post-quantum support:
```bash
# Install build dependencies
sudo apt-get update
sudo apt-get install -y git autoconf automake libtool make python3-dev python3-pip

# Clone wolfSSL and wolfSSL-py
git clone https://github.com/wolfSSL/wolfssl.git
git clone https://github.com/wolfSSL/wolfssl-py.git

# Build and install wolfSSL
cd wolfssl && \
bash ./autogen.sh && \
./configure --host=arm-linux-gnueabihf --enable-shared --enable-opensslall --enable-opensslextra --enable-keygen --disable-asm \
           --enable-certgen --enable-certreq --enable-psk --enable-hkdf --enable-kyber --enable-sni && \

make clean && \
make && \
sudo make install && \
sudo ldconfig

python3 -m venv wolfssl-env
source wolfssl-env/bin/activate


# Build and install wolfSSL-py
cd ../wolfssl-py
python -m pip install --upgrade pip setuptools wheel cffi
export USE_LOCAL_WOLFSSL=1
export WOLFSSL_DIR=/usr/local
python -m pip install -e . --use-pep517
```

## Generate Test Certificates

For testing purposes, generate self-signed certificates:

```bash
# Generate private key
openssl genpkey -algorithm RSA -out server.key

# Generate self-signed certificate
openssl req -new -x509 -key server.key -out server.crt -days 365 -subj "/C=US/ST=State/L=City/O=Organization/CN=localhost"
```

## Running the Server
cd ..
1. Start the server:
```bash
python3 ./raspberry-pi/wolfssl_pq_server.py --cert server.crt --key server.key --port 4433
```

The server will listen on all interfaces (0.0.0.0) on port 4433 by default.

## Running the Client

1. Start the client:
```bash
python3 ./raspberry-pi/wolfssl_pq_client.py --url https://localhost:4433/data --interval 5000
```

Options:
- `--url`: API endpoint URL
- `--interval`: Refresh interval in milliseconds (default: 5000)
- `--no-verify`: Disable certificate verification (for testing only)

## Running the Web Interface

1. Install Node.js dependencies:
```bash
npm install
```

2. Start the development server:
```bash
npm run dev
```

The web interface will be available at the provided local URL.

## Production Deployment

For production:

1. Build the web interface:
```bash
npm run build
```

2. Configure proper SSL certificates for the server

3. Update firewall rules to allow traffic on port 4433

4. Run the server and client with appropriate security settings:
```bash
# Server
python3 wolfssl_pq_server.py --cert /path/to/cert.pem --key /path/to/key.pem --port 4433

# Client
python3 wolfssl_pq_client.py --url https://your-server:4433/data --interval 5000
```
```