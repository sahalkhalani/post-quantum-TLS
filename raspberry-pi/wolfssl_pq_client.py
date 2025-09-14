#!/usr/bin/env python3
"""
Post-Quantum TLS Client using wolfSSL for Raspberry Pi
Requires: wolfssl-py and necessary dependencies installed on the Raspberry Pi

This implementation creates a persistent TLS connection with post-quantum cryptography
support and retrieves data from an API continuously.

Usage:
  python3 wolfssl_pq_client.py --url https://api.example.com --interval 5000
"""

import argparse
import json
import logging
import signal
import sys
import time
from threading import Event

# These imports would work on an actual Raspberry Pi with wolfSSL installed
# For demonstration purposes, we're showing the imports that would be needed
try:
    import wolfssl
except ImportError:
    print("ERROR: wolfssl-py not found.")
    print("Please install it using: pip install wolfssl-py")
    print("You may also need to install wolfSSL library on your Raspberry Pi.")
    print("Visit https://www.wolfssl.com/documentation/manuals/wolfssl/chapter02.html for installation instructions.")
    sys.exit(1)

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s - %(name)s - %(levelname)s - %(message)s",
    handlers=[
        logging.FileHandler("pq_tls_client.log"),
        logging.StreamHandler()
    ]
)
logger = logging.getLogger("pq_tls_client")

# Global flag for handling termination
shutdown = Event()

class PQTLSClient:
    """Post-Quantum TLS Client using wolfSSL"""
    
    def __init__(self, api_url, refresh_interval=5000, verify_cert=True):
        """
        Initialize the PQ-TLS client
        
        Args:
            api_url (str): The API endpoint URL
            refresh_interval (int): Data refresh interval in milliseconds
            verify_cert (bool): Whether to verify server certificates
        """
        self.api_url = api_url
        self.refresh_interval = refresh_interval / 1000  # Convert to seconds
        self.verify_cert = verify_cert
        self.connection = None
        self.ctx = None
        
        # Initialize wolfSSL
        self._init_wolfssl()
        
    def _init_wolfssl(self):
        """Initialize wolfSSL with post-quantum settings"""
        logger.info("Initializing wolfSSL with post-quantum cryptography support")
        
        try:
            # Initialize wolfSSL
            wolfssl.wolfSSL_Init()
            
            # Create SSL context
            self.ctx = wolfssl.WOLFSSL_CTX_new(wolfssl.wolfTLSv1_3_client_method())
            if not self.ctx:
                raise Exception("Failed to create WOLFSSL_CTX")
            
            # Enable post-quantum KEMs
            # KYBER is a common post-quantum key exchange mechanism
            wolfssl.wolfSSL_CTX_UseKeyShare(self.ctx, wolfssl.WOLFSSL_ECC_X25519_KYBER_LEVEL1)
            
            # Load trusted CA certificates
            if self.verify_cert:
                if wolfssl.wolfSSL_CTX_load_system_CA_certs(self.ctx) != wolfssl.WOLFSSL_SUCCESS:
                    raise Exception("Failed to load CA certificates")
            else:
                logger.warning("Certificate verification disabled - NOT RECOMMENDED FOR PRODUCTION")
                wolfssl.wolfSSL_CTX_set_verify(self.ctx, wolfssl.WOLFSSL_VERIFY_NONE, None)
                
        except Exception as e:
            logger.error(f"Failed to initialize wolfSSL: {str(e)}")
            raise
    
    def connect(self):
        """Establish a persistent TLS connection"""
        try:
            logger.info(f"Connecting to {self.api_url}")
            
            # Parse URL to get host and port
            # In a real implementation, you would parse the URL properly
            # This is simplified for demonstration
            host = self.api_url.split("://")[1].split("/")[0]
            port = 443  # Default HTTPS port
            
            # Create a TCP socket and connect
            # (This is pseudo-code - actual implementation would use socket library)
            sock = wolfssl.socket()
            sock.connect((host, port))
            
            # Create SSL object and set FD
            self.connection = wolfssl.WOLFSSL_new(self.ctx)
            wolfssl.wolfSSL_set_fd(self.connection, sock.fileno())
            
            # Perform TLS handshake
            result = wolfssl.wolfSSL_connect(self.connection)
            if result != wolfssl.WOLFSSL_SUCCESS:
                err = wolfssl.wolfSSL_get_error(self.connection, result)
                raise Exception(f"TLS handshake failed with error code {err}")
            
            # Get connection info
            cipher = wolfssl.wolfSSL_get_cipher(self.connection)
            logger.info(f"Connected with cipher suite: {cipher}")
            
            # Check if post-quantum KEX was used
            if "KYBER" in cipher:
                logger.info("Post-quantum key exchange successful")
            else:
                logger.warning("Connection established but not using post-quantum algorithms")
            
            return True
            
        except Exception as e:
            logger.error(f"Connection failed: {str(e)}")
            self._cleanup()
            return False
    
    def fetch_data(self):
        """Fetch data from the API using the established TLS connection"""
        if not self.connection:
            logger.error("Cannot fetch data: No active connection")
            return None
        
        try:
            # Prepare HTTP request
            request = f"GET {self.api_url} HTTP/1.1\r\n"
            request += f"Host: {self.api_url.split('://')[1].split('/')[0]}\r\n"
            request += "Connection: keep-alive\r\n"  # Important for persistent connection
            request += "Accept: application/json\r\n"
            request += "\r\n"
            
            # Send request through TLS connection
            wolfssl.wolfSSL_write(self.connection, request.encode())
            
            # Read response
            response = b""
            buffer = bytearray(1024)
            while True:
                read = wolfssl.wolfSSL_read(self.connection, buffer, len(buffer))
                if read <= 0:
                    break
                response += buffer[:read]
                
                # Check if we've received a complete HTTP response
                if b"\r\n\r\n" in response and (
                    b"Content-Length: " in response or b"Transfer-Encoding: chunked" in response
                ):
                    if b"Content-Length: " in response:
                        # Get content length and check if we have the full response
                        header_end = response.find(b"\r\n\r\n") + 4
                        content_length_start = response.find(b"Content-Length: ") + 16
                        content_length_end = response[content_length_start:].find(b"\r\n") + content_length_start
                        content_length = int(response[content_length_start:content_length_end])
                        
                        if len(response) - header_end >= content_length:
                            break
                    else:
                        # Chunked encoding - more complex to handle
                        # For this demo, we'll just break if we receive enough data
                        if len(response) > 4096:
                            break
            
            # Process response to extract JSON data
            # In a real implementation, you would properly parse the HTTP response
            if b"\r\n\r\n" in response:
                body = response.split(b"\r\n\r\n", 1)[1]
                try:
                    # Parse JSON response
                    return json.loads(body)
                except json.JSONDecodeError:
                    logger.error("Failed to parse API response as JSON")
            
            return None
            
        except Exception as e:
            logger.error(f"Error fetching data: {str(e)}")
            return None
    
    def run(self):
        """Run the client with continuous data fetching"""
        if not self.connect():
            logger.error("Failed to establish connection. Exiting.")
            return
        
        logger.info(f"Starting continuous data fetch every {self.refresh_interval} seconds")
        
        try:
            while not shutdown.is_set():
                data = self.fetch_data()
                if data:
                    logger.info(f"Received data: {json.dumps(data, indent=2)}")
                else:
                    logger.warning("No data received or error occurred")
                    
                    # Try to reconnect if connection seems broken
                    if not self.connection:
                        logger.info("Attempting to reconnect...")
                        self.connect()
                
                # Wait for the next interval
                time.sleep(self.refresh_interval)
        
        except KeyboardInterrupt:
            logger.info("Interrupted by user")
        finally:
            self._cleanup()
    
    def _cleanup(self):
        """Clean up wolfSSL resources"""
        logger.info("Cleaning up resources")
        if self.connection:
            wolfssl.wolfSSL_free(self.connection)
            self.connection = None
        
        if self.ctx:
            wolfssl.WOLFSSL_CTX_free(self.ctx)
            self.ctx = None
            
        wolfssl.wolfSSL_Cleanup()

def signal_handler(signum, frame):
    """Handle termination signals"""
    logger.info(f"Received signal {signum}. Shutting down...")
    shutdown.set()

def main():
    """Main entry point"""
    parser = argparse.ArgumentParser(description="Post-Quantum TLS Client for Raspberry Pi")
    parser.add_argument("--url", required=True, help="API endpoint URL")
    parser.add_argument("--interval", type=int, default=5000, help="Refresh interval in milliseconds")
    parser.add_argument("--no-verify", action="store_true", help="Disable certificate verification (not recommended)")
    args = parser.parse_args()
    
    # Register signal handlers for graceful shutdown
    signal.signal(signal.SIGINT, signal_handler)
    signal.signal(signal.SIGTERM, signal_handler)
    
    client = PQTLSClient(
        api_url=args.url, 
        refresh_interval=args.interval,
        verify_cert=not args.no_verify
    )
    
    client.run()

if __name__ == "__main__":
    main()