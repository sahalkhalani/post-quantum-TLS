#!/usr/bin/env python3
"""
Post-Quantum TLS Server using wolfSSL
Implements a secure server with post-quantum cryptography support using wolfSSL
"""

import argparse
import json
import logging
import signal
import sys
from datetime import datetime
from threading import Event
from ctypes import CDLL, c_void_p, c_char_p

try:
    import wolfssl
except ImportError:
    print("ERROR: wolfssl-py not found.")
    print("Please install it using: pip install wolfssl-py")
    sys.exit(1)

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s - %(name)s - %(levelname)s - %(message)s",
    handlers=[
        logging.FileHandler("pq_tls_server.log"),
        logging.StreamHandler()
    ]
)
logger = logging.getLogger("pq_tls_server")

# Global flag for handling termination
shutdown = Event()


lib = CDLL("/usr/local/lib/libwolfssl.so")

class PQTLSServer:
    """Post-Quantum TLS Server implementation"""
    
    def __init__(self, host='0.0.0.0', port=4433, cert_file=None, key_file=None):
        """
        Initialize the PQ-TLS server
        
        Args:
            host (str): Host to bind to
            port (int): Port to listen on
            cert_file (str): Path to server certificate
            key_file (str): Path to server private key
        """
        self.host = host
        self.port = port
        self.cert_file = cert_file
        self.key_file = key_file
        self.ctx = None
        
        # Initialize wolfSSL
        self._init_wolfssl()
        
    def _init_wolfssl(self):
        """Initialize wolfSSL with post-quantum settings"""
        try:
            # Initialize wolfSSL
            lib.wolfSSL_Init()
            
            # Create SSL context
            self.ctx = lib.wolfSSL_CTX_new(lib.wolfTLSv1_3_server_method())
            if not self.ctx:
                raise Exception("Failed to create WOLFSSL_CTX")
            
            # Enable post-quantum KEMs
            lib.wolfSSL_CTX_UseKeyShare(self.ctx, lib.WOLFSSL_ECC_X25519_KYBER_LEVEL1)
            
            # Load certificates
            if lib.wolfSSL_CTX_use_certificate_file(
                self.ctx, self.cert_file, lib.WOLFSSL_FILETYPE_PEM
            ) != lib.WOLFSSL_SUCCESS:
                raise Exception("Failed to load server certificate")
                
            if lib.wolfSSL_CTX_use_PrivateKey_file(
                self.ctx, self.key_file, lib.WOLFSSL_FILETYPE_PEM
            ) != lib.WOLFSSL_SUCCESS:
                raise Exception("Failed to load server private key")
                
        except Exception as e:
            logger.error(f"Failed to initialize wolfSSL: {str(e)}")
            raise
    
    def generate_response(self):
        """Generate sample response data"""
        return {
            "status": "success",
            "sensor_data": {
                "temperature": 23.5,
                "humidity": 45.2,
                "pressure": 1013.2
            },
            "timestamp": datetime.now().isoformat(),
            "connection_info": {
                "cipher_suite": "TLS_KYBER_WITH_AES_256_GCM_SHA384",
                "version": "TLS 1.3 (with PQ extensions)",
                "security_level": "Post-Quantum"
            }
        }
    
    def handle_client(self, ssl):
        """Handle client connection"""
        try:
            while not shutdown.is_set():
                # Read client request
                request = lib.wolfSSL_read(ssl, 1024)
                if not request:
                    break
                
                # Generate response
                response_data = self.generate_response()
                response = (
                    "HTTP/1.1 200 OK\r\n"
                    "Content-Type: application/json\r\n"
                    "Connection: keep-alive\r\n"
                    "\r\n"
                    f"{json.dumps(response_data)}"
                )
                
                # Send response
                lib.wolfSSL_write(ssl, response.encode())
                
        except Exception as e:
            logger.error(f"Error handling client: {str(e)}")
        finally:
            lib.wolfSSL_shutdown(ssl)
            lib.wolfSSL_free(ssl)
    
    def run(self):
        """Run the server"""
        try:
            # Create TCP socket
            sock = lib.socket()
            sock.bind((self.host, self.port))
            sock.listen(5)
            
            logger.info(f"Server listening on {self.host}:{self.port}")
            
            while not shutdown.is_set():
                # Accept client connection
                client, addr = sock.accept()
                logger.info(f"Client connected from {addr}")
                
                # Create SSL object
                ssl = lib.WOLFSSL_new(self.ctx)
                lib.wolfSSL_set_fd(ssl, client.fileno())
                
                try:
                    # Perform TLS handshake
                    result = lib.wolfSSL_accept(ssl)
                    if result != lib.WOLFSSL_SUCCESS:
                        err = lib.wolfSSL_get_error(ssl, result)
                        raise Exception(f"TLS handshake failed with error code {err}")
                    
                    # Get connection info
                    cipher = lib.wolfSSL_get_cipher(ssl)
                    logger.info(f"Connection established with cipher suite: {cipher}")
                    
                    # Handle client in the same thread (for simplicity)
                    self.handle_client(ssl)
                    
                except Exception as e:
                    logger.error(f"Error handling connection: {str(e)}")
                    lib.wolfSSL_free(ssl)
                
        except Exception as e:
            logger.error(f"Server error: {str(e)}")
        finally:
            self._cleanup()
    
    def _cleanup(self):
        """Clean up wolfSSL resources"""
        logger.info("Cleaning up resources")
        if self.ctx:
            lib.WOLFSSL_CTX_free(self.ctx)
            self.ctx = None
        lib.wolfSSL_Cleanup()

def signal_handler(signum, frame):
    """Handle termination signals"""
    logger.info(f"Received signal {signum}. Shutting down...")
    shutdown.set()

def main():
    """Main entry point"""
    parser = argparse.ArgumentParser(description="Post-Quantum TLS Server")
    parser.add_argument("--host", default="0.0.0.0", help="Host to bind to")
    parser.add_argument("--port", type=int, default=4433, help="Port to listen on")
    parser.add_argument("--cert", required=True, help="Server certificate file")
    parser.add_argument("--key", required=True, help="Server private key file")
    args = parser.parse_args()
    
    # Register signal handlers
    signal.signal(signal.SIGINT, signal_handler)
    signal.signal(signal.SIGTERM, signal_handler)
    
    server = PQTLSServer(
        host=args.host,
        port=args.port,
        cert_file=args.cert,
        key_file=args.key
    )
    
    server.run()

if __name__ == "__main__":
    main()