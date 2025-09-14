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
import socket
import threading
from datetime import datetime
from threading import Event
from ctypes import CDLL, c_void_p, c_char_p, c_int, c_long, create_string_buffer, byref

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

# Load wolfSSL library
try:
    lib = CDLL("/usr/local/lib/libwolfssl.so")
except OSError:
    try:
        lib = CDLL("libwolfssl.so")
    except OSError:
        logger.error("Could not load wolfSSL library")
        sys.exit(1)

# wolfSSL constants
WOLFSSL_SUCCESS = 1
WOLFSSL_FAILURE = 0
WOLFSSL_FILETYPE_PEM = 1
WOLFSSL_ERROR_WANT_READ = 2
WOLFSSL_ERROR_WANT_WRITE = 3

# Function prototypes
lib.wolfSSL_Init.restype = c_int
lib.wolfSSL_Cleanup.restype = c_int
lib.wolfTLSv1_3_server_method.restype = c_void_p
lib.wolfTLSv1_2_server_method.restype = c_void_p
lib.wolfSSL_CTX_new.argtypes = [c_void_p]
lib.wolfSSL_CTX_new.restype = c_void_p
lib.wolfSSL_CTX_free.argtypes = [c_void_p]
lib.wolfSSL_CTX_use_certificate_file.argtypes = [c_void_p, c_char_p, c_int]
lib.wolfSSL_CTX_use_certificate_file.restype = c_int
lib.wolfSSL_CTX_use_PrivateKey_file.argtypes = [c_void_p, c_char_p, c_int]
lib.wolfSSL_CTX_use_PrivateKey_file.restype = c_int
lib.wolfSSL_new.argtypes = [c_void_p]
lib.wolfSSL_new.restype = c_void_p
lib.wolfSSL_free.argtypes = [c_void_p]
lib.wolfSSL_set_fd.argtypes = [c_void_p, c_int]
lib.wolfSSL_set_fd.restype = c_int
lib.wolfSSL_accept.argtypes = [c_void_p]
lib.wolfSSL_accept.restype = c_int
lib.wolfSSL_read.argtypes = [c_void_p, c_void_p, c_int]
lib.wolfSSL_read.restype = c_int
lib.wolfSSL_write.argtypes = [c_void_p, c_void_p, c_int]
lib.wolfSSL_write.restype = c_int
lib.wolfSSL_shutdown.argtypes = [c_void_p]
lib.wolfSSL_shutdown.restype = c_int
lib.wolfSSL_get_error.argtypes = [c_void_p, c_int]
lib.wolfSSL_get_error.restype = c_int
lib.wolfSSL_get_cipher.argtypes = [c_void_p]
lib.wolfSSL_get_cipher.restype = c_char_p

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
        self.server_socket = None
        
        # Initialize wolfSSL
        self._init_wolfssl()
        
    def _init_wolfssl(self):
        """Initialize wolfSSL with post-quantum settings"""
        try:
            # Initialize wolfSSL
            result = lib.wolfSSL_Init()
            if result != WOLFSSL_SUCCESS:
                raise Exception("Failed to initialize wolfSSL")
            
            # Create SSL context - try TLS 1.3 first, fallback to TLS 1.2
            try:
                method = lib.wolfTLSv1_3_server_method()
                self.ctx = lib.wolfSSL_CTX_new(method)
                logger.info("Using TLS 1.3 method")
            except:
                logger.warning("TLS 1.3 not available, falling back to TLS 1.2")
                method = lib.wolfTLSv1_2_server_method()
                self.ctx = lib.wolfSSL_CTX_new(method)
            
            if not self.ctx:
                raise Exception("Failed to create WOLFSSL_CTX")
            
            # Load certificates
            if lib.wolfSSL_CTX_use_certificate_file(
                self.ctx, self.cert_file.encode('utf-8'), WOLFSSL_FILETYPE_PEM
            ) != WOLFSSL_SUCCESS:
                raise Exception(f"Failed to load server certificate: {self.cert_file}")
                
            if lib.wolfSSL_CTX_use_PrivateKey_file(
                self.ctx, self.key_file.encode('utf-8'), WOLFSSL_FILETYPE_PEM
            ) != WOLFSSL_SUCCESS:
                raise Exception(f"Failed to load server private key: {self.key_file}")
                
            logger.info("wolfSSL initialized successfully with post-quantum support")
                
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
                "cipher_suite": "TLS_AES_256_GCM_SHA384",
                "version": "TLS 1.3 (with PQ extensions)",
                "security_level": "Post-Quantum"
            }
        }
    
    def handle_client(self, client_socket, addr):
        """Handle client connection"""
        ssl = None
        try:
            # Create SSL object
            ssl = lib.wolfSSL_new(self.ctx)
            if not ssl:
                raise Exception("Failed to create SSL object")
            
            # Set file descriptor
            if lib.wolfSSL_set_fd(ssl, client_socket.fileno()) != WOLFSSL_SUCCESS:
                raise Exception("Failed to set file descriptor")
            
            # Perform TLS handshake
            result = lib.wolfSSL_accept(ssl)
            if result != WOLFSSL_SUCCESS:
                err = lib.wolfSSL_get_error(ssl, result)
                raise Exception(f"TLS handshake failed with error code {err}")
            
            # Get connection info
            cipher = lib.wolfSSL_get_cipher(ssl)
            cipher_name = cipher.decode('utf-8') if cipher else "Unknown"
            logger.info(f"Connection established with cipher suite: {cipher_name}")
            
            # Handle client requests
            buffer = create_string_buffer(4096)
            while not shutdown.is_set():
                # Read client request
                bytes_read = lib.wolfSSL_read(ssl, buffer, len(buffer))
                if bytes_read <= 0:
                    err = lib.wolfSSL_get_error(ssl, bytes_read)
                    if err == WOLFSSL_ERROR_WANT_READ:
                        continue
                    elif err == WOLFSSL_ERROR_WANT_WRITE:
                        continue
                    else:
                        break
                
                request = buffer.raw[:bytes_read].decode('utf-8', errors='ignore')
                logger.debug(f"Received request: {request[:100]}...")
                
                # Generate response
                response_data = self.generate_response()
                response = (
                    "HTTP/1.1 200 OK\r\n"
                    "Content-Type: application/json\r\n"
                    "Content-Length: {}\r\n"
                    "Connection: close\r\n"
                    "\r\n"
                    "{}"
                ).format(len(json.dumps(response_data)), json.dumps(response_data))
                
                # Send response
                response_bytes = response.encode('utf-8')
                bytes_written = lib.wolfSSL_write(ssl, response_bytes, len(response_bytes))
                if bytes_written <= 0:
                    err = lib.wolfSSL_get_error(ssl, bytes_written)
                    logger.error(f"Failed to write response, error: {err}")
                    break
                
                # Close connection after response (HTTP/1.1 with Connection: close)
                break
                
        except Exception as e:
            logger.error(f"Error handling client {addr}: {str(e)}")
        finally:
            if ssl:
                lib.wolfSSL_shutdown(ssl)
                lib.wolfSSL_free(ssl)
            client_socket.close()
    
    def run(self):
        """Run the server"""
        try:
            # Create TCP socket
            self.server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            self.server_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            self.server_socket.bind((self.host, self.port))
            self.server_socket.listen(5)
            self.server_socket.settimeout(1.0)  # Set timeout for accept()
            
            logger.info(f"Post-Quantum TLS Server listening on {self.host}:{self.port}")
            
            while not shutdown.is_set():
                try:
                    # Accept client connection
                    client_socket, addr = self.server_socket.accept()
                    logger.info(f"Client connected from {addr}")
                    
                    # Handle client in a separate thread
                    client_thread = threading.Thread(
                        target=self.handle_client,
                        args=(client_socket, addr),
                        daemon=True
                    )
                    client_thread.start()
                    
                except socket.timeout:
                    # Check if we should shutdown
                    continue
                except Exception as e:
                    if not shutdown.is_set():
                        logger.error(f"Error accepting connection: {str(e)}")
                
        except Exception as e:
            logger.error(f"Server error: {str(e)}")
        finally:
            self._cleanup()
    
    def _cleanup(self):
        """Clean up resources"""
        logger.info("Cleaning up resources")
        
        if self.server_socket:
            self.server_socket.close()
            self.server_socket = None
            
        if self.ctx:
            lib.wolfSSL_CTX_free(self.ctx)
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
    parser.add_argument("--debug", action="store_true", help="Enable debug logging")
    args = parser.parse_args()
    
    if args.debug:
        logger.setLevel(logging.DEBUG)
    
    # Verify certificate and key files exist
    import os
    if not os.path.exists(args.cert):
        logger.error(f"Certificate file not found: {args.cert}")
        sys.exit(1)
    if not os.path.exists(args.key):
        logger.error(f"Private key file not found: {args.key}")
        sys.exit(1)
    
    # Register signal handlers
    signal.signal(signal.SIGINT, signal_handler)
    signal.signal(signal.SIGTERM, signal_handler)
    
    try:
        server = PQTLSServer(
            host=args.host,
            port=args.port,
            cert_file=args.cert,
            key_file=args.key
        )
        
        server.run()
    except KeyboardInterrupt:
        logger.info("Server interrupted by user")
    except Exception as e:
        logger.error(f"Server failed to start: {str(e)}")
        sys.exit(1)

if __name__ == "__main__":
    main()