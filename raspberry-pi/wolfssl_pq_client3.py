#!/usr/bin/env python3
"""
Post-Quantum TLS Client with Robust Error Handling
Addresses TLS handshake failures and segmentation faults
"""

import wolfssl
import socket
import time
import logging
import json
import threading
import signal
import sys
import ctypes
from typing import Optional, Dict, Any
from dataclasses import dataclass
from enum import Enum

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger('pq_tls_client')

class ConnectionState(Enum):
    DISCONNECTED = "disconnected"
    CONNECTING = "connecting"
    CONNECTED = "connected"
    HANDSHAKING = "handshaking"
    ESTABLISHED = "established"
    ERROR = "error"

@dataclass
class ClientConfig:
    """Configuration for the PQ-TLS client"""
    host: str = "localhost"
    port: int = 4433
    endpoint: str = "/data"
    refresh_interval: float = 5.0
    max_retries: int = 3
    retry_delay: float = 1.0
    timeout: int = 30
    verify_cert: bool = False
    ca_cert_path: Optional[str] = None
    client_cert_path: Optional[str] = None
    client_key_path: Optional[str] = None
    
    # Post-quantum specific settings
    pq_groups: str = "kyber512:kyber768:kyber1024:X25519"
    cipher_suites: str = "TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256:TLS_AES_128_GCM_SHA256"
    min_tls_version: int = None  # Will be set to TLS 1.3
    max_tls_version: int = None  # Will be set to TLS 1.3

class PQTLSClient:
    """Post-Quantum TLS Client with robust error handling"""
    
    def __init__(self, config: ClientConfig):
        self.config = config
        self.state = ConnectionState.DISCONNECTED
        self.ssl_ctx = None
        self.ssl_obj = None
        self.socket = None
        self.running = False
        self.data_thread = None
        self.last_error = None
        
        # Initialize wolfSSL
        self._init_wolfssl()
        
        # Set up signal handlers
        signal.signal(signal.SIGINT, self._signal_handler)
        signal.signal(signal.SIGTERM, self._signal_handler)
    
    def _init_wolfssl(self):
        """Initialize wolfSSL library"""
        try:
            result = wolfssl.wolfSSL_Init()
            if result != wolfssl.SSL_SUCCESS:
                raise Exception(f"wolfSSL initialization failed: {result}")
            logger.info("wolfSSL initialized successfully")
        except Exception as e:
            logger.error(f"Failed to initialize wolfSSL: {e}")
            raise
    
    def _create_ssl_context(self):
        """Create and configure SSL context"""
        try:
            # Create SSL context for TLS 1.3
            self.ssl_ctx = wolfssl.wolfSSL_CTX_new(wolfssl.wolfTLSv1_3_client_method())
            if not self.ssl_ctx:
                raise Exception("Failed to create SSL context")
            
            # Set TLS version constraints
            wolfssl.wolfSSL_CTX_set_min_proto_version(self.ssl_ctx, wolfssl.WOLFSSL_TLSV1_3)
            wolfssl.wolfSSL_CTX_set_max_proto_version(self.ssl_ctx, wolfssl.WOLFSSL_TLSV1_3)
            
            # Configure post-quantum key exchange groups
            result = wolfssl.wolfSSL_CTX_set_groups_list(self.ssl_ctx, self.config.pq_groups.encode('utf-8'))
            if result != wolfssl.SSL_SUCCESS:
                logger.warning(f"Failed to set PQ groups: {result}")
            
            # Configure cipher suites
            result = wolfssl.wolfSSL_CTX_set_cipher_list(self.ssl_ctx, self.config.cipher_suites.encode('utf-8'))
            if result != wolfssl.SSL_SUCCESS:
                logger.warning(f"Failed to set cipher suites: {result}")
            
            # Configure certificate verification
            if self.config.verify_cert:
                if self.config.ca_cert_path:
                    result = wolfssl.wolfSSL_CTX_load_verify_locations(
                        self.ssl_ctx, 
                        self.config.ca_cert_path.encode('utf-8'), 
                        None
                    )
                    if result != wolfssl.SSL_SUCCESS:
                        logger.warning(f"Failed to load CA certificate: {result}")
                
                wolfssl.wolfSSL_CTX_set_verify(self.ssl_ctx, wolfssl.SSL_VERIFY_PEER, None)
            else:
                # Disable certificate verification for testing
                wolfssl.wolfSSL_CTX_set_verify(self.ssl_ctx, wolfssl.SSL_VERIFY_NONE, None)
            
            # Load client certificate if provided
            if self.config.client_cert_path:
                result = wolfssl.wolfSSL_CTX_use_certificate_file(
                    self.ssl_ctx,
                    self.config.client_cert_path.encode('utf-8'),
                    wolfssl.SSL_FILETYPE_PEM
                )
                if result != wolfssl.SSL_SUCCESS:
                    logger.warning(f"Failed to load client certificate: {result}")
            
            # Load client private key if provided
            if self.config.client_key_path:
                result = wolfssl.wolfSSL_CTX_use_PrivateKey_file(
                    self.ssl_ctx,
                    self.config.client_key_path.encode('utf-8'),
                    wolfssl.SSL_FILETYPE_PEM
                )
                if result != wolfssl.SSL_SUCCESS:
                    logger.warning(f"Failed to load client private key: {result}")
            
            logger.info("SSL context created and configured successfully")
            
        except Exception as e:
            logger.error(f"Failed to create SSL context: {e}")
            if self.ssl_ctx:
                wolfssl.wolfSSL_CTX_free(self.ssl_ctx)
                self.ssl_ctx = None
            raise
    
    def _create_socket(self):
        """Create and connect TCP socket"""
        try:
            self.socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            self.socket.settimeout(self.config.timeout)
            
            logger.info(f"Connecting to {self.config.host}:{self.config.port}")
            self.socket.connect((self.config.host, self.config.port))
            
            logger.info("TCP connection established")
            
        except socket.error as e:
            logger.error(f"Socket connection failed: {e}")
            if self.socket:
                self.socket.close()
                self.socket = None
            raise
    
    def _create_ssl_object(self):
        """Create SSL object and bind to socket"""
        try:
            self.ssl_obj = wolfssl.wolfSSL_new(self.ssl_ctx)
            if not self.ssl_obj:
                raise Exception("Failed to create SSL object")
            
            # Set socket file descriptor
            result = wolfssl.wolfSSL_set_fd(self.ssl_obj, self.socket.fileno())
            if result != wolfssl.SSL_SUCCESS:
                raise Exception(f"Failed to set socket FD: {result}")
            
            logger.info("SSL object created and bound to socket")
            
        except Exception as e:
            logger.error(f"Failed to create SSL object: {e}")
            if self.ssl_obj:
                wolfssl.wolfSSL_free(self.ssl_obj)
                self.ssl_obj = None
            raise
    
    def _perform_handshake(self) -> bool:
        """Perform TLS handshake with retry logic"""
        self.state = ConnectionState.HANDSHAKING
        
        for attempt in range(self.config.max_retries):
            try:
                logger.info(f"Attempting TLS handshake (attempt {attempt + 1}/{self.config.max_retries})")
                
                # Clear any previous errors
                wolfssl.wolfSSL_ERR_clear_error()
                
                # Perform handshake
                result = wolfssl.wolfSSL_connect(self.ssl_obj)
                
                if result == wolfssl.SSL_SUCCESS:
                    logger.info("TLS handshake successful!")
                    self._log_connection_details()
                    return True
                
                # Get detailed error information
                error_code = wolfssl.wolfSSL_get_error(self.ssl_obj, result)
                error_string = self._get_error_string(error_code)
                
                logger.error(f"TLS handshake failed with error {error_code}: {error_string}")
                
                # Check if we should retry
                if not self._should_retry_handshake(error_code):
                    logger.error("Non-retryable error encountered")
                    break
                
                if attempt < self.config.max_retries - 1:
                    logger.info("Retrying handshake...")
                    time.sleep(self.config.retry_delay)
                
            except Exception as e:
                logger.error(f"Exception during handshake attempt {attempt + 1}: {e}")
                if attempt < self.config.max_retries - 1:
                    time.sleep(self.config.retry_delay)
        
        logger.error(f"TLS handshake failed after {self.config.max_retries} attempts")
        return False
    
    def _should_retry_handshake(self, error_code: int) -> bool:
        """Determine if handshake should be retried based on error code"""
        # Common retryable errors
        retryable_errors = [
            -173,  # FATAL_ERROR (might be temporary)
            -155,  # WANT_READ
            -156,  # WANT_WRITE
            -308,  # SYSCALL_ERROR
        ]
        return error_code in retryable_errors
    
    def _get_error_string(self, error_code: int) -> str:
        """Get human-readable error string"""
        try:
            error_buffer = ctypes.create_string_buffer(256)
            wolfssl.wolfSSL_ERR_error_string(error_code, error_buffer)
            return error_buffer.value.decode('utf-8', errors='ignore')
        except:
            return f"Unknown error code: {error_code}"
    
    def _log_connection_details(self):
        """Log details about the established connection"""
        try:
            if not self.ssl_obj:
                return
            
            # Get cipher information
            cipher = wolfssl.wolfSSL_get_current_cipher(self.ssl_obj)
            if cipher:
                cipher_name = wolfssl.wolfSSL_CIPHER_get_name(cipher)
                logger.info(f"Cipher: {cipher_name}")
            
            # Get protocol version
            version = wolfssl.wolfSSL_version(self.ssl_obj)
            logger.info(f"Protocol version: {version}")
            
            # Get key exchange group (if available)
            # Note: This may not be available in all wolfSSL versions
            try:
                group = wolfssl.wolfSSL_get_negotiated_group(self.ssl_obj)
                if group:
                    logger.info(f"Key exchange group: {group}")
            except:
                pass
                
        except Exception as e:
            logger.warning(f"Failed to log connection details: {e}")
    
    def _send_http_request(self, endpoint: str) -> Optional[str]:
        """Send HTTP request over TLS connection"""
        try:
            request = f"GET {endpoint} HTTP/1.1\r\nHost: {self.config.host}:{self.config.port}\r\nConnection: close\r\n\r\n"
            
            # Send request
            bytes_sent = wolfssl.wolfSSL_write(self.ssl_obj, request.encode('utf-8'), len(request))
            if bytes_sent <= 0:
                error_code = wolfssl.wolfSSL_get_error(self.ssl_obj, bytes_sent)
                logger.error(f"Failed to send request: {self._get_error_string(error_code)}")
                return None
            
            # Receive response
            response_buffer = ctypes.create_string_buffer(4096)
            bytes_received = wolfssl.wolfSSL_read(self.ssl_obj, response_buffer, len(response_buffer))
            
            if bytes_received <= 0:
                error_code = wolfssl.wolfSSL_get_error(self.ssl_obj, bytes_received)
                logger.error(f"Failed to receive response: {self._get_error_string(error_code)}")
                return None
            
            response = response_buffer.raw[:bytes_received].decode('utf-8', errors='ignore')
            return response
            
        except Exception as e:
            logger.error(f"HTTP request failed: {e}")
            return None
    
    def _parse_http_response(self, response: str) -> Optional[Dict[str, Any]]:
        """Parse HTTP response and extract JSON data"""
        try:
            # Split headers and body
            parts = response.split('\r\n\r\n', 1)
            if len(parts) < 2:
                logger.error("Invalid HTTP response format")
                return None
            
            headers, body = parts
            
            # Check status code
            status_line = headers.split('\r\n')[0]
            if '200 OK' not in status_line:
                logger.error(f"HTTP error: {status_line}")
                return None
            
            # Parse JSON body
            try:
                data = json.loads(body)
                return data
            except json.JSONDecodeError as e:
                logger.error(f"Failed to parse JSON response: {e}")
                return None
                
        except Exception as e:
            logger.error(f"Failed to parse HTTP response: {e}")
            return None
    
    def _data_fetcher(self):
        """Background thread for fetching data"""
        while self.running:
            try:
                if self.state == ConnectionState.ESTABLISHED:
                    # Fetch data from server
                    response = self._send_http_request(self.config.endpoint)
                    if response:
                        data = self._parse_http_response(response)
                        if data:
                            logger.info(f"Received data: {data}")
                        else:
                            logger.warning("Failed to parse response data")
                    else:
                        logger.warning("Failed to fetch data from server")
                
                # Wait before next fetch
                time.sleep(self.config.refresh_interval)
                
            except Exception as e:
                logger.error(f"Error in data fetcher: {e}")
                time.sleep(self.config.refresh_interval)
    
    def connect(self) -> bool:
        """Establish PQ-TLS connection"""
        try:
            self.state = ConnectionState.CONNECTING
            
            # Create SSL context
            self._create_ssl_context()
            
            # Create and connect socket
            self._create_socket()
            
            # Create SSL object
            self._create_ssl_object()
            
            # Perform TLS handshake
            if not self._perform_handshake():
                self.state = ConnectionState.ERROR
                return False
            
            self.state = ConnectionState.ESTABLISHED
            logger.info("PQ-TLS connection established successfully")
            return True
            
        except Exception as e:
            logger.error(f"Connection failed: {e}")
            self.state = ConnectionState.ERROR
            self.last_error = str(e)
            self.cleanup()
            return False
    
    def start(self):
        """Start the client and begin data fetching"""
        logger.info(f"Starting PQ-TLS client for https://{self.config.host}:{self.config.port}{self.config.endpoint}")
        logger.info(f"Refresh interval: {self.config.refresh_interval} seconds")
        
        if not self.connect():
            logger.error("Failed to establish connection")
            return False
        
        self.running = True
        
        # Start data fetcher thread
        self.data_thread = threading.Thread(target=self._data_fetcher, daemon=True)
        self.data_thread.start()
        
        return True
    
    def stop(self):
        """Stop the client"""
        logger.info("Stopping PQ-TLS client")
        self.running = False
        
        if self.data_thread:
            self.data_thread.join(timeout=5)
        
        self.cleanup()
    
    def cleanup(self):
        """Clean up resources"""
        if self.ssl_obj:
            wolfssl.wolfSSL_free(self.ssl_obj)
            self.ssl_obj = None
        
        if self.ssl_ctx:
            wolfssl.wolfSSL_CTX_free(self.ssl_ctx)
            self.ssl_ctx = None
        
        if self.socket:
            self.socket.close()
            self.socket = None
        
        self.state = ConnectionState.DISCONNECTED
    
    def _signal_handler(self, signum, frame):
        """Handle shutdown signals"""
        logger.info(f"Received signal {signum}, shutting down...")
        self.stop()
        sys.exit(0)

def main():
    """Main function"""
    # Configuration
    config = ClientConfig(
        host="localhost",
        port=4433,
        endpoint="/data",
        refresh_interval=5.0,
        max_retries=3,
        retry_delay=1.0,
        timeout=30,
        verify_cert=False,  # Set to True for production
        pq_groups="kyber512:kyber768:kyber1024:X25519",
        cipher_suites="TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256:TLS_AES_128_GCM_SHA256"
    )
    
    # Create and start client
    client = PQTLSClient(config)
    
    try:
        if client.start():
            logger.info("Client started successfully. Press Ctrl+C to stop.")
            
            # Keep main thread alive
            while client.running:
                time.sleep(1)
        else:
            logger.error("Failed to start client")
            return 1
            
    except KeyboardInterrupt:
        logger.info("Received keyboard interrupt")
    except Exception as e:
        logger.error(f"Unexpected error: {e}")
        return 1
    finally:
        client.stop()
    
    return 0

if __name__ == "__main__":
    sys.exit(main())