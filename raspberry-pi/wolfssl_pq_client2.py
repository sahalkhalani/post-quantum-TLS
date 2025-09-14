#!/usr/bin/env python3
"""
Post-Quantum TLS Client using wolfSSL for Raspberry Pi
Requires: wolfssl-py and necessary dependencies installed on the Raspberry Pi

This implementation creates a TLS connection with post-quantum cryptography
support and retrieves data from an API.

Usage:
  python3 wolfssl_pq_client.py --url https://localhost:4433/data --interval 5000
"""

import argparse
import json
import logging
import signal
import sys
import time
import socket
import urllib.parse
from threading import Event
from ctypes import CDLL, c_void_p, c_char_p, c_int, c_long, create_string_buffer, byref, POINTER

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

# Load wolfSSL library
try:
    lib = CDLL("/usr/local/lib/libwolfssl.so")
except OSError:
    try:
        lib = CDLL("libwolfssl.so")
    except OSError:
        try:
            lib = CDLL("libwolfssl.so.35")  # Common version
        except OSError:
            try:
                lib = CDLL("libwolfssl.so.24")  # Another common version
            except OSError:
                logger.error("Could not load wolfSSL library")
                logger.error("Please ensure wolfSSL is installed with post-quantum support")
                sys.exit(1)

# wolfSSL constants
WOLFSSL_SUCCESS = 1
WOLFSSL_FAILURE = 0
WOLFSSL_FILETYPE_PEM = 1
WOLFSSL_ERROR_WANT_READ = 2
WOLFSSL_ERROR_WANT_WRITE = 3
WOLFSSL_VERIFY_NONE = 0
WOLFSSL_VERIFY_PEER = 1

# Common wolfSSL error codes
WOLFSSL_ERROR_CODES = {
    -173: "WOLFSSL_FATAL_ERROR",
    -188: "ASN_SIG_CONFIRM_E",
    -189: "ASN_SIG_HASH_E",
    -190: "ASN_SIG_KEY_E",
    -155: "ASN_PARSE_E",
    -154: "ASN_VERSION_E",
    -153: "ASN_GETINT_E",
    -152: "ASN_RSA_KEY_E",
    -151: "ASN_OBJECT_ID_E",
    -150: "ASN_TAG_NULL_E",
    -149: "ASN_EXPECT_0_E",
    -148: "ASN_BITSTR_E",
    -147: "ASN_UNKNOWN_OID_E",
    -146: "ASN_DATE_SZ_E",
    -145: "ASN_BEFORE_DATE_E",
    -144: "ASN_AFTER_DATE_E",
    -143: "ASN_SIG_OID_E",
    -142: "ASN_TIME_E",
    -141: "ASN_INPUT_E",
    -140: "ASN_SIG_CONFIRM_E",
    -139: "ASN_SIG_HASH_E",
    -138: "ASN_SIG_KEY_E",
    -137: "ASN_DH_KEY_E",
    -136: "ASN_NTRU_KEY_E",
    -135: "ASN_CRIT_EXT_E",
    -134: "ASN_ALT_NAME_E",
    -133: "ASN_NO_SIGNER_E",
    -132: "ASN_CRL_CONFIRM_E",
    -131: "ASN_CRL_NO_SIGNER_E",
    -130: "ASN_OCSP_CONFIRM_E",
    -129: "ASN_NAME_INVALID_E",
    -128: "ASN_NO_SKID",
    -127: "ASN_NO_AKID",
    -126: "ASN_NO_KEYUSAGE",
    -125: "ASN_PATHLEN_SIZE_E",
    -124: "ASN_PATHLEN_INV_E",
    -123: "ASN_SELF_SIGNED_E",
    -304: "WANT_READ",
    -305: "WANT_WRITE",
    -308: "ZERO_RETURN",
    -313: "SOCKET_ERROR_E",
    -314: "SOCKET_NODATA",
    -315: "SOCKET_PEER_CLOSED_E",
    -316: "SOCKET_FILTERED_E",
    -317: "SOCKET_INVALID_E",
    -318: "SOCKET_TIMEOUT_E",
    -319: "SOCKET_NOCONNECT_E",
    -320: "SOCKET_NOBIND_E",
    -321: "SOCKET_NOLISTEN_E",
    -322: "SOCKET_NOACCEPT_E",
    -323: "SOCKET_NOSEND_E",
    -324: "SOCKET_NORECV_E",
    -325: "SOCKET_NOSHUTDOWN_E",
    -326: "SOCKET_NOCLOSE_E",
    -327: "SOCKET_NODNSNAME_E",
    -328: "SOCKET_NOIPADDR_E",
    -329: "SOCKET_NOBADADDR_E",
    -330: "SOCKET_NOTCP_E",
    -331: "SOCKET_NOUDP_E",
    -332: "SOCKET_NOSSL_E",
    -333: "SOCKET_NODATA_E",
    -334: "SOCKET_PEER_CLOSED_E",
    -335: "SOCKET_FILTERED_E",
    -336: "SOCKET_INVALID_E",
    -337: "SOCKET_TIMEOUT_E",
    -338: "SOCKET_NOCONNECT_E",
    -339: "SOCKET_NOBIND_E",
    -173: "FATAL_ERROR",
    -501: "UNKNOWN_HANDSHAKE_TYPE",
    -502: "SOCKET_ERROR_E",
    -503: "SOCKET_NODATA",
    -504: "INCOMPLETE_DATA",
    -505: "UNKNOWN_RECORD_TYPE",
    -506: "DECRYPT_ERROR",
    -507: "FATAL_ERROR",
    -508: "ENCRYPT_ERROR",
    -509: "FREAD_ERROR",
    -510: "FWRITE_ERROR",
    -511: "FCLOSE_ERROR",
    -512: "FSEEK_ERROR",
    -513: "FOPEN_ERROR",
    -514: "FGETS_ERROR",
    -515: "GETADDRINFO_ERROR",
    -516: "GETHOSTBYNAME_ERROR",
    -517: "GETSERVBYNAME_ERROR",
    -518: "GETSOCKNAME_ERROR",
    -519: "GETSOCKOPT_ERROR",
    -520: "SETSOCKOPT_ERROR",
    -521: "SOCKET_FILTERED_E",
    -522: "NO_PEER_VERIFY",
    -523: "UNKNOWN_ALPN_PROTOCOL_NAME_E",
    -524: "BAD_CERTIFICATE_STATUS_ERROR",
    -525: "OCSP_INVALID_STATUS",
    -526: "OCSP_WANT_READ",
    -527: "RSA_PRIVATE_ERROR",
    -528: "ECC_PRIVATE_ERROR"
}

# Post-quantum specific constants
WOLFSSL_KYBER_LEVEL1 = 1
WOLFSSL_KYBER_LEVEL3 = 3
WOLFSSL_KYBER_LEVEL5 = 5

# Function prototypes
lib.wolfSSL_Init.restype = c_int
lib.wolfSSL_Cleanup.restype = c_int
lib.wolfTLSv1_3_client_method.restype = c_void_p
lib.wolfTLSv1_2_client_method.restype = c_void_p
lib.wolfSSL_CTX_new.argtypes = [c_void_p]
lib.wolfSSL_CTX_new.restype = c_void_p
lib.wolfSSL_CTX_free.argtypes = [c_void_p]
lib.wolfSSL_CTX_set_verify.argtypes = [c_void_p, c_int, c_void_p]
lib.wolfSSL_CTX_set_verify.restype = None
lib.wolfSSL_new.argtypes = [c_void_p]
lib.wolfSSL_new.restype = c_void_p
lib.wolfSSL_free.argtypes = [c_void_p]
lib.wolfSSL_set_fd.argtypes = [c_void_p, c_int]
lib.wolfSSL_set_fd.restype = c_int
lib.wolfSSL_connect.argtypes = [c_void_p]
lib.wolfSSL_connect.restype = c_int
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
lib.wolfSSL_ERR_error_string.argtypes = [c_long, c_char_p]
lib.wolfSSL_ERR_error_string.restype = c_char_p

# Additional function prototypes for better error handling
try:
    lib.wolfSSL_CTX_set_cipher_list.argtypes = [c_void_p, c_char_p]
    lib.wolfSSL_CTX_set_cipher_list.restype = c_int
    cipher_list_available = True
except AttributeError:
    cipher_list_available = False

try:
    lib.wolfSSL_CTX_load_verify_locations.argtypes = [c_void_p, c_char_p, c_char_p]
    lib.wolfSSL_CTX_load_verify_locations.restype = c_int
    verify_locations_available = True
except AttributeError:
    verify_locations_available = False

# Post-quantum specific functions (if available)
try:
    lib.wolfSSL_CTX_set_groups.argtypes = [c_void_p, c_char_p]
    lib.wolfSSL_CTX_set_groups.restype = c_int
    pq_available = True
except AttributeError:
    pq_available = False
    logger.warning("Post-quantum functions not available in this wolfSSL build")

# Additional debugging functions
try:
    lib.wolfSSL_set_session_timeout.argtypes = [c_void_p, c_long]
    lib.wolfSSL_set_session_timeout.restype = c_int
    session_timeout_available = True
except AttributeError:
    session_timeout_available = False

def get_error_string(error_code):
    """Get human-readable error string for wolfSSL error code"""
    if error_code in WOLFSSL_ERROR_CODES:
        return WOLFSSL_ERROR_CODES[error_code]
    
    # Try to get error string from wolfSSL
    try:
        error_buffer = create_string_buffer(256)
        result = lib.wolfSSL_ERR_error_string(error_code, error_buffer)
        if result:
            return result.decode('utf-8', errors='ignore')
    except:
        pass
    
    return f"Unknown error code: {error_code}"
class PQTLSClient:
    """Post-Quantum TLS Client using wolfSSL"""
    
    def __init__(self, api_url, refresh_interval=5000, verify_cert=True, debug=False):
        """
        Initialize the PQ-TLS client
        
        Args:
            api_url (str): The API endpoint URL
            refresh_interval (int): Data refresh interval in milliseconds
            verify_cert (bool): Whether to verify server certificates
            debug (bool): Enable debug logging
        """
        self.api_url = api_url
        self.refresh_interval = refresh_interval / 1000  # Convert to seconds
        self.verify_cert = verify_cert
        self.debug = debug
        self.ctx = None
        
        # Parse URL
        parsed = urllib.parse.urlparse(api_url)
        self.host = parsed.hostname
        self.port = parsed.port or (443 if parsed.scheme == 'https' else 80)
        self.path = parsed.path or '/'
        self.scheme = parsed.scheme
        
        if not self.host:
            raise ValueError("Invalid URL: missing hostname")
        
        logger.info(f"Parsed URL - Host: {self.host}, Port: {self.port}, Path: {self.path}, Scheme: {self.scheme}")
        
        # Initialize wolfSSL
        self._init_wolfssl()
        
    def _init_wolfssl(self):
        """Initialize wolfSSL with post-quantum settings"""
        logger.info("Initializing wolfSSL with post-quantum cryptography support")
        
        try:
            # Initialize wolfSSL
            result = lib.wolfSSL_Init()
            if result != WOLFSSL_SUCCESS:
                raise Exception("Failed to initialize wolfSSL")
            
            # Create SSL context - try different methods based on scheme
            if self.scheme == 'https':
                # For HTTPS, try TLS 1.3 first, then TLS 1.2
                try:
                    method = lib.wolfTLSv1_3_client_method()
                    self.ctx = lib.wolfSSL_CTX_new(method)
                    if self.ctx:
                        logger.info("Using TLS 1.3 method")
                    else:
                        raise Exception("TLS 1.3 context creation failed")
                except Exception as e:
                    logger.warning(f"TLS 1.3 not available ({e}), falling back to TLS 1.2")
                    try:
                        method = lib.wolfTLSv1_2_client_method()
                        self.ctx = lib.wolfSSL_CTX_new(method)
                        if self.ctx:
                            logger.info("Using TLS 1.2 method")
                        else:
                            raise Exception("TLS 1.2 context creation failed")
                    except Exception as e2:
                        logger.error(f"Both TLS 1.3 and 1.2 failed: {e2}")
                        raise
            else:
                # For HTTP, we'll still create a context but won't use TLS
                method = lib.wolfTLSv1_2_client_method()
                self.ctx = lib.wolfSSL_CTX_new(method)
                if self.ctx:
                    logger.info("SSL context created for HTTP (not used)")
            
            if not self.ctx:
                raise Exception("Failed to create WOLFSSL_CTX")
            
            # Set cipher list to be more compatible
            if cipher_list_available:
                try:
                    # Use a broader set of ciphers for better compatibility
                    cipher_list = "ECDHE-RSA-AES128-GCM-SHA256:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-RSA-AES128-SHA256:ECDHE-RSA-AES256-SHA384:AES128-GCM-SHA256:AES256-GCM-SHA384:AES128-SHA256:AES256-SHA256:HIGH:!aNULL:!eNULL:!EXPORT:!DES:!RC4:!MD5:!PSK:!SRP:!CAMELLIA"
                    result = lib.wolfSSL_CTX_set_cipher_list(self.ctx, cipher_list.encode('utf-8'))
                    if result == WOLFSSL_SUCCESS:
                        logger.info("Cipher list configured successfully")
                    else:
                        logger.warning("Failed to set cipher list, using defaults")
                except Exception as e:
                    logger.warning(f"Could not set cipher list: {e}")
            
            # Configure post-quantum groups if available
            if pq_available and self.scheme == 'https':
                try:
                    # Set supported groups including post-quantum KEX
                    groups = "kyber_level1:kyber_level3:kyber_level5:P-256:P-384:P-521:X25519:X448"
                    result = lib.wolfSSL_CTX_set_groups(self.ctx, groups.encode('utf-8'))
                    if result == WOLFSSL_SUCCESS:
                        logger.info("Post-quantum key exchange groups configured")
                    else:
                        logger.warning("Failed to configure PQ groups, using defaults")
                except Exception as e:
                    logger.warning(f"Could not configure PQ groups: {e}")
            
            # Set verification mode
            if not self.verify_cert:
                logger.warning("Certificate verification disabled - NOT RECOMMENDED FOR PRODUCTION")
                lib.wolfSSL_CTX_set_verify(self.ctx, WOLFSSL_VERIFY_NONE, None)
            else:
                lib.wolfSSL_CTX_set_verify(self.ctx, WOLFSSL_VERIFY_PEER, None)
                
                # Try to load default CA certificates
                if verify_locations_available:
                    try:
                        # Common CA certificate locations
                        ca_paths = [
                            "/etc/ssl/certs/ca-certificates.crt",
                            "/etc/pki/tls/certs/ca-bundle.crt",
                            "/etc/ssl/ca-bundle.pem",
                            "/etc/ssl/cert.pem"
                        ]
                        
                        ca_loaded = False
                        for ca_path in ca_paths:
                            try:
                                result = lib.wolfSSL_CTX_load_verify_locations(self.ctx, ca_path.encode('utf-8'), None)
                                if result == WOLFSSL_SUCCESS:
                                    logger.info(f"Loaded CA certificates from {ca_path}")
                                    ca_loaded = True
                                    break
                            except:
                                continue
                        
                        if not ca_loaded:
                            logger.warning("Could not load CA certificates from standard locations")
                    except Exception as e:
                        logger.warning(f"Could not load CA certificates: {e}")
            
            logger.info("wolfSSL initialized successfully")
                
        except Exception as e:
            logger.error(f"Failed to initialize wolfSSL: {str(e)}")
            raise
    
    def _create_connection(self):
        """Create a new TLS connection"""
        connection = None
        sock = None
        
        try:
            logger.info(f"Connecting to {self.host}:{self.port}")
            
            # Create TCP socket
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(30.0)  # Increased timeout
            
            # Set socket options for better reliability
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
            
            # Connect to server
            sock.connect((self.host, self.port))
            logger.info("TCP connection established")
            
            # For HTTP, return early without TLS
            if self.scheme == 'http':
                logger.info("Using plain HTTP connection")
                return None, sock
            
            # Create SSL object for HTTPS
            connection = lib.wolfSSL_new(self.ctx)
            if not connection:
                raise Exception("Failed to create SSL object")
            
            # Set session timeout if available
            if session_timeout_available:
                try:
                    lib.wolfSSL_set_session_timeout(connection, 300)  # 5 minutes
                except:
                    pass
            
            # Set file descriptor
            if lib.wolfSSL_set_fd(connection, sock.fileno()) != WOLFSSL_SUCCESS:
                raise Exception("Failed to set file descriptor")
            
            # Perform TLS handshake with retry logic
            max_retries = 3
            for attempt in range(max_retries):
                logger.info(f"Attempting TLS handshake (attempt {attempt + 1}/{max_retries})")
                
                result = lib.wolfSSL_connect(connection)
                if result == WOLFSSL_SUCCESS:
                    break
                
                # Get detailed error information
                err = lib.wolfSSL_get_error(connection, result)
                error_desc = get_error_string(err)
                
                if err == WOLFSSL_ERROR_WANT_READ or err == WOLFSSL_ERROR_WANT_WRITE:
                    logger.info(f"Handshake needs more data, retrying... ({error_desc})")
                    time.sleep(0.1)
                    continue
                
                logger.error(f"TLS handshake failed with error {err}: {error_desc}")
                
                if attempt < max_retries - 1:
                    logger.info("Retrying handshake...")
                    time.sleep(1)
                else:
                    raise Exception(f"TLS handshake failed after {max_retries} attempts: {error_desc}")
            
            # Get connection info
            try:
                cipher = lib.wolfSSL_get_cipher(connection)
                cipher_name = cipher.decode('utf-8') if cipher else "Unknown"
                logger.info(f"TLS connection established with cipher suite: {cipher_name}")
                
                # Check if post-quantum KEX was used
                if any(pq_name in cipher_name.upper() for pq_name in ["KYBER", "DILITHIUM", "FALCON", "SPHINCS"]):
                    logger.info("Post-quantum algorithms detected in connection")
                else:
                    logger.info("Connection established with standard algorithms")
            except Exception as e:
                logger.warning(f"Could not get cipher info: {e}")
            
            return connection, sock
            
        except Exception as e:
            logger.error(f"Connection failed: {str(e)}")
            if connection:
                lib.wolfSSL_free(connection)
            if sock:
                sock.close()
            return None, None
    
    def _send_request(self, connection, sock, request):
        """Send HTTP request through connection"""
        try:
            request_bytes = request.encode('utf-8')
            total_sent = 0
            
            while total_sent < len(request_bytes):
                if connection:  # HTTPS
                    bytes_written = lib.wolfSSL_write(
                        connection, 
                        request_bytes[total_sent:], 
                        len(request_bytes) - total_sent
                    )
                    
                    if bytes_written <= 0:
                        err = lib.wolfSSL_get_error(connection, bytes_written)
                        if err == WOLFSSL_ERROR_WANT_WRITE:
                            time.sleep(0.01)
                            continue
                        else:
                            error_desc = get_error_string(err)
                            raise Exception(f"Failed to write request, error: {err} ({error_desc})")
                else:  # HTTP
                    bytes_written = sock.send(request_bytes[total_sent:])
                    if bytes_written <= 0:
                        raise Exception("Failed to send request over plain HTTP")
                
                total_sent += bytes_written
            
            logger.debug(f"Sent {total_sent} bytes")
            return True
            
        except Exception as e:
            logger.error(f"Error sending request: {str(e)}")
            return False
    
    def _read_response(self, connection, sock):
        """Read HTTP response from connection"""
        try:
            response = b""
            buffer = create_string_buffer(4096)
            content_length = None
            headers_complete = False
            timeout_count = 0
            max_timeouts = 100  # Increased timeout tolerance
            
            while timeout_count < max_timeouts:
                if connection:  # HTTPS
                    bytes_read = lib.wolfSSL_read(connection, buffer, len(buffer))
                    
                    if bytes_read <= 0:
                        err = lib.wolfSSL_get_error(connection, bytes_read)
                        if err == WOLFSSL_ERROR_WANT_READ:
                            time.sleep(0.1)
                            timeout_count += 1
                            continue
                        elif err == WOLFSSL_ERROR_WANT_WRITE:
                            continue
                        else:
                            # Connection closed or error
                            if self.debug:
                                error_desc = get_error_string(err)
                                logger.debug(f"Read ended with error {err}: {error_desc}")
                            break
                else:  # HTTP
                    try:
                        data = sock.recv(4096)
                        if not data:
                            break
                        bytes_read = len(data)
                        buffer.raw[:bytes_read] = data
                    except socket.timeout:
                        time.sleep(0.1)
                        timeout_count += 1
                        continue
                    except Exception as e:
                        logger.error(f"Error reading from socket: {e}")
                        break
                
                response += buffer.raw[:bytes_read]
                timeout_count = 0  # Reset timeout counter
                
                # Check if we've received complete headers
                if not headers_complete and b"\r\n\r\n" in response:
                    headers_complete = True
                    headers_end = response.find(b"\r\n\r\n") + 4
                    headers = response[:headers_end].decode('utf-8', errors='ignore')
                    
                    # Extract content length
                    for line in headers.split('\r\n'):
                        if line.lower().startswith('content-length:'):
                            try:
                                content_length = int(line.split(':')[1].strip())
                                logger.debug(f"Content-Length: {content_length}")
                            except ValueError:
                                logger.warning("Invalid Content-Length header")
                            break
                    
                    # Check for Connection: close
                    if 'connection: close' in headers.lower():
                        logger.debug("Server will close connection after response")
                
                # Check if we have the complete response
                if headers_complete:
                    headers_end = response.find(b"\r\n\r\n") + 4
                    body_length = len(response) - headers_end
                    
                    if content_length is not None and body_length >= content_length:
                        # We have the complete response
                        break
                    elif content_length is None and 'connection: close' in headers.lower():
                        # Server will close connection when done
                        continue
                
                # Safety check - don't read indefinitely
                if len(response) > 10 * 1024 * 1024:  # 10MB limit
                    logger.warning("Response too large, truncating")
                    break
            
            return response
            
        except Exception as e:
            logger.error(f"Error reading response: {str(e)}")
            return None
    def fetch_data(self):
        """Fetch data from the API using a new connection"""
        connection, sock = self._create_connection()
        if not sock:
            return None
        
        try:
            # Prepare HTTP request
            request = f"GET {self.path} HTTP/1.1\r\n"
            request += f"Host: {self.host}\r\n"
            request += "Connection: close\r\n"
            request += "Accept: application/json\r\n"
            request += "User-Agent: PQ-TLS-Client/1.0\r\n"
            request += "\r\n"
            
            # Send request
            if not self._send_request(connection, sock, request):
                return None
            
            # Read response
            response = self._read_response(connection, sock)
            if not response:
                return None
            
            # Parse HTTP response
            if b"\r\n\r\n" in response:
                headers_part, body = response.split(b"\r\n\r\n", 1)
                headers = headers_part.decode('utf-8', errors='ignore')
                
                # Check status code
                status_line = headers.split('\r\n')[0]
                if not ('200' in status_line and ('HTTP/1.1' in status_line or 'HTTP/1.0' in status_line)):
                    logger.error(f"HTTP error: {status_line}")
                    return None
                
                # Extract content length and trim body accordingly
                content_length = None
                for line in headers.split('\r\n'):
                    if line.lower().startswith('content-length:'):
                        try:
                            content_length = int(line.split(':')[1].strip())
                            body = body[:content_length]
                        except ValueError:
                            pass
                        break
                
                try:
                    # Parse JSON response
                    body_str = body.decode('utf-8')
                    if body_str.strip():
                        data = json.loads(body_str)
                        logger.debug(f"Received {len(body)} bytes of data")
                        return data
                    else:
                        logger.warning("Empty response body")
                        return None
                except json.JSONDecodeError as e:
                    logger.error(f"Failed to parse API response as JSON: {e}")
                    logger.debug(f"Response body: {body[:200]}...")
                    return None
            
            return None
            
        except Exception as e:
            logger.error(f"Error fetching data: {str(e)}")
            return None
        finally:
            # Clean up connection
            if connection:
                try:
                    lib.wolfSSL_shutdown(connection)
                    lib.wolfSSL_free(connection)
                except:
                    pass
            if sock:
                try:
                    sock.close()
                except:
                    pass
    
    def run(self):
        """Run the client with continuous data fetching"""
        logger.info(f"Starting PQ-TLS client for {self.api_url}")
        logger.info(f"Refresh interval: {self.refresh_interval} seconds")
        
        consecutive_failures = 0
        max_failures = 5
        
        try:
            while not shutdown.is_set():
                # Fetch data
                data = self.fetch_data()
                if data:
                    consecutive_failures = 0  # Reset failure counter
                    logger.info("Data received successfully:")
                    print(json.dumps(data, indent=2))
                else:
                    consecutive_failures += 1
                    logger.warning(f"No data received (failure #{consecutive_failures})")
                    
                    if consecutive_failures >= max_failures:
                        logger.error("Too many consecutive failures. Exiting.")
                        break
                
                # Wait for the next interval
                for _ in range(int(self.refresh_interval * 10)):  # Check shutdown every 0.1s
                    if shutdown.is_set():
                        break
                    time.sleep(0.1)
        
        except KeyboardInterrupt:
            logger.info("Interrupted by user")
        except Exception as e:
            logger.error(f"Unexpected error: {str(e)}")
        finally:
            self._cleanup()
    
    def _cleanup(self):
        """Clean up all wolfSSL resources"""
        logger.info("Cleaning up resources")
        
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
    parser = argparse.ArgumentParser(description="Post-Quantum TLS Client for Raspberry Pi")
    parser.add_argument("--url", required=True, help="API endpoint URL")
    parser.add_argument("--interval", type=int, default=5000, help="Refresh interval in milliseconds")
    parser.add_argument("--no-verify", action="store_true", help="Disable certificate verification (not recommended)")
    parser.add_argument("--debug", action="store_true", help="Enable debug logging")
    parser.add_argument("--test-connection", action="store_true", help="Test connection once and exit")
    args = parser.parse_args()
    
    if args.debug:
        logger.setLevel(logging.DEBUG)
    
    # Validate URL
    parsed = urllib.parse.urlparse(args.url)
    if not parsed.scheme or not parsed.hostname:
        logger.error("Invalid URL format")
        sys.exit(1)
    
    if parsed.scheme not in ['http', 'https']:
        logger.error("Only HTTP and HTTPS URLs are supported")
        sys.exit(1)
    
    # Register signal handlers for graceful shutdown
    signal.signal(signal.SIGINT, signal_handler)
    signal.signal(signal.SIGTERM, signal_handler)
    
    try:
        client = PQTLSClient(
            api_url=args.url, 
            refresh_interval=args.interval,
            verify_cert=not args.no_verify,
            debug=args.debug
        )
        
        if args.test_connection:
            logger.info("Testing connection once...")
            data = client.fetch_data()
            if data:
                logger.info("Connection test successful!")
                print(json.dumps(data, indent=2))
            else:
                logger.error("Connection test failed!")
                sys.exit(1)
        else:
            client.run()
            
    except Exception as e:
        logger.error(f"Client failed to start: {str(e)}")
        sys.exit(1)

if __name__ == "__main__":
    main()