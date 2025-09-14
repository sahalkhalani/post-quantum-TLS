// Mock data for the frontend demonstration

export const mockConnectionInfo = {
  cipher_suite: "TLS_KYBER_WITH_AES_256_GCM_SHA384",
  version: "TLS 1.3 (with PQ extensions)",
  security_level: "Post-Quantum",
  session_id: "a1b2c3d4e5f6g7h8i9j0",
  resumed: false
};

export const generateMockSensorData = () => {
  return {
    temperature: (20 + Math.random() * 10).toFixed(1),
    humidity: (40 + Math.random() * 30).toFixed(1),
    pressure: (1000 + Math.random() * 30).toFixed(1),
    light_level: (500 + Math.random() * 500).toFixed(0),
    motion_detected: Math.random() > 0.7
  };
};

export const generateMockApiResponse = () => {
  return {
    status: "success",
    sensor_data: generateMockSensorData(),
    timestamp: new Date().toISOString(),
    connection_info: mockConnectionInfo,
    device_info: {
      id: "rpi-sensor-01",
      uptime: Math.floor(Math.random() * 1000000),
      ip: "192.168.1.100",
      model: "Raspberry Pi 4 Model B"
    }
  };
};