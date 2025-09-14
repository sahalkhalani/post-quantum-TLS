import React from 'react';
import { Loader, DatabaseIcon } from 'lucide-react';

interface ApiDataDisplayProps {
  data: any;
  isLoading: boolean;
  isConnected: boolean;
}

const ApiDataDisplay: React.FC<ApiDataDisplayProps> = ({
  data,
  isLoading,
  isConnected,
}) => {
  if (isLoading) {
    return (
      <div className="flex flex-col items-center justify-center h-64">
        <Loader className="h-10 w-10 text-emerald-400 animate-spin mb-4" />
        <p className="text-gray-300">Fetching data...</p>
      </div>
    );
  }

  if (!isConnected) {
    return (
      <div className="flex flex-col items-center justify-center h-64">
        <DatabaseIcon className="h-10 w-10 text-gray-500 mb-4" />
        <p className="text-gray-400">Connect to see API data</p>
      </div>
    );
  }

  if (!data) {
    return (
      <div className="flex flex-col items-center justify-center h-64">
        <DatabaseIcon className="h-10 w-10 text-gray-500 mb-4" />
        <p className="text-gray-400">No data available</p>
      </div>
    );
  }

  // Mock data for display purposes
  const mockData = data || {
    status: "success",
    sensor_data: {
      temperature: 23.5,
      humidity: 45.2,
      pressure: 1013.2
    },
    timestamp: new Date().toISOString(),
    connection_info: {
      cipher_suite: "TLS_KYBER_WITH_AES_256_GCM_SHA384",
      version: "TLS 1.3 (with PQ extensions)",
      security_level: "Post-Quantum"
    }
  };

  return (
    <div className="space-y-4">
      <div className="bg-gray-700/50 p-4 rounded-lg border border-gray-600">
        <h3 className="text-lg font-medium mb-2">Connection Information</h3>
        <div className="grid grid-cols-1 md:grid-cols-2 gap-2">
          <div className="flex justify-between">
            <span className="text-gray-400">Cipher Suite:</span>
            <span className="font-mono text-emerald-300">{mockData.connection_info.cipher_suite}</span>
          </div>
          <div className="flex justify-between">
            <span className="text-gray-400">TLS Version:</span>
            <span className="font-mono text-emerald-300">{mockData.connection_info.version}</span>
          </div>
          <div className="flex justify-between">
            <span className="text-gray-400">Security:</span>
            <span className="font-mono text-emerald-300">{mockData.connection_info.security_level}</span>
          </div>
          <div className="flex justify-between">
            <span className="text-gray-400">Timestamp:</span>
            <span className="font-mono text-emerald-300">{new Date(mockData.timestamp).toLocaleTimeString()}</span>
          </div>
        </div>
      </div>

      <div className="bg-gray-700/50 p-4 rounded-lg border border-gray-600">
        <h3 className="text-lg font-medium mb-2">Sensor Data</h3>
        <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
          {Object.entries(mockData.sensor_data).map(([key, value]) => (
            <div key={key} className="bg-gray-800 p-3 rounded-md">
              <div className="text-gray-400 text-sm mb-1 capitalize">{key}</div>
              <div className="text-xl font-medium">{value}</div>
            </div>
          ))}
        </div>
      </div>
      
      <div className="bg-gray-700/50 p-4 rounded-lg border border-gray-600">
        <h3 className="text-lg font-medium mb-2">Raw Response</h3>
        <pre className="bg-gray-900 p-3 rounded-md overflow-auto text-xs font-mono text-gray-300 max-h-48">
          {JSON.stringify(mockData, null, 2)}
        </pre>
      </div>
    </div>
  );
};

export default ApiDataDisplay;