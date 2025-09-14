import React, { useState, useEffect } from 'react';
import { Shield, ShieldCheck, ShieldAlert, RefreshCw, Server } from 'lucide-react';
import ConnectionStatus from './components/ConnectionStatus';
import ApiDataDisplay from './components/ApiDataDisplay';
import ConfigPanel from './components/ConfigPanel';
import { fetchApiData } from './services/apiService';

function App() {
  const [isConnected, setIsConnected] = useState(false);
  const [connectionStatus, setConnectionStatus] = useState('Disconnected');
  const [apiData, setApiData] = useState<any>(null);
  const [isLoading, setIsLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [config, setConfig] = useState({
    apiEndpoint: 'https://api.example.com/data',
    refreshInterval: 5000,
    usePostQuantum: true,
  });

  useEffect(() => {
    let interval: number | undefined;

    if (isConnected) {
      // Fetch data immediately on connection
      fetchData();
      
      // Set up interval for continuous data fetching
      interval = setInterval(fetchData, config.refreshInterval) as unknown as number;
    }

    return () => {
      if (interval) clearInterval(interval);
    };
  }, [isConnected, config.apiEndpoint, config.refreshInterval]);

  const fetchData = async () => {
    try {
      setIsLoading(true);
      setError(null);
      const data = await fetchApiData(config.apiEndpoint);
      setApiData(data);
      setConnectionStatus('Connected - Data received');
    } catch (err) {
      setError(`Error fetching data: ${err instanceof Error ? err.message : 'Unknown error'}`);
      setConnectionStatus('Error');
    } finally {
      setIsLoading(false);
    }
  };

  const handleConnect = () => {
    setConnectionStatus('Connecting...');
    
    // Simulate connection process
    setTimeout(() => {
      setIsConnected(true);
      setConnectionStatus('Connected');
    }, 1500);
  };

  const handleDisconnect = () => {
    setIsConnected(false);
    setConnectionStatus('Disconnected');
    setApiData(null);
  };

  const handleConfigChange = (newConfig: typeof config) => {
    setConfig(newConfig);
    
    // If already connected, reconnect with new settings
    if (isConnected) {
      handleDisconnect();
      setTimeout(handleConnect, 500);
    }
  };

  return (
    <div className="min-h-screen bg-gradient-to-b from-gray-900 to-gray-800 text-white">
      <header className="border-b border-gray-700 p-4">
        <div className="container mx-auto flex items-center justify-between">
          <div className="flex items-center space-x-2">
            <Shield className="h-8 w-8 text-emerald-400" />
            <h1 className="text-2xl font-bold">Post-Quantum TLS Client</h1>
          </div>
          <div className="flex items-center space-x-3">
            <span className="text-sm">Raspberry Pi Implementation</span>
            <Server className="h-5 w-5 text-emerald-400" />
          </div>
        </div>
      </header>
      
      <main className="container mx-auto p-6">
        <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
          <div className="lg:col-span-1">
            <div className="bg-gray-800 rounded-lg p-6 shadow-lg border border-gray-700">
              <h2 className="text-xl font-semibold mb-4 flex items-center">
                <ShieldCheck className="h-5 w-5 mr-2 text-emerald-400" />
                Connection Status
              </h2>
              
              <ConnectionStatus 
                isConnected={isConnected} 
                status={connectionStatus}
                onConnect={handleConnect}
                onDisconnect={handleDisconnect}
                isLoading={isLoading}
              />
              
              <ConfigPanel 
                config={config} 
                onConfigChange={handleConfigChange} 
                disabled={isConnected}
              />
            </div>
          </div>
          
          <div className="lg:col-span-2">
            <div className="bg-gray-800 rounded-lg p-6 shadow-lg h-full border border-gray-700">
              <div className="flex items-center justify-between mb-4">
                <h2 className="text-xl font-semibold flex items-center">
                  <Server className="h-5 w-5 mr-2 text-emerald-400" />
                  API Data
                </h2>
                
                {isConnected && (
                  <button 
                    onClick={fetchData} 
                    className="flex items-center text-sm bg-gray-700 hover:bg-gray-600 px-3 py-1 rounded-md transition-colors"
                    disabled={isLoading}
                  >
                    <RefreshCw className={`h-4 w-4 mr-1 ${isLoading ? 'animate-spin' : ''}`} />
                    Refresh
                  </button>
                )}
              </div>
              
              {error && (
                <div className="mb-4 p-3 bg-red-900/50 border border-red-800 rounded-md flex items-center">
                  <ShieldAlert className="h-5 w-5 text-red-400 mr-2" />
                  <p className="text-red-200 text-sm">{error}</p>
                </div>
              )}
              
              <ApiDataDisplay data={apiData} isLoading={isLoading} isConnected={isConnected} />
            </div>
          </div>
        </div>
      </main>
      
      <footer className="border-t border-gray-700 mt-8 py-4">
        <div className="container mx-auto px-6 text-center text-gray-400 text-sm">
          Post-Quantum TLS Implementation using wolfSSL for Raspberry Pi
        </div>
      </footer>
    </div>
  );
}

export default App;