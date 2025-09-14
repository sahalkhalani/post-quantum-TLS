import React from 'react';
import { Shield, ShieldOff, Loader } from 'lucide-react';

interface ConnectionStatusProps {
  isConnected: boolean;
  status: string;
  isLoading: boolean;
  onConnect: () => void;
  onDisconnect: () => void;
}

const ConnectionStatus: React.FC<ConnectionStatusProps> = ({
  isConnected,
  status,
  isLoading,
  onConnect,
  onDisconnect,
}) => {
  return (
    <div className="mb-6">
      <div className="flex items-center justify-between mb-4">
        <div className="flex items-center">
          {isConnected ? (
            <Shield className="h-5 w-5 mr-2 text-emerald-400" />
          ) : (
            <ShieldOff className="h-5 w-5 mr-2 text-gray-400" />
          )}
          <span className="font-medium">Status:</span>
        </div>
        <span
          className={`text-sm px-2 py-1 rounded-full ${
            isConnected
              ? 'bg-emerald-900/30 text-emerald-400'
              : 'bg-gray-700 text-gray-300'
          }`}
        >
          {status}
        </span>
      </div>

      <div className="flex space-x-3">
        <button
          onClick={onConnect}
          disabled={isConnected || isLoading}
          className={`flex-1 py-2 px-4 rounded-md flex items-center justify-center transition-colors ${
            isConnected || isLoading
              ? 'bg-gray-700 text-gray-400 cursor-not-allowed'
              : 'bg-emerald-600 hover:bg-emerald-500 text-white'
          }`}
        >
          {isLoading ? (
            <>
              <Loader className="h-4 w-4 mr-2 animate-spin" />
              Connecting...
            </>
          ) : (
            'Connect'
          )}
        </button>
        <button
          onClick={onDisconnect}
          disabled={!isConnected || isLoading}
          className={`flex-1 py-2 px-4 rounded-md transition-colors ${
            !isConnected || isLoading
              ? 'bg-gray-700 text-gray-400 cursor-not-allowed'
              : 'bg-red-600 hover:bg-red-500 text-white'
          }`}
        >
          Disconnect
        </button>
      </div>
    </div>
  );
};

export default ConnectionStatus;