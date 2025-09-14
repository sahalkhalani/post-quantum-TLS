import React from 'react';
import { Settings, AlertTriangle } from 'lucide-react';

interface ConfigPanelProps {
  config: {
    apiEndpoint: string;
    refreshInterval: number;
    usePostQuantum: boolean;
  };
  onConfigChange: (config: ConfigPanelProps['config']) => void;
  disabled: boolean;
}

const ConfigPanel: React.FC<ConfigPanelProps> = ({
  config,
  onConfigChange,
  disabled,
}) => {
  const handleChange = (
    e: React.ChangeEvent<HTMLInputElement | HTMLSelectElement>
  ) => {
    const { name, value, type } = e.target as HTMLInputElement;
    
    onConfigChange({
      ...config,
      [name]: type === 'checkbox' 
        ? (e.target as HTMLInputElement).checked 
        : type === 'number' 
          ? parseInt(value, 10) 
          : value,
    });
  };

  return (
    <div className="mt-6">
      <h3 className="text-lg font-semibold mb-3 flex items-center">
        <Settings className="h-5 w-5 mr-2 text-emerald-400" />
        Configuration
      </h3>

      {disabled && (
        <div className="mb-4 p-3 bg-amber-900/30 border border-amber-800 rounded-md flex items-center">
          <AlertTriangle className="h-4 w-4 text-amber-400 mr-2" />
          <p className="text-amber-200 text-xs">
            Disconnect before changing configuration
          </p>
        </div>
      )}
      
      <div className="space-y-4">
        <div>
          <label className="block text-sm font-medium text-gray-300 mb-1">
            API Endpoint
          </label>
          <input
            type="text"
            name="apiEndpoint"
            value={config.apiEndpoint}
            onChange={handleChange}
            disabled={disabled}
            className={`w-full p-2 bg-gray-700 border ${
              disabled ? 'border-gray-600' : 'border-gray-500'
            } rounded-md text-sm focus:ring-1 focus:ring-emerald-500 focus:border-emerald-500`}
          />
        </div>
        
        <div>
          <label className="block text-sm font-medium text-gray-300 mb-1">
            Refresh Interval (ms)
          </label>
          <input
            type="number"
            name="refreshInterval"
            min="500"
            max="60000"
            value={config.refreshInterval}
            onChange={handleChange}
            disabled={disabled}
            className={`w-full p-2 bg-gray-700 border ${
              disabled ? 'border-gray-600' : 'border-gray-500'
            } rounded-md text-sm focus:ring-1 focus:ring-emerald-500 focus:border-emerald-500`}
          />
        </div>
        
        <div className="flex items-center">
          <input
            type="checkbox"
            id="usePostQuantum"
            name="usePostQuantum"
            checked={config.usePostQuantum}
            onChange={handleChange}
            disabled={disabled}
            className={`h-4 w-4 rounded ${
              disabled ? 'bg-gray-700' : 'bg-gray-600'
            } text-emerald-500 focus:ring-emerald-500`}
          />
          <label
            htmlFor="usePostQuantum"
            className="ml-2 block text-sm text-gray-300"
          >
            Use Post-Quantum Cryptography
          </label>
        </div>
      </div>
    </div>
  );
};

export default ConfigPanel;