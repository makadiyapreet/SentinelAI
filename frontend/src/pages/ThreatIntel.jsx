import { useState, useEffect } from 'react'
import { 
  MagnifyingGlassIcon,
  ShieldExclamationIcon,
  GlobeAltIcon,
  NoSymbolIcon
} from '@heroicons/react/24/outline'

function ThreatIntel() {
  const [searchIP, setSearchIP] = useState('')
  const [ipData, setIpData] = useState(null)
  const [searching, setSearching] = useState(false)
  const [blockedToday, setBlockedToday] = useState([])
  const [torHits, setTorHits] = useState(0)
  const [vpnHits, setVpnHits] = useState(0)
  
  useEffect(() => {
    fetchStats()
  }, [])
  
  const fetchStats = async () => {
    // Mock data
    setBlockedToday([
      { ip: '45.33.32.156', country: 'RU', abuseScore: 95, reason: 'Known attacker' },
      { ip: '123.45.67.89', country: 'CN', abuseScore: 88, reason: 'Bot network' },
      { ip: '98.76.54.32', country: 'US', abuseScore: 72, reason: 'Scanning activity' },
    ])
    setTorHits(42)
    setVpnHits(156)
  }
  
  const searchIPAddress = async () => {
    if (!searchIP) return
    setSearching(true)
    setIpData(null)
    
    try {
      // In production, call API
      await new Promise(resolve => setTimeout(resolve, 1000))
      
      setIpData({
        ip: searchIP,
        country: 'Russia',
        city: 'Moscow',
        isp: 'Evil Hosting Ltd',
        asn: 'AS12345',
        abuseScore: 95,
        isTor: false,
        isVPN: true,
        isProxy: false,
        isDatacenter: true,
        reports: [
          { date: '2024-12-10', category: 'Web Attack', comment: 'SQL injection attempts' },
          { date: '2024-12-08', category: 'Brute Force', comment: 'SSH brute force' },
          { date: '2024-12-05', category: 'Port Scan', comment: 'Aggressive port scanning' },
        ]
      })
    } finally {
      setSearching(false)
    }
  }
  
  const blockIP = async (ip) => {
    console.log(`Blocking IP: ${ip}`)
    // In production, call API
  }
  
  return (
    <div className="space-y-6">
      <h2 className="text-2xl font-bold text-white">Threat Intelligence</h2>
      
      {/* Stats */}
      <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
        <div className="bg-gray-800 rounded-xl border border-gray-700 p-6">
          <div className="flex items-center justify-between">
            <div>
              <p className="text-sm text-gray-400">Auto-blocked Today</p>
              <p className="text-3xl font-bold text-white">{blockedToday.length}</p>
            </div>
            <ShieldExclamationIcon className="h-8 w-8 text-red-500" />
          </div>
        </div>
        
        <div className="bg-gray-800 rounded-xl border border-gray-700 p-6">
          <div className="flex items-center justify-between">
            <div>
              <p className="text-sm text-gray-400">Tor Exit Nodes Blocked</p>
              <p className="text-3xl font-bold text-white">{torHits}</p>
            </div>
            <GlobeAltIcon className="h-8 w-8 text-purple-500" />
          </div>
        </div>
        
        <div className="bg-gray-800 rounded-xl border border-gray-700 p-6">
          <div className="flex items-center justify-between">
            <div>
              <p className="text-sm text-gray-400">VPN/Proxy Hits</p>
              <p className="text-3xl font-bold text-white">{vpnHits}</p>
            </div>
            <NoSymbolIcon className="h-8 w-8 text-yellow-500" />
          </div>
        </div>
      </div>
      
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        {/* IP Lookup */}
        <div className="bg-gray-800 rounded-xl border border-gray-700 p-6">
          <h3 className="text-lg font-semibold text-white mb-4">IP Reputation Lookup</h3>
          
          <div className="flex space-x-2 mb-4">
            <div className="flex-1 relative">
              <MagnifyingGlassIcon className="h-5 w-5 absolute left-3 top-1/2 transform -translate-y-1/2 text-gray-400" />
              <input
                type="text"
                placeholder="Enter IP address..."
                value={searchIP}
                onChange={(e) => setSearchIP(e.target.value)}
                onKeyPress={(e) => e.key === 'Enter' && searchIPAddress()}
                className="w-full pl-10 pr-4 py-2 bg-gray-700 border border-gray-600 rounded-lg text-white placeholder-gray-400 focus:outline-none focus:border-blue-500"
              />
            </div>
            <button
              onClick={searchIPAddress}
              disabled={searching}
              className="px-4 py-2 bg-blue-600 text-white rounded-lg hover:bg-blue-500 disabled:opacity-50"
            >
              {searching ? 'Searching...' : 'Lookup'}
            </button>
          </div>
          
          {ipData && (
            <div className="space-y-4">
              {/* IP Info */}
              <div className="grid grid-cols-2 gap-4">
                <div>
                  <p className="text-sm text-gray-400">IP Address</p>
                  <p className="text-white font-mono">{ipData.ip}</p>
                </div>
                <div>
                  <p className="text-sm text-gray-400">Location</p>
                  <p className="text-white">{ipData.city}, {ipData.country}</p>
                </div>
                <div>
                  <p className="text-sm text-gray-400">ISP</p>
                  <p className="text-white">{ipData.isp}</p>
                </div>
                <div>
                  <p className="text-sm text-gray-400">ASN</p>
                  <p className="text-white font-mono">{ipData.asn}</p>
                </div>
              </div>
              
              {/* Abuse Score */}
              <div>
                <p className="text-sm text-gray-400 mb-2">AbuseIPDB Confidence Score</p>
                <div className="flex items-center">
                  <div className="flex-1 h-4 bg-gray-700 rounded-full overflow-hidden">
                    <div 
                      className={`h-full ${
                        ipData.abuseScore > 80 ? 'bg-red-500' :
                        ipData.abuseScore > 50 ? 'bg-orange-500' :
                        ipData.abuseScore > 20 ? 'bg-yellow-500' :
                        'bg-green-500'
                      }`}
                      style={{ width: `${ipData.abuseScore}%` }}
                    />
                  </div>
                  <span className="ml-3 text-white font-bold">{ipData.abuseScore}%</span>
                </div>
              </div>
              
              {/* Flags */}
              <div className="flex flex-wrap gap-2">
                {ipData.isTor && (
                  <span className="px-2 py-1 text-xs bg-purple-900 text-purple-200 rounded-full">Tor Exit Node</span>
                )}
                {ipData.isVPN && (
                  <span className="px-2 py-1 text-xs bg-yellow-900 text-yellow-200 rounded-full">VPN</span>
                )}
                {ipData.isProxy && (
                  <span className="px-2 py-1 text-xs bg-orange-900 text-orange-200 rounded-full">Proxy</span>
                )}
                {ipData.isDatacenter && (
                  <span className="px-2 py-1 text-xs bg-blue-900 text-blue-200 rounded-full">Datacenter</span>
                )}
              </div>
              
              {/* Actions */}
              <button
                onClick={() => blockIP(ipData.ip)}
                className="w-full px-4 py-2 bg-red-600 text-white rounded-lg hover:bg-red-500"
              >
                Block This IP
              </button>
            </div>
          )}
        </div>
        
        {/* Auto-blocked IPs */}
        <div className="bg-gray-800 rounded-xl border border-gray-700 p-6">
          <h3 className="text-lg font-semibold text-white mb-4">Auto-blocked by Threat Intel</h3>
          
          <div className="space-y-3">
            {blockedToday.map((entry, i) => (
              <div key={i} className="flex items-center justify-between p-3 bg-gray-700/50 rounded-lg">
                <div>
                  <p className="text-white font-mono">{entry.ip}</p>
                  <p className="text-xs text-gray-400">{entry.reason}</p>
                </div>
                <div className="text-right">
                  <span className="px-2 py-1 text-xs bg-gray-600 text-white rounded">{entry.country}</span>
                  <p className="text-sm mt-1">
                    <span className={`font-bold ${
                      entry.abuseScore > 80 ? 'text-red-400' : 'text-orange-400'
                    }`}>{entry.abuseScore}%</span>
                    <span className="text-gray-400 ml-1">abuse score</span>
                  </p>
                </div>
              </div>
            ))}
          </div>
        </div>
      </div>
    </div>
  )
}

export default ThreatIntel
