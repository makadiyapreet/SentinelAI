import { useState, useEffect } from 'react'
import {
  MagnifyingGlassIcon,
  FunnelIcon,
  ArrowDownTrayIcon,
  SparklesIcon,
  ArrowPathIcon,
  EyeIcon
} from '@heroicons/react/24/outline'
import AIExplainModal from '../components/AIExplainModal'

const SEVERITY_BADGES = {
  CRITICAL: 'bg-rose-500/20 text-rose-300 border-rose-500/30',
  HIGH: 'bg-orange-500/20 text-orange-300 border-orange-500/30',
  MEDIUM: 'bg-amber-500/20 text-amber-300 border-amber-500/30',
  LOW: 'bg-emerald-500/20 text-emerald-300 border-emerald-500/30',
}

const ATTACK_BADGES = {
  'SQL_INJECTION': 'bg-rose-500/10 text-rose-400 border-rose-500/20',
  'XSS': 'bg-orange-500/10 text-orange-400 border-orange-500/20',
  'PATH_TRAVERSAL': 'bg-amber-500/10 text-amber-400 border-amber-500/20',
  'COMMAND_INJECTION': 'bg-violet-500/10 text-violet-400 border-violet-500/20',
  'SSRF': 'bg-blue-500/10 text-blue-400 border-blue-500/20',
}

function Logs() {
  const [logs, setLogs] = useState([])
  const [loading, setLoading] = useState(true)
  const [searchQuery, setSearchQuery] = useState('')
  const [filters, setFilters] = useState({
    severity: '',
    attackType: '',
    blocked: '',
    dateRange: '24h',
  })
  const [selectedLog, setSelectedLog] = useState(null)
  const [showExplainModal, setShowExplainModal] = useState(false)

  useEffect(() => {
    fetchLogs()
  }, [filters])

  const fetchLogs = async () => {
    setLoading(true)
    try {
      const mockLogs = Array.from({ length: 50 }, (_, i) => ({
        id: `log-${i}`,
        timestamp: new Date(Date.now() - Math.random() * 86400000).toISOString(),
        ip_address: `${Math.floor(Math.random() * 255)}.${Math.floor(Math.random() * 255)}.${Math.floor(Math.random() * 255)}.${Math.floor(Math.random() * 255)}`,
        country: ['China', 'Russia', 'USA', 'Germany', 'Brazil'][Math.floor(Math.random() * 5)],
        attack_type: ['SQL_INJECTION', 'XSS', 'PATH_TRAVERSAL', 'COMMAND_INJECTION', 'SSRF'][Math.floor(Math.random() * 5)],
        severity: ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'][Math.floor(Math.random() * 4)],
        endpoint: ['/api/login', '/api/search', '/api/users', '/admin', '/api/upload'][Math.floor(Math.random() * 5)],
        method: ['GET', 'POST', 'PUT'][Math.floor(Math.random() * 3)],
        payload: [
          "' OR '1'='1",
          "<script>alert('xss')</script>",
          "../../../etc/passwd",
          "; cat /etc/passwd",
          "http://169.254.169.254/latest/meta-data/"
        ][Math.floor(Math.random() * 5)],
        blocked: Math.random() > 0.2,
        ml_score: Math.random().toFixed(3),
        rule_matched: `RULE-${Math.floor(Math.random() * 100)}`,
      }))
      setLogs(mockLogs)
    } catch (error) {
      console.error('Failed to fetch logs:', error)
    } finally {
      setLoading(false)
    }
  }

  const handleExplain = (log) => {
    setSelectedLog(log)
    setShowExplainModal(true)
  }

  const exportLogs = (format) => {
    console.log(`Exporting logs as ${format}`)
  }

  const filteredLogs = logs.filter(log => {
    if (searchQuery) {
      const query = searchQuery.toLowerCase()
      if (!log.ip_address.includes(query) &&
          !log.endpoint.toLowerCase().includes(query) &&
          !log.payload.toLowerCase().includes(query)) {
        return false
      }
    }
    if (filters.severity && log.severity !== filters.severity) return false
    if (filters.attackType && log.attack_type !== filters.attackType) return false
    if (filters.blocked === 'true' && !log.blocked) return false
    if (filters.blocked === 'false' && log.blocked) return false
    return true
  })

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4">
        <div>
          <h2 className="text-2xl font-bold text-white">Attack Logs</h2>
          <p className="text-gray-400 mt-1">Analyze and investigate security events</p>
        </div>
        <div className="flex items-center space-x-3">
          <button
            onClick={fetchLogs}
            className="p-2 rounded-xl bg-gray-800 text-gray-400 hover:text-white hover:bg-gray-700 transition-colors"
          >
            <ArrowPathIcon className="h-5 w-5" />
          </button>
          <button
            onClick={() => exportLogs('csv')}
            className="flex items-center px-4 py-2 rounded-xl bg-gray-800 text-white hover:bg-gray-700 transition-colors"
          >
            <ArrowDownTrayIcon className="h-4 w-4 mr-2" />
            Export CSV
          </button>
          <button
            onClick={() => exportLogs('json')}
            className="flex items-center px-4 py-2 rounded-xl bg-gradient-to-r from-blue-600 to-violet-600 text-white hover:opacity-90 transition-opacity shadow-lg shadow-blue-500/25"
          >
            <ArrowDownTrayIcon className="h-4 w-4 mr-2" />
            Export JSON
          </button>
        </div>
      </div>

      {/* Filters */}
      <div className="glass rounded-2xl p-4">
        <div className="grid grid-cols-1 md:grid-cols-5 gap-4">
          {/* Search */}
          <div className="md:col-span-2 relative">
            <MagnifyingGlassIcon className="h-5 w-5 absolute left-4 top-1/2 transform -translate-y-1/2 text-gray-400" />
            <input
              type="text"
              placeholder="Search IP, endpoint, payload..."
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              className="w-full pl-12 pr-4 py-3 bg-gray-800/50 border border-gray-700 rounded-xl text-white placeholder-gray-500 focus:outline-none focus:border-blue-500 focus:ring-1 focus:ring-blue-500 transition-all"
            />
          </div>

          {/* Severity filter */}
          <select
            value={filters.severity}
            onChange={(e) => setFilters({ ...filters, severity: e.target.value })}
            className="px-4 py-3 bg-gray-800/50 border border-gray-700 rounded-xl text-white focus:outline-none focus:border-blue-500 transition-all cursor-pointer"
          >
            <option value="">All Severities</option>
            <option value="CRITICAL">Critical</option>
            <option value="HIGH">High</option>
            <option value="MEDIUM">Medium</option>
            <option value="LOW">Low</option>
          </select>

          {/* Attack type filter */}
          <select
            value={filters.attackType}
            onChange={(e) => setFilters({ ...filters, attackType: e.target.value })}
            className="px-4 py-3 bg-gray-800/50 border border-gray-700 rounded-xl text-white focus:outline-none focus:border-blue-500 transition-all cursor-pointer"
          >
            <option value="">All Attack Types</option>
            <option value="SQL_INJECTION">SQL Injection</option>
            <option value="XSS">XSS</option>
            <option value="PATH_TRAVERSAL">Path Traversal</option>
            <option value="COMMAND_INJECTION">Command Injection</option>
            <option value="SSRF">SSRF</option>
          </select>

          {/* Blocked filter */}
          <select
            value={filters.blocked}
            onChange={(e) => setFilters({ ...filters, blocked: e.target.value })}
            className="px-4 py-3 bg-gray-800/50 border border-gray-700 rounded-xl text-white focus:outline-none focus:border-blue-500 transition-all cursor-pointer"
          >
            <option value="">All Status</option>
            <option value="true">Blocked</option>
            <option value="false">Allowed</option>
          </select>
        </div>
      </div>

      {/* Logs Table */}
      <div className="glass rounded-2xl overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full table-modern">
            <thead>
              <tr className="bg-gradient-to-r from-blue-500/5 to-violet-500/5 border-b border-gray-700/50">
                <th className="px-6 py-4 text-left text-xs font-semibold text-gray-400 uppercase tracking-wider">Time</th>
                <th className="px-6 py-4 text-left text-xs font-semibold text-gray-400 uppercase tracking-wider">IP / Location</th>
                <th className="px-6 py-4 text-left text-xs font-semibold text-gray-400 uppercase tracking-wider">Attack Type</th>
                <th className="px-6 py-4 text-left text-xs font-semibold text-gray-400 uppercase tracking-wider">Severity</th>
                <th className="px-6 py-4 text-left text-xs font-semibold text-gray-400 uppercase tracking-wider">Endpoint</th>
                <th className="px-6 py-4 text-left text-xs font-semibold text-gray-400 uppercase tracking-wider">Payload</th>
                <th className="px-6 py-4 text-left text-xs font-semibold text-gray-400 uppercase tracking-wider">Status</th>
                <th className="px-6 py-4 text-left text-xs font-semibold text-gray-400 uppercase tracking-wider">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-gray-800">
              {loading ? (
                <tr>
                  <td colSpan={8} className="px-6 py-12 text-center">
                    <div className="flex flex-col items-center">
                      <ArrowPathIcon className="h-8 w-8 text-gray-500 animate-spin mb-3" />
                      <p className="text-gray-400">Loading logs...</p>
                    </div>
                  </td>
                </tr>
              ) : filteredLogs.length === 0 ? (
                <tr>
                  <td colSpan={8} className="px-6 py-12 text-center">
                    <div className="flex flex-col items-center">
                      <FunnelIcon className="h-8 w-8 text-gray-500 mb-3" />
                      <p className="text-gray-400">No logs found matching your criteria</p>
                    </div>
                  </td>
                </tr>
              ) : (
                filteredLogs.map((log) => (
                  <tr key={log.id} className="hover:bg-white/[0.02] transition-colors">
                    <td className="px-6 py-4 text-sm text-gray-400 whitespace-nowrap">
                      {new Date(log.timestamp).toLocaleTimeString()}
                    </td>
                    <td className="px-6 py-4">
                      <div className="text-sm font-mono text-white">{log.ip_address}</div>
                      <div className="text-xs text-gray-500">{log.country}</div>
                    </td>
                    <td className="px-6 py-4">
                      <span className={`inline-flex px-2.5 py-1 text-xs font-medium rounded-lg border ${ATTACK_BADGES[log.attack_type] || 'bg-gray-500/10 text-gray-400 border-gray-500/20'}`}>
                        {log.attack_type.replace(/_/g, ' ')}
                      </span>
                    </td>
                    <td className="px-6 py-4">
                      <span className={`inline-flex px-2.5 py-1 text-xs font-medium rounded-lg border ${SEVERITY_BADGES[log.severity]}`}>
                        {log.severity}
                      </span>
                    </td>
                    <td className="px-6 py-4 text-sm">
                      <span className="text-blue-400 font-medium">{log.method}</span>
                      <span className="text-gray-400 ml-1">{log.endpoint}</span>
                    </td>
                    <td className="px-6 py-4 text-sm text-gray-400 font-mono max-w-xs truncate">
                      <code className="px-2 py-1 bg-gray-800 rounded text-rose-300">{log.payload}</code>
                    </td>
                    <td className="px-6 py-4">
                      {log.blocked ? (
                        <span className="inline-flex px-2.5 py-1 text-xs font-medium rounded-lg bg-rose-500/20 text-rose-300 border border-rose-500/30">
                          BLOCKED
                        </span>
                      ) : (
                        <span className="inline-flex px-2.5 py-1 text-xs font-medium rounded-lg bg-amber-500/20 text-amber-300 border border-amber-500/30">
                          LOGGED
                        </span>
                      )}
                    </td>
                    <td className="px-6 py-4">
                      <div className="flex items-center space-x-2">
                        <button
                          onClick={() => handleExplain(log)}
                          className="flex items-center px-3 py-1.5 text-xs font-medium bg-gradient-to-r from-violet-600 to-purple-600 text-white rounded-lg hover:opacity-90 transition-opacity shadow-lg shadow-violet-500/25"
                        >
                          <SparklesIcon className="h-3.5 w-3.5 mr-1" />
                          AI Explain
                        </button>
                        <button className="p-1.5 rounded-lg text-gray-400 hover:text-white hover:bg-gray-700 transition-colors">
                          <EyeIcon className="h-4 w-4" />
                        </button>
                      </div>
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>

        {/* Pagination */}
        {filteredLogs.length > 0 && (
          <div className="flex items-center justify-between px-6 py-4 border-t border-gray-800">
            <p className="text-sm text-gray-400">
              Showing <span className="font-medium text-white">{filteredLogs.length}</span> results
            </p>
            <div className="flex items-center space-x-2">
              <button className="px-4 py-2 text-sm text-gray-400 bg-gray-800 rounded-lg hover:bg-gray-700 transition-colors">
                Previous
              </button>
              <button className="px-4 py-2 text-sm text-white bg-blue-600 rounded-lg hover:bg-blue-500 transition-colors">
                Next
              </button>
            </div>
          </div>
        )}
      </div>

      {/* AI Explanation Modal */}
      {showExplainModal && selectedLog && (
        <AIExplainModal
          log={selectedLog}
          onClose={() => setShowExplainModal(false)}
        />
      )}
    </div>
  )
}

export default Logs
