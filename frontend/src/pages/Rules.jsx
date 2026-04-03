import { useState, useEffect } from 'react'
import {
  PlusIcon,
  PencilIcon,
  TrashIcon,
  ShieldCheckIcon,
  ExclamationTriangleIcon,
  MagnifyingGlassIcon,
  LinkIcon
} from '@heroicons/react/24/outline'

const SEVERITY_BADGES = {
  CRITICAL: 'bg-rose-500/20 text-rose-300 border-rose-500/30',
  HIGH: 'bg-orange-500/20 text-orange-300 border-orange-500/30',
  MEDIUM: 'bg-amber-500/20 text-amber-300 border-amber-500/30',
  LOW: 'bg-emerald-500/20 text-emerald-300 border-emerald-500/30',
}

function Rules() {
  const [rules, setRules] = useState([])
  const [virtualPatches, setVirtualPatches] = useState([])
  const [loading, setLoading] = useState(true)
  const [activeTab, setActiveTab] = useState('rules')
  const [showAddModal, setShowAddModal] = useState(false)
  const [searchQuery, setSearchQuery] = useState('')

  useEffect(() => {
    fetchRules()
    fetchVirtualPatches()
  }, [])

  const fetchRules = async () => {
    try {
      const mockRules = [
        { id: 'SQL-001', name: 'SQL Injection - Basic', pattern: "\\bOR\\b.*=.*\\b|\\bUNION\\b.*\\bSELECT\\b", owasp: 'A03', severity: 'CRITICAL', enabled: true, hits: 1523 },
        { id: 'SQL-002', name: 'SQL Injection - Comments', pattern: "--.*$|#.*$|/\\*.*\\*/", owasp: 'A03', severity: 'HIGH', enabled: true, hits: 892 },
        { id: 'XSS-001', name: 'XSS - Script Tags', pattern: "<script[^>]*>", owasp: 'A03', severity: 'CRITICAL', enabled: true, hits: 2341 },
        { id: 'XSS-002', name: 'XSS - Event Handlers', pattern: "\\bon\\w+\\s*=", owasp: 'A03', severity: 'HIGH', enabled: true, hits: 1205 },
        { id: 'PATH-001', name: 'Path Traversal', pattern: "\\.\\./|\\.\\.\\\\" , owasp: 'A01', severity: 'HIGH', enabled: true, hits: 756 },
        { id: 'CMD-001', name: 'Command Injection', pattern: ";\\s*\\w+|\\|\\s*\\w+|`.*`|\\$\\(", owasp: 'A03', severity: 'CRITICAL', enabled: true, hits: 432 },
        { id: 'SSRF-001', name: 'SSRF - Internal IP', pattern: "127\\.0\\.0\\.1|localhost|169\\.254\\.169\\.254", owasp: 'A10', severity: 'CRITICAL', enabled: true, hits: 289 },
        { id: 'LDAP-001', name: 'LDAP Injection', pattern: "\\*\\)\\(|\\)\\(\\|", owasp: 'A03', severity: 'HIGH', enabled: true, hits: 67 },
      ]
      setRules(mockRules)
    } catch (error) {
      console.error('Failed to fetch rules:', error)
    } finally {
      setLoading(false)
    }
  }

  const fetchVirtualPatches = async () => {
    try {
      const mockPatches = [
        {
          id: 'CVE-2021-44228',
          name: 'Log4Shell RCE',
          cve: 'CVE-2021-44228',
          pattern: '\\$\\{jndi:',
          severity: 'CRITICAL',
          applied: '2021-12-10',
          expires: null,
          hits: 15432
        },
        {
          id: 'CVE-2023-34362',
          name: 'MOVEit SQL Injection',
          cve: 'CVE-2023-34362',
          pattern: 'machine2.*human2',
          severity: 'CRITICAL',
          applied: '2023-06-01',
          expires: null,
          hits: 892
        },
        {
          id: 'CVE-2024-3400',
          name: 'PAN-OS Command Injection',
          cve: 'CVE-2024-3400',
          pattern: 'SESSID.*\\|.*\\$',
          severity: 'CRITICAL',
          applied: '2024-04-12',
          expires: '2025-04-12',
          hits: 234
        },
      ]
      setVirtualPatches(mockPatches)
    } catch (error) {
      console.error('Failed to fetch virtual patches:', error)
    }
  }

  const toggleRule = async (ruleId) => {
    setRules(rules.map(rule =>
      rule.id === ruleId ? { ...rule, enabled: !rule.enabled } : rule
    ))
  }

  const deleteRule = async (ruleId) => {
    if (confirm('Are you sure you want to delete this rule?')) {
      setRules(rules.filter(rule => rule.id !== ruleId))
    }
  }

  const filteredRules = rules.filter(rule =>
    rule.name.toLowerCase().includes(searchQuery.toLowerCase()) ||
    rule.id.toLowerCase().includes(searchQuery.toLowerCase())
  )

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4">
        <div>
          <h2 className="text-2xl font-bold text-white">WAF Rules</h2>
          <p className="text-gray-400 mt-1">Manage detection rules and virtual patches</p>
        </div>
        <button
          onClick={() => setShowAddModal(true)}
          className="flex items-center px-4 py-2 rounded-xl bg-gradient-to-r from-blue-600 to-violet-600 text-white hover:opacity-90 transition-opacity shadow-lg shadow-blue-500/25"
        >
          <PlusIcon className="h-5 w-5 mr-2" />
          Add Rule
        </button>
      </div>

      {/* Tabs */}
      <div className="flex items-center space-x-1 p-1 bg-gray-800/50 rounded-xl w-fit">
        <button
          onClick={() => setActiveTab('rules')}
          className={`flex items-center px-4 py-2 rounded-lg text-sm font-medium transition-all ${
            activeTab === 'rules'
              ? 'bg-gradient-to-r from-blue-600 to-violet-600 text-white shadow-lg'
              : 'text-gray-400 hover:text-white'
          }`}
        >
          <ShieldCheckIcon className="h-4 w-4 mr-2" />
          Detection Rules
          <span className={`ml-2 px-2 py-0.5 text-xs rounded-full ${
            activeTab === 'rules' ? 'bg-white/20' : 'bg-gray-700'
          }`}>
            {rules.length}
          </span>
        </button>
        <button
          onClick={() => setActiveTab('virtual')}
          className={`flex items-center px-4 py-2 rounded-lg text-sm font-medium transition-all ${
            activeTab === 'virtual'
              ? 'bg-gradient-to-r from-blue-600 to-violet-600 text-white shadow-lg'
              : 'text-gray-400 hover:text-white'
          }`}
        >
          <ExclamationTriangleIcon className="h-4 w-4 mr-2" />
          Virtual Patches
          <span className={`ml-2 px-2 py-0.5 text-xs rounded-full ${
            activeTab === 'virtual' ? 'bg-white/20' : 'bg-gray-700'
          }`}>
            {virtualPatches.length}
          </span>
        </button>
      </div>

      {/* Search */}
      <div className="relative max-w-md">
        <MagnifyingGlassIcon className="h-5 w-5 absolute left-4 top-1/2 transform -translate-y-1/2 text-gray-400" />
        <input
          type="text"
          placeholder="Search rules..."
          value={searchQuery}
          onChange={(e) => setSearchQuery(e.target.value)}
          className="w-full pl-12 pr-4 py-3 bg-gray-800/50 border border-gray-700 rounded-xl text-white placeholder-gray-500 focus:outline-none focus:border-blue-500 focus:ring-1 focus:ring-blue-500 transition-all"
        />
      </div>

      {/* Rules Table */}
      {activeTab === 'rules' && (
        <div className="glass rounded-2xl overflow-hidden">
          <table className="w-full table-modern">
            <thead>
              <tr className="bg-gradient-to-r from-blue-500/5 to-violet-500/5 border-b border-gray-700/50">
                <th className="px-6 py-4 text-left text-xs font-semibold text-gray-400 uppercase tracking-wider">Status</th>
                <th className="px-6 py-4 text-left text-xs font-semibold text-gray-400 uppercase tracking-wider">Rule ID</th>
                <th className="px-6 py-4 text-left text-xs font-semibold text-gray-400 uppercase tracking-wider">Name</th>
                <th className="px-6 py-4 text-left text-xs font-semibold text-gray-400 uppercase tracking-wider">OWASP</th>
                <th className="px-6 py-4 text-left text-xs font-semibold text-gray-400 uppercase tracking-wider">Severity</th>
                <th className="px-6 py-4 text-left text-xs font-semibold text-gray-400 uppercase tracking-wider">Pattern</th>
                <th className="px-6 py-4 text-left text-xs font-semibold text-gray-400 uppercase tracking-wider">Hits</th>
                <th className="px-6 py-4 text-left text-xs font-semibold text-gray-400 uppercase tracking-wider">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-gray-800">
              {filteredRules.map((rule) => (
                <tr key={rule.id} className={`hover:bg-white/[0.02] transition-colors ${!rule.enabled ? 'opacity-50' : ''}`}>
                  <td className="px-6 py-4">
                    <button
                      onClick={() => toggleRule(rule.id)}
                      className={`relative w-12 h-6 rounded-full transition-colors ${
                        rule.enabled ? 'bg-emerald-500' : 'bg-gray-600'
                      }`}
                    >
                      <span className={`absolute top-1 w-4 h-4 rounded-full bg-white transition-transform ${
                        rule.enabled ? 'left-7' : 'left-1'
                      }`} />
                    </button>
                  </td>
                  <td className="px-6 py-4">
                    <span className="text-sm font-mono text-blue-400">{rule.id}</span>
                  </td>
                  <td className="px-6 py-4 text-sm font-medium text-white">{rule.name}</td>
                  <td className="px-6 py-4">
                    <span className="px-2.5 py-1 text-xs font-medium bg-gray-700 text-gray-300 rounded-lg">
                      {rule.owasp}
                    </span>
                  </td>
                  <td className="px-6 py-4">
                    <span className={`inline-flex px-2.5 py-1 text-xs font-medium rounded-lg border ${SEVERITY_BADGES[rule.severity]}`}>
                      {rule.severity}
                    </span>
                  </td>
                  <td className="px-6 py-4">
                    <code className="text-xs text-gray-400 font-mono bg-gray-800 px-2 py-1 rounded max-w-xs truncate block">
                      {rule.pattern}
                    </code>
                  </td>
                  <td className="px-6 py-4">
                    <span className="text-sm font-medium text-white">{rule.hits.toLocaleString()}</span>
                  </td>
                  <td className="px-6 py-4">
                    <div className="flex items-center space-x-2">
                      <button className="p-2 rounded-lg text-gray-400 hover:text-blue-400 hover:bg-blue-500/10 transition-colors">
                        <PencilIcon className="h-4 w-4" />
                      </button>
                      <button
                        onClick={() => deleteRule(rule.id)}
                        className="p-2 rounded-lg text-gray-400 hover:text-rose-400 hover:bg-rose-500/10 transition-colors"
                      >
                        <TrashIcon className="h-4 w-4" />
                      </button>
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {/* Virtual Patches Table */}
      {activeTab === 'virtual' && (
        <div className="space-y-4">
          {/* Info Banner */}
          <div className="flex items-start p-4 rounded-xl bg-gradient-to-r from-amber-500/10 to-orange-500/10 border border-amber-500/20">
            <ExclamationTriangleIcon className="h-5 w-5 text-amber-400 mr-3 mt-0.5 flex-shrink-0" />
            <div>
              <p className="text-sm font-medium text-amber-300">Virtual Patching</p>
              <p className="text-sm text-gray-400 mt-1">
                Virtual patches provide immediate protection against zero-day vulnerabilities without code changes.
                These patterns are automatically synced from threat intelligence feeds.
              </p>
            </div>
          </div>

          <div className="glass rounded-2xl overflow-hidden">
            <table className="w-full table-modern">
              <thead>
                <tr className="bg-gradient-to-r from-amber-500/5 to-orange-500/5 border-b border-gray-700/50">
                  <th className="px-6 py-4 text-left text-xs font-semibold text-gray-400 uppercase tracking-wider">CVE</th>
                  <th className="px-6 py-4 text-left text-xs font-semibold text-gray-400 uppercase tracking-wider">Name</th>
                  <th className="px-6 py-4 text-left text-xs font-semibold text-gray-400 uppercase tracking-wider">Severity</th>
                  <th className="px-6 py-4 text-left text-xs font-semibold text-gray-400 uppercase tracking-wider">Pattern</th>
                  <th className="px-6 py-4 text-left text-xs font-semibold text-gray-400 uppercase tracking-wider">Applied</th>
                  <th className="px-6 py-4 text-left text-xs font-semibold text-gray-400 uppercase tracking-wider">Expires</th>
                  <th className="px-6 py-4 text-left text-xs font-semibold text-gray-400 uppercase tracking-wider">Hits</th>
                  <th className="px-6 py-4 text-left text-xs font-semibold text-gray-400 uppercase tracking-wider">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-gray-800">
                {virtualPatches.map((patch) => (
                  <tr key={patch.id} className="hover:bg-white/[0.02] transition-colors">
                    <td className="px-6 py-4">
                      <a
                        href={`https://nvd.nist.gov/vuln/detail/${patch.cve}`}
                        target="_blank"
                        rel="noopener noreferrer"
                        className="flex items-center text-sm font-mono text-blue-400 hover:text-blue-300 transition-colors"
                      >
                        {patch.cve}
                        <LinkIcon className="h-3 w-3 ml-1" />
                      </a>
                    </td>
                    <td className="px-6 py-4 text-sm font-medium text-white">{patch.name}</td>
                    <td className="px-6 py-4">
                      <span className={`inline-flex px-2.5 py-1 text-xs font-medium rounded-lg border ${SEVERITY_BADGES[patch.severity]}`}>
                        {patch.severity}
                      </span>
                    </td>
                    <td className="px-6 py-4">
                      <code className="text-xs text-gray-400 font-mono bg-gray-800 px-2 py-1 rounded max-w-xs truncate block">
                        {patch.pattern}
                      </code>
                    </td>
                    <td className="px-6 py-4 text-sm text-gray-300">{patch.applied}</td>
                    <td className="px-6 py-4">
                      {patch.expires ? (
                        <span className="text-sm text-amber-400">{patch.expires}</span>
                      ) : (
                        <span className="text-sm text-emerald-400">Never</span>
                      )}
                    </td>
                    <td className="px-6 py-4">
                      <span className="text-sm font-medium text-white">{patch.hits.toLocaleString()}</span>
                    </td>
                    <td className="px-6 py-4">
                      <button className="p-2 rounded-lg text-gray-400 hover:text-rose-400 hover:bg-rose-500/10 transition-colors">
                        <TrashIcon className="h-4 w-4" />
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  )
}

export default Rules
