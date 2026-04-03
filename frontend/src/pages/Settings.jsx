import { useState } from 'react'
import {
  ShieldCheckIcon,
  UserGroupIcon,
  ServerIcon,
  CpuChipIcon,
  PlusIcon,
  PencilIcon,
  TrashIcon,
  CheckIcon
} from '@heroicons/react/24/outline'

const ROLE_BADGES = {
  'Admin': 'bg-rose-500/20 text-rose-300 border-rose-500/30',
  'Security Analyst': 'bg-blue-500/20 text-blue-300 border-blue-500/30',
  'Viewer': 'bg-gray-500/20 text-gray-300 border-gray-500/30',
}

function Settings() {
  const [settings, setSettings] = useState({
    wafMode: 'BLOCK',
    latencyBudget: 5,
    rateLimit: 100,
    rateLimitWindow: 60,
    strikeThresholdTemp: 3,
    strikeThresholdPerm: 10,
    tempBlockDuration: 3600,
    mlEnabled: true,
    honeypotEnabled: true,
    geoBlockCountries: [],
  })

  const [users, setUsers] = useState([
    { id: 1, email: 'admin@sentinelai.com', role: 'Admin', lastLogin: '2024-12-10 14:30' },
    { id: 2, email: 'analyst@sentinelai.com', role: 'Security Analyst', lastLogin: '2024-12-10 12:15' },
    { id: 3, email: 'viewer@sentinelai.com', role: 'Viewer', lastLogin: '2024-12-09 16:45' },
  ])

  const [saved, setSaved] = useState(false)

  const saveSettings = () => {
    console.log('Saving settings:', settings)
    setSaved(true)
    setTimeout(() => setSaved(false), 2000)
  }

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4">
        <div>
          <h2 className="text-2xl font-bold text-white">Settings</h2>
          <p className="text-gray-400 mt-1">Configure WAF behavior and manage users</p>
        </div>
        <button
          onClick={saveSettings}
          className={`flex items-center px-6 py-2.5 rounded-xl transition-all shadow-lg ${
            saved
              ? 'bg-emerald-600 shadow-emerald-500/25'
              : 'bg-gradient-to-r from-blue-600 to-violet-600 shadow-blue-500/25 hover:opacity-90'
          } text-white`}
        >
          {saved ? (
            <>
              <CheckIcon className="h-5 w-5 mr-2" />
              Saved!
            </>
          ) : (
            'Save All Settings'
          )}
        </button>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        {/* WAF Configuration */}
        <div className="glass rounded-2xl p-6">
          <div className="flex items-center mb-6">
            <div className="p-2 rounded-lg bg-gradient-to-br from-blue-500 to-blue-600 mr-3">
              <ShieldCheckIcon className="h-5 w-5 text-white" />
            </div>
            <div>
              <h3 className="text-lg font-semibold text-white">WAF Configuration</h3>
              <p className="text-sm text-gray-400">Core firewall settings</p>
            </div>
          </div>

          <div className="space-y-5">
            <div>
              <label className="block text-sm font-medium text-gray-300 mb-2">WAF Mode</label>
              <select
                value={settings.wafMode}
                onChange={(e) => setSettings({ ...settings, wafMode: e.target.value })}
                className="w-full px-4 py-3 bg-gray-800/50 border border-gray-700 rounded-xl text-white focus:outline-none focus:border-blue-500 focus:ring-1 focus:ring-blue-500 transition-all cursor-pointer"
              >
                <option value="BLOCK">Block (Production)</option>
                <option value="MONITOR">Monitor Only (Tuning)</option>
                <option value="CHALLENGE">Challenge (CAPTCHA)</option>
              </select>
            </div>

            <div>
              <label className="block text-sm font-medium text-gray-300 mb-2">Latency Budget (ms)</label>
              <input
                type="number"
                value={settings.latencyBudget}
                onChange={(e) => setSettings({ ...settings, latencyBudget: parseInt(e.target.value) })}
                className="w-full px-4 py-3 bg-gray-800/50 border border-gray-700 rounded-xl text-white focus:outline-none focus:border-blue-500 focus:ring-1 focus:ring-blue-500 transition-all"
              />
            </div>

            <div className="flex items-center justify-between p-4 rounded-xl bg-gray-800/30 border border-gray-700/50">
              <div className="flex items-center">
                <CpuChipIcon className="h-5 w-5 text-violet-400 mr-3" />
                <div>
                  <span className="text-sm font-medium text-white">ML Detection</span>
                  <p className="text-xs text-gray-500">AI-powered anomaly detection</p>
                </div>
              </div>
              <button
                onClick={() => setSettings({ ...settings, mlEnabled: !settings.mlEnabled })}
                className={`relative w-14 h-7 rounded-full transition-colors ${
                  settings.mlEnabled ? 'bg-emerald-500' : 'bg-gray-600'
                }`}
              >
                <span className={`absolute top-1 w-5 h-5 rounded-full bg-white shadow transition-transform ${
                  settings.mlEnabled ? 'left-8' : 'left-1'
                }`} />
              </button>
            </div>

            <div className="flex items-center justify-between p-4 rounded-xl bg-gray-800/30 border border-gray-700/50">
              <div className="flex items-center">
                <ShieldCheckIcon className="h-5 w-5 text-amber-400 mr-3" />
                <div>
                  <span className="text-sm font-medium text-white">Honeypot Traps</span>
                  <p className="text-xs text-gray-500">Decoy endpoints for attackers</p>
                </div>
              </div>
              <button
                onClick={() => setSettings({ ...settings, honeypotEnabled: !settings.honeypotEnabled })}
                className={`relative w-14 h-7 rounded-full transition-colors ${
                  settings.honeypotEnabled ? 'bg-emerald-500' : 'bg-gray-600'
                }`}
              >
                <span className={`absolute top-1 w-5 h-5 rounded-full bg-white shadow transition-transform ${
                  settings.honeypotEnabled ? 'left-8' : 'left-1'
                }`} />
              </button>
            </div>
          </div>
        </div>

        {/* Rate Limiting */}
        <div className="glass rounded-2xl p-6">
          <div className="flex items-center mb-6">
            <div className="p-2 rounded-lg bg-gradient-to-br from-amber-500 to-orange-600 mr-3">
              <ServerIcon className="h-5 w-5 text-white" />
            </div>
            <div>
              <h3 className="text-lg font-semibold text-white">Rate Limiting & Blocking</h3>
              <p className="text-sm text-gray-400">Traffic control settings</p>
            </div>
          </div>

          <div className="space-y-5">
            <div>
              <label className="block text-sm font-medium text-gray-300 mb-2">Rate Limit (requests/min)</label>
              <input
                type="number"
                value={settings.rateLimit}
                onChange={(e) => setSettings({ ...settings, rateLimit: parseInt(e.target.value) })}
                className="w-full px-4 py-3 bg-gray-800/50 border border-gray-700 rounded-xl text-white focus:outline-none focus:border-blue-500 focus:ring-1 focus:ring-blue-500 transition-all"
              />
            </div>

            <div className="grid grid-cols-2 gap-4">
              <div>
                <label className="block text-sm font-medium text-gray-300 mb-2">Temp Block Strikes</label>
                <input
                  type="number"
                  value={settings.strikeThresholdTemp}
                  onChange={(e) => setSettings({ ...settings, strikeThresholdTemp: parseInt(e.target.value) })}
                  className="w-full px-4 py-3 bg-gray-800/50 border border-gray-700 rounded-xl text-white focus:outline-none focus:border-blue-500 focus:ring-1 focus:ring-blue-500 transition-all"
                />
              </div>
              <div>
                <label className="block text-sm font-medium text-gray-300 mb-2">Perm Block Strikes</label>
                <input
                  type="number"
                  value={settings.strikeThresholdPerm}
                  onChange={(e) => setSettings({ ...settings, strikeThresholdPerm: parseInt(e.target.value) })}
                  className="w-full px-4 py-3 bg-gray-800/50 border border-gray-700 rounded-xl text-white focus:outline-none focus:border-blue-500 focus:ring-1 focus:ring-blue-500 transition-all"
                />
              </div>
            </div>

            <div>
              <label className="block text-sm font-medium text-gray-300 mb-2">Temp Block Duration (seconds)</label>
              <input
                type="number"
                value={settings.tempBlockDuration}
                onChange={(e) => setSettings({ ...settings, tempBlockDuration: parseInt(e.target.value) })}
                className="w-full px-4 py-3 bg-gray-800/50 border border-gray-700 rounded-xl text-white focus:outline-none focus:border-blue-500 focus:ring-1 focus:ring-blue-500 transition-all"
              />
            </div>

            {/* Quick presets */}
            <div className="pt-2">
              <p className="text-xs text-gray-500 mb-2">Quick Presets</p>
              <div className="flex flex-wrap gap-2">
                <button className="px-3 py-1.5 text-xs rounded-lg bg-gray-700 text-gray-300 hover:bg-gray-600 transition-colors">
                  Relaxed
                </button>
                <button className="px-3 py-1.5 text-xs rounded-lg bg-blue-600/20 text-blue-400 border border-blue-500/30">
                  Balanced
                </button>
                <button className="px-3 py-1.5 text-xs rounded-lg bg-gray-700 text-gray-300 hover:bg-gray-600 transition-colors">
                  Aggressive
                </button>
              </div>
            </div>
          </div>
        </div>

        {/* User Management */}
        <div className="lg:col-span-2 glass rounded-2xl p-6">
          <div className="flex items-center justify-between mb-6">
            <div className="flex items-center">
              <div className="p-2 rounded-lg bg-gradient-to-br from-emerald-500 to-teal-600 mr-3">
                <UserGroupIcon className="h-5 w-5 text-white" />
              </div>
              <div>
                <h3 className="text-lg font-semibold text-white">User Management</h3>
                <p className="text-sm text-gray-400">Role-based access control (RBAC)</p>
              </div>
            </div>
            <button className="flex items-center px-4 py-2 rounded-xl bg-gradient-to-r from-blue-600 to-violet-600 text-white hover:opacity-90 transition-opacity shadow-lg shadow-blue-500/25 text-sm">
              <PlusIcon className="h-4 w-4 mr-2" />
              Add User
            </button>
          </div>

          <div className="overflow-x-auto">
            <table className="w-full table-modern">
              <thead>
                <tr className="bg-gradient-to-r from-emerald-500/5 to-teal-500/5 border-b border-gray-700/50">
                  <th className="px-6 py-4 text-left text-xs font-semibold text-gray-400 uppercase tracking-wider">User</th>
                  <th className="px-6 py-4 text-left text-xs font-semibold text-gray-400 uppercase tracking-wider">Role</th>
                  <th className="px-6 py-4 text-left text-xs font-semibold text-gray-400 uppercase tracking-wider">Last Login</th>
                  <th className="px-6 py-4 text-left text-xs font-semibold text-gray-400 uppercase tracking-wider">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-gray-800">
                {users.map((user) => (
                  <tr key={user.id} className="hover:bg-white/[0.02] transition-colors">
                    <td className="px-6 py-4">
                      <div className="flex items-center">
                        <div className="w-10 h-10 rounded-full bg-gradient-to-br from-blue-500 to-violet-600 flex items-center justify-center mr-3">
                          <span className="text-sm font-semibold text-white">
                            {user.email.charAt(0).toUpperCase()}
                          </span>
                        </div>
                        <span className="text-sm font-medium text-white">{user.email}</span>
                      </div>
                    </td>
                    <td className="px-6 py-4">
                      <span className={`inline-flex px-2.5 py-1 text-xs font-medium rounded-lg border ${ROLE_BADGES[user.role]}`}>
                        {user.role}
                      </span>
                    </td>
                    <td className="px-6 py-4 text-sm text-gray-400">{user.lastLogin}</td>
                    <td className="px-6 py-4">
                      <div className="flex items-center space-x-2">
                        <button className="p-2 rounded-lg text-gray-400 hover:text-blue-400 hover:bg-blue-500/10 transition-colors">
                          <PencilIcon className="h-4 w-4" />
                        </button>
                        <button className="p-2 rounded-lg text-gray-400 hover:text-rose-400 hover:bg-rose-500/10 transition-colors">
                          <TrashIcon className="h-4 w-4" />
                        </button>
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      </div>
    </div>
  )
}

export default Settings
