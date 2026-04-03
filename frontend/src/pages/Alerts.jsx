import { useState, useEffect } from 'react'
import {
  BellIcon,
  CheckCircleIcon,
  XCircleIcon,
  ExclamationTriangleIcon,
  PaperAirplaneIcon,
  EnvelopeIcon,
  ChatBubbleLeftIcon,
  BoltIcon
} from '@heroicons/react/24/outline'

const SEVERITY_CONFIG = {
  CRITICAL: { color: 'rose', label: 'Critical' },
  HIGH: { color: 'orange', label: 'High' },
  MEDIUM: { color: 'amber', label: 'Medium' },
  LOW: { color: 'emerald', label: 'Low' },
}

function Alerts() {
  const [alerts, setAlerts] = useState([])
  const [loading, setLoading] = useState(true)
  const [settings, setSettings] = useState({
    telegram: { enabled: true, token: '***', chatId: '***' },
    email: { enabled: false, recipients: [] },
    slack: { enabled: false, webhookUrl: '' },
    thresholds: {
      critical: true,
      high: true,
      medium: false,
      low: false,
    },
    rateLimiting: {
      maxPerIP: 1,
      maxPerHour: 20,
      windowMinutes: 15,
    },
  })

  useEffect(() => {
    fetchAlerts()
  }, [])

  const fetchAlerts = async () => {
    try {
      const mockAlerts = [
        {
          id: 'alert-1',
          timestamp: new Date(Date.now() - 300000).toISOString(),
          type: 'SQL_INJECTION',
          severity: 'CRITICAL',
          ip: '45.33.32.156',
          country: 'Russia',
          endpoint: '/api/login',
          payload: "' OR 1=1--",
          channel: 'telegram',
          status: 'sent',
        },
        {
          id: 'alert-2',
          timestamp: new Date(Date.now() - 600000).toISOString(),
          type: 'XSS',
          severity: 'HIGH',
          ip: '123.45.67.89',
          country: 'China',
          endpoint: '/api/search',
          payload: '<script>alert(1)</script>',
          channel: 'telegram',
          status: 'sent',
        },
        {
          id: 'alert-3',
          timestamp: new Date(Date.now() - 900000).toISOString(),
          type: 'HONEYPOT',
          severity: 'CRITICAL',
          ip: '98.76.54.32',
          country: 'USA',
          endpoint: '/wp-admin',
          payload: 'GET /wp-admin',
          channel: 'telegram',
          status: 'sent',
        },
        {
          id: 'alert-4',
          timestamp: new Date(Date.now() - 1200000).toISOString(),
          type: 'SSRF',
          severity: 'CRITICAL',
          ip: '11.22.33.44',
          country: 'Germany',
          endpoint: '/api/fetch',
          payload: 'http://169.254.169.254/',
          channel: 'telegram',
          status: 'suppressed',
          reason: 'Rate limit exceeded',
        },
      ]
      setAlerts(mockAlerts)
    } catch (error) {
      console.error('Failed to fetch alerts:', error)
    } finally {
      setLoading(false)
    }
  }

  const testChannel = async (channel) => {
    console.log(`Testing ${channel}...`)
  }

  const ChannelCard = ({ icon: Icon, name, color, enabled, onToggle, onTest }) => (
    <div className={`glass rounded-xl p-5 border transition-all ${
      enabled ? `border-${color}-500/30` : 'border-gray-700/50'
    }`}>
      <div className="flex items-center justify-between mb-4">
        <div className="flex items-center">
          <div className={`p-2 rounded-lg ${
            enabled ? `bg-${color}-500/20` : 'bg-gray-700'
          } mr-3`}>
            <Icon className={`h-5 w-5 ${enabled ? `text-${color}-400` : 'text-gray-400'}`} />
          </div>
          <div>
            <span className="text-white font-medium">{name}</span>
            <p className="text-xs text-gray-500">{enabled ? 'Active' : 'Disabled'}</p>
          </div>
        </div>
        <button
          onClick={onToggle}
          className={`relative w-14 h-7 rounded-full transition-colors ${
            enabled ? 'bg-emerald-500' : 'bg-gray-600'
          }`}
        >
          <span className={`absolute top-1 w-5 h-5 rounded-full bg-white shadow transition-transform ${
            enabled ? 'left-8' : 'left-1'
          }`} />
        </button>
      </div>
      <button
        onClick={onTest}
        disabled={!enabled}
        className={`w-full px-4 py-2.5 rounded-xl text-sm font-medium transition-all ${
          enabled
            ? 'bg-gray-700 text-white hover:bg-gray-600'
            : 'bg-gray-800 text-gray-500 cursor-not-allowed'
        }`}
      >
        Test Connection
      </button>
    </div>
  )

  return (
    <div className="space-y-6">
      {/* Header */}
      <div>
        <h2 className="text-2xl font-bold text-white">Alert Management</h2>
        <p className="text-gray-400 mt-1">Configure notification channels and view alert history</p>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        {/* Alert History */}
        <div className="lg:col-span-2 space-y-4">
          <div className="flex items-center justify-between">
            <h3 className="text-lg font-semibold text-white">Alert History</h3>
            <span className="px-3 py-1 rounded-full bg-blue-500/10 border border-blue-500/30 text-blue-400 text-xs">
              {alerts.length} alerts today
            </span>
          </div>

          <div className="glass rounded-2xl overflow-hidden">
            <table className="w-full table-modern">
              <thead>
                <tr className="bg-gradient-to-r from-blue-500/5 to-violet-500/5 border-b border-gray-700/50">
                  <th className="px-6 py-4 text-left text-xs font-semibold text-gray-400 uppercase tracking-wider">Time</th>
                  <th className="px-6 py-4 text-left text-xs font-semibold text-gray-400 uppercase tracking-wider">Event</th>
                  <th className="px-6 py-4 text-left text-xs font-semibold text-gray-400 uppercase tracking-wider">Source</th>
                  <th className="px-6 py-4 text-left text-xs font-semibold text-gray-400 uppercase tracking-wider">Channel</th>
                  <th className="px-6 py-4 text-left text-xs font-semibold text-gray-400 uppercase tracking-wider">Status</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-gray-800">
                {alerts.map((alert) => (
                  <tr key={alert.id} className="hover:bg-white/[0.02] transition-colors">
                    <td className="px-6 py-4 text-sm text-gray-400">
                      {new Date(alert.timestamp).toLocaleTimeString()}
                    </td>
                    <td className="px-6 py-4">
                      <div className="flex items-center">
                        <span className={`inline-flex px-2 py-0.5 text-xs font-medium rounded-md mr-2 ${
                          alert.severity === 'CRITICAL' ? 'bg-rose-500/20 text-rose-300' : 'bg-orange-500/20 text-orange-300'
                        }`}>
                          {alert.severity}
                        </span>
                        <span className="text-sm font-medium text-white">{alert.type.replace(/_/g, ' ')}</span>
                      </div>
                    </td>
                    <td className="px-6 py-4">
                      <div className="text-sm font-mono text-white">{alert.ip}</div>
                      <div className="text-xs text-gray-500">{alert.country}</div>
                    </td>
                    <td className="px-6 py-4">
                      <div className="flex items-center text-sm text-gray-300">
                        <PaperAirplaneIcon className="h-4 w-4 mr-1.5 text-blue-400" />
                        <span className="capitalize">{alert.channel}</span>
                      </div>
                    </td>
                    <td className="px-6 py-4">
                      {alert.status === 'sent' ? (
                        <span className="inline-flex items-center text-emerald-400 text-sm">
                          <CheckCircleIcon className="h-4 w-4 mr-1.5" />
                          Sent
                        </span>
                      ) : alert.status === 'suppressed' ? (
                        <span className="inline-flex items-center text-amber-400 text-sm" title={alert.reason}>
                          <ExclamationTriangleIcon className="h-4 w-4 mr-1.5" />
                          Suppressed
                        </span>
                      ) : (
                        <span className="inline-flex items-center text-rose-400 text-sm">
                          <XCircleIcon className="h-4 w-4 mr-1.5" />
                          Failed
                        </span>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>

        {/* Alert Settings */}
        <div className="space-y-4">
          <h3 className="text-lg font-semibold text-white">Alert Channels</h3>

          {/* Telegram */}
          <div className={`glass rounded-xl p-5 border transition-all ${
            settings.telegram.enabled ? 'border-blue-500/30' : 'border-gray-700/50'
          }`}>
            <div className="flex items-center justify-between mb-4">
              <div className="flex items-center">
                <div className={`p-2 rounded-lg ${
                  settings.telegram.enabled ? 'bg-blue-500/20' : 'bg-gray-700'
                } mr-3`}>
                  <PaperAirplaneIcon className={`h-5 w-5 ${settings.telegram.enabled ? 'text-blue-400' : 'text-gray-400'}`} />
                </div>
                <div>
                  <span className="text-white font-medium">Telegram</span>
                  <p className="text-xs text-gray-500">{settings.telegram.enabled ? 'Active' : 'Disabled'}</p>
                </div>
              </div>
              <button
                onClick={() => setSettings({
                  ...settings,
                  telegram: { ...settings.telegram, enabled: !settings.telegram.enabled }
                })}
                className={`relative w-14 h-7 rounded-full transition-colors ${
                  settings.telegram.enabled ? 'bg-emerald-500' : 'bg-gray-600'
                }`}
              >
                <span className={`absolute top-1 w-5 h-5 rounded-full bg-white shadow transition-transform ${
                  settings.telegram.enabled ? 'left-8' : 'left-1'
                }`} />
              </button>
            </div>
            <button
              onClick={() => testChannel('telegram')}
              disabled={!settings.telegram.enabled}
              className={`w-full px-4 py-2.5 rounded-xl text-sm font-medium transition-all ${
                settings.telegram.enabled
                  ? 'bg-gray-700 text-white hover:bg-gray-600'
                  : 'bg-gray-800 text-gray-500 cursor-not-allowed'
              }`}
            >
              Test Connection
            </button>
          </div>

          {/* Email */}
          <div className={`glass rounded-xl p-5 border transition-all ${
            settings.email.enabled ? 'border-amber-500/30' : 'border-gray-700/50'
          }`}>
            <div className="flex items-center justify-between mb-4">
              <div className="flex items-center">
                <div className={`p-2 rounded-lg ${
                  settings.email.enabled ? 'bg-amber-500/20' : 'bg-gray-700'
                } mr-3`}>
                  <EnvelopeIcon className={`h-5 w-5 ${settings.email.enabled ? 'text-amber-400' : 'text-gray-400'}`} />
                </div>
                <div>
                  <span className="text-white font-medium">Email</span>
                  <p className="text-xs text-gray-500">{settings.email.enabled ? 'Active' : 'Disabled'}</p>
                </div>
              </div>
              <button
                onClick={() => setSettings({
                  ...settings,
                  email: { ...settings.email, enabled: !settings.email.enabled }
                })}
                className={`relative w-14 h-7 rounded-full transition-colors ${
                  settings.email.enabled ? 'bg-emerald-500' : 'bg-gray-600'
                }`}
              >
                <span className={`absolute top-1 w-5 h-5 rounded-full bg-white shadow transition-transform ${
                  settings.email.enabled ? 'left-8' : 'left-1'
                }`} />
              </button>
            </div>
          </div>

          {/* Slack */}
          <div className={`glass rounded-xl p-5 border transition-all ${
            settings.slack.enabled ? 'border-violet-500/30' : 'border-gray-700/50'
          }`}>
            <div className="flex items-center justify-between mb-4">
              <div className="flex items-center">
                <div className={`p-2 rounded-lg ${
                  settings.slack.enabled ? 'bg-violet-500/20' : 'bg-gray-700'
                } mr-3`}>
                  <ChatBubbleLeftIcon className={`h-5 w-5 ${settings.slack.enabled ? 'text-violet-400' : 'text-gray-400'}`} />
                </div>
                <div>
                  <span className="text-white font-medium">Slack</span>
                  <p className="text-xs text-gray-500">{settings.slack.enabled ? 'Active' : 'Disabled'}</p>
                </div>
              </div>
              <button
                onClick={() => setSettings({
                  ...settings,
                  slack: { ...settings.slack, enabled: !settings.slack.enabled }
                })}
                className={`relative w-14 h-7 rounded-full transition-colors ${
                  settings.slack.enabled ? 'bg-emerald-500' : 'bg-gray-600'
                }`}
              >
                <span className={`absolute top-1 w-5 h-5 rounded-full bg-white shadow transition-transform ${
                  settings.slack.enabled ? 'left-8' : 'left-1'
                }`} />
              </button>
            </div>
          </div>

          {/* Severity Thresholds */}
          <div className="glass rounded-xl p-5">
            <div className="flex items-center mb-4">
              <BoltIcon className="h-5 w-5 text-amber-400 mr-2" />
              <h4 className="text-white font-medium">Alert Thresholds</h4>
            </div>
            <p className="text-xs text-gray-500 mb-4">Select which severity levels trigger alerts</p>
            <div className="space-y-3">
              {Object.entries(SEVERITY_CONFIG).map(([key, config]) => (
                <label key={key} className="flex items-center justify-between p-2 rounded-lg hover:bg-gray-800/50 transition-colors cursor-pointer">
                  <span className={`text-sm font-medium text-${config.color}-400`}>{config.label}</span>
                  <input
                    type="checkbox"
                    checked={settings.thresholds[key.toLowerCase()]}
                    onChange={(e) => setSettings({
                      ...settings,
                      thresholds: { ...settings.thresholds, [key.toLowerCase()]: e.target.checked }
                    })}
                    className="w-5 h-5 rounded bg-gray-700 border-gray-600 text-blue-600 focus:ring-blue-500 focus:ring-offset-0 cursor-pointer"
                  />
                </label>
              ))}
            </div>
          </div>
        </div>
      </div>
    </div>
  )
}

export default Alerts
