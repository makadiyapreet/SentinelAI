import { useState, useEffect } from 'react'
import {
  ShieldExclamationIcon,
  NoSymbolIcon,
  ClockIcon,
  BoltIcon,
  GlobeAltIcon,
  ExclamationTriangleIcon,
  ArrowTrendingUpIcon,
  ArrowTrendingDownIcon,
  FireIcon,
  EyeIcon
} from '@heroicons/react/24/outline'
import {
  LineChart, Line, BarChart, Bar, PieChart, Pie, Cell, AreaChart, Area,
  XAxis, YAxis, CartesianGrid, Tooltip, ResponsiveContainer, Legend
} from 'recharts'
import WorldMap from '../components/WorldMap'
import LiveFeed from '../components/LiveFeed'
import OWASPGrid from '../components/OWASPGrid'

const CHART_COLORS = {
  primary: '#3b82f6',
  secondary: '#8b5cf6',
  danger: '#ef4444',
  success: '#10b981',
  warning: '#f59e0b',
  muted: '#6b7280'
}

function StatCard({ title, value, subtitle, icon: Icon, change, color = 'blue', trend }) {
  const colorConfig = {
    blue: {
      gradient: 'from-blue-500/20 via-blue-500/10 to-transparent',
      border: 'border-blue-500/30',
      icon: 'from-blue-500 to-blue-600',
      text: 'text-blue-400',
      shadow: 'shadow-blue-500/20'
    },
    red: {
      gradient: 'from-rose-500/20 via-rose-500/10 to-transparent',
      border: 'border-rose-500/30',
      icon: 'from-rose-500 to-rose-600',
      text: 'text-rose-400',
      shadow: 'shadow-rose-500/20'
    },
    green: {
      gradient: 'from-emerald-500/20 via-emerald-500/10 to-transparent',
      border: 'border-emerald-500/30',
      icon: 'from-emerald-500 to-emerald-600',
      text: 'text-emerald-400',
      shadow: 'shadow-emerald-500/20'
    },
    yellow: {
      gradient: 'from-amber-500/20 via-amber-500/10 to-transparent',
      border: 'border-amber-500/30',
      icon: 'from-amber-500 to-amber-600',
      text: 'text-amber-400',
      shadow: 'shadow-amber-500/20'
    },
    purple: {
      gradient: 'from-violet-500/20 via-violet-500/10 to-transparent',
      border: 'border-violet-500/30',
      icon: 'from-violet-500 to-violet-600',
      text: 'text-violet-400',
      shadow: 'shadow-violet-500/20'
    },
  }

  const config = colorConfig[color]

  return (
    <div className={`relative overflow-hidden rounded-2xl bg-gradient-to-br ${config.gradient} border ${config.border} p-6 card-hover`}>
      <div className="absolute top-0 right-0 w-32 h-32 transform translate-x-8 -translate-y-8">
        <div className={`w-full h-full rounded-full bg-gradient-to-br ${config.icon} opacity-10 blur-2xl`}></div>
      </div>

      <div className="relative">
        <div className="flex items-start justify-between">
          <div>
            <p className="text-sm font-medium text-gray-400 mb-1">{title}</p>
            <p className="text-3xl font-bold text-white tracking-tight">{value}</p>
            {subtitle && (
              <p className="text-xs text-gray-500 mt-1">{subtitle}</p>
            )}
            {change !== undefined && (
              <div className={`flex items-center mt-2 text-sm ${change > 0 ? 'text-rose-400' : 'text-emerald-400'}`}>
                {change > 0 ? (
                  <ArrowTrendingUpIcon className="h-4 w-4 mr-1" />
                ) : (
                  <ArrowTrendingDownIcon className="h-4 w-4 mr-1" />
                )}
                <span>{Math.abs(change)}% vs yesterday</span>
              </div>
            )}
          </div>
          <div className={`p-3 rounded-xl bg-gradient-to-br ${config.icon} shadow-lg ${config.shadow}`}>
            <Icon className="h-6 w-6 text-white" />
          </div>
        </div>

        {trend && (
          <div className="mt-4 h-12">
            <ResponsiveContainer width="100%" height="100%">
              <AreaChart data={trend}>
                <defs>
                  <linearGradient id={`gradient-${color}`} x1="0" y1="0" x2="0" y2="1">
                    <stop offset="0%" stopColor={CHART_COLORS[color === 'red' ? 'danger' : color === 'green' ? 'success' : 'primary']} stopOpacity={0.3} />
                    <stop offset="100%" stopColor={CHART_COLORS[color === 'red' ? 'danger' : color === 'green' ? 'success' : 'primary']} stopOpacity={0} />
                  </linearGradient>
                </defs>
                <Area
                  type="monotone"
                  dataKey="value"
                  stroke={CHART_COLORS[color === 'red' ? 'danger' : color === 'green' ? 'success' : 'primary']}
                  fill={`url(#gradient-${color})`}
                  strokeWidth={2}
                />
              </AreaChart>
            </ResponsiveContainer>
          </div>
        )}
      </div>
    </div>
  )
}

function CustomTooltip({ active, payload, label }) {
  if (active && payload && payload.length) {
    return (
      <div className="glass rounded-lg p-3 border border-white/10">
        <p className="text-sm text-gray-400 mb-1">{label}</p>
        {payload.map((entry, index) => (
          <p key={index} className="text-sm font-medium" style={{ color: entry.color }}>
            {entry.name}: {entry.value}
          </p>
        ))}
      </div>
    )
  }
  return null
}

function Dashboard() {
  const [stats, setStats] = useState({
    totalBlocked: 0,
    activeBlocks: 0,
    requestsPerMin: 0,
    topAttackType: 'SQL Injection',
    topOffendingIP: '0.0.0.0',
    falsePositiveRate: 0.2,
  })

  const [attackTrend, setAttackTrend] = useState([])
  const [attackTypes, setAttackTypes] = useState([])
  const [geoData, setGeoData] = useState([])
  const [miniTrends, setMiniTrends] = useState({})

  useEffect(() => {
    fetchDashboardData()
    const interval = setInterval(fetchDashboardData, 30000)
    return () => clearInterval(interval)
  }, [])

  const fetchDashboardData = async () => {
    try {
      setStats({
        totalBlocked: Math.floor(Math.random() * 500) + 100,
        activeBlocks: Math.floor(Math.random() * 50) + 10,
        requestsPerMin: Math.floor(Math.random() * 200) + 50,
        topAttackType: 'SQL Injection',
        topOffendingIP: '45.33.32.156',
        falsePositiveRate: 0.2,
      })

      const hours = Array.from({ length: 24 }, (_, i) => ({
        hour: `${i}:00`,
        attacks: Math.floor(Math.random() * 100) + 20,
        blocked: Math.floor(Math.random() * 80) + 15,
        allowed: Math.floor(Math.random() * 1000) + 100,
      }))
      setAttackTrend(hours)

      setAttackTypes([
        { name: 'SQL Injection', value: 35, color: '#ef4444' },
        { name: 'XSS', value: 25, color: '#f97316' },
        { name: 'Path Traversal', value: 15, color: '#eab308' },
        { name: 'Command Injection', value: 12, color: '#22c55e' },
        { name: 'SSRF', value: 8, color: '#3b82f6' },
        { name: 'Other', value: 5, color: '#8b5cf6' },
      ])

      setGeoData([
        { country: 'China', lat: 35, lng: 105, attacks: 150, severity: 'HIGH' },
        { country: 'Russia', lat: 55, lng: 37, attacks: 120, severity: 'CRITICAL' },
        { country: 'USA', lat: 38, lng: -97, attacks: 80, severity: 'MEDIUM' },
        { country: 'Brazil', lat: -15, lng: -47, attacks: 45, severity: 'MEDIUM' },
        { country: 'India', lat: 20, lng: 77, attacks: 60, severity: 'LOW' },
      ])

      setMiniTrends({
        blocked: Array.from({ length: 10 }, () => ({ value: Math.floor(Math.random() * 100) })),
        active: Array.from({ length: 10 }, () => ({ value: Math.floor(Math.random() * 50) })),
        requests: Array.from({ length: 10 }, () => ({ value: Math.floor(Math.random() * 200) })),
      })

    } catch (error) {
      console.error('Failed to fetch dashboard data:', error)
    }
  }

  return (
    <div className="space-y-6">
      {/* Page Header */}
      <div className="flex items-center justify-between">
        <div>
          <h2 className="text-2xl font-bold text-white">Dashboard</h2>
          <p className="text-gray-400 mt-1">Real-time security monitoring and analytics</p>
        </div>
        <div className="flex items-center space-x-2">
          <span className="flex items-center px-3 py-1.5 rounded-lg bg-emerald-500/10 border border-emerald-500/30 text-emerald-400 text-sm">
            <span className="w-2 h-2 bg-emerald-400 rounded-full mr-2 animate-pulse"></span>
            Live
          </span>
        </div>
      </div>

      {/* Stats Grid */}
      <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 xl:grid-cols-6 gap-4">
        <StatCard
          title="Blocked Today"
          value={stats.totalBlocked.toLocaleString()}
          subtitle="Malicious requests"
          icon={ShieldExclamationIcon}
          change={12}
          color="red"
          trend={miniTrends.blocked}
        />
        <StatCard
          title="Active Blocks"
          value={stats.activeBlocks}
          subtitle="IPs currently blocked"
          icon={NoSymbolIcon}
          color="yellow"
          trend={miniTrends.active}
        />
        <StatCard
          title="Requests/min"
          value={stats.requestsPerMin}
          subtitle="Current throughput"
          icon={BoltIcon}
          color="blue"
          trend={miniTrends.requests}
        />
        <StatCard
          title="Top Threat"
          value={stats.topAttackType}
          subtitle="Most common attack"
          icon={FireIcon}
          color="red"
        />
        <StatCard
          title="Top Offender"
          value={stats.topOffendingIP.substring(0, 12)}
          subtitle="Most active attacker"
          icon={EyeIcon}
          color="purple"
        />
        <StatCard
          title="False Positive"
          value={`${stats.falsePositiveRate}%`}
          subtitle="Detection accuracy"
          icon={ClockIcon}
          color="green"
        />
      </div>

      {/* Charts Row */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        {/* Attack Trend */}
        <div className="lg:col-span-2 glass rounded-2xl p-6">
          <div className="flex items-center justify-between mb-6">
            <div>
              <h3 className="text-lg font-semibold text-white">Attack Trend</h3>
              <p className="text-sm text-gray-400">24-hour attack volume</p>
            </div>
            <div className="flex items-center space-x-4 text-sm">
              <span className="flex items-center">
                <span className="w-3 h-3 rounded-full bg-rose-500 mr-2"></span>
                Attacks
              </span>
              <span className="flex items-center">
                <span className="w-3 h-3 rounded-full bg-emerald-500 mr-2"></span>
                Blocked
              </span>
            </div>
          </div>
          <ResponsiveContainer width="100%" height={300}>
            <AreaChart data={attackTrend}>
              <defs>
                <linearGradient id="attackGradient" x1="0" y1="0" x2="0" y2="1">
                  <stop offset="0%" stopColor="#ef4444" stopOpacity={0.3} />
                  <stop offset="100%" stopColor="#ef4444" stopOpacity={0} />
                </linearGradient>
                <linearGradient id="blockedGradient" x1="0" y1="0" x2="0" y2="1">
                  <stop offset="0%" stopColor="#10b981" stopOpacity={0.3} />
                  <stop offset="100%" stopColor="#10b981" stopOpacity={0} />
                </linearGradient>
              </defs>
              <CartesianGrid strokeDasharray="3 3" stroke="#334155" vertical={false} />
              <XAxis
                dataKey="hour"
                stroke="#64748b"
                tick={{ fill: '#64748b', fontSize: 12 }}
                axisLine={{ stroke: '#334155' }}
              />
              <YAxis
                stroke="#64748b"
                tick={{ fill: '#64748b', fontSize: 12 }}
                axisLine={{ stroke: '#334155' }}
              />
              <Tooltip content={<CustomTooltip />} />
              <Area
                type="monotone"
                dataKey="attacks"
                stroke="#ef4444"
                fill="url(#attackGradient)"
                strokeWidth={2}
                name="Attacks"
              />
              <Area
                type="monotone"
                dataKey="blocked"
                stroke="#10b981"
                fill="url(#blockedGradient)"
                strokeWidth={2}
                name="Blocked"
              />
            </AreaChart>
          </ResponsiveContainer>
        </div>

        {/* Attack Type Distribution */}
        <div className="glass rounded-2xl p-6">
          <div className="mb-6">
            <h3 className="text-lg font-semibold text-white">Attack Distribution</h3>
            <p className="text-sm text-gray-400">By attack type</p>
          </div>
          <ResponsiveContainer width="100%" height={200}>
            <PieChart>
              <Pie
                data={attackTypes}
                cx="50%"
                cy="50%"
                innerRadius={50}
                outerRadius={80}
                paddingAngle={4}
                dataKey="value"
              >
                {attackTypes.map((entry, index) => (
                  <Cell key={`cell-${index}`} fill={entry.color} stroke="transparent" />
                ))}
              </Pie>
              <Tooltip content={<CustomTooltip />} />
            </PieChart>
          </ResponsiveContainer>
          <div className="mt-4 grid grid-cols-2 gap-2">
            {attackTypes.slice(0, 4).map((type) => (
              <div key={type.name} className="flex items-center text-sm">
                <div
                  className="w-2.5 h-2.5 rounded-full mr-2"
                  style={{ backgroundColor: type.color }}
                />
                <span className="text-gray-400 truncate">{type.name}</span>
                <span className="ml-auto text-white font-medium">{type.value}%</span>
              </div>
            ))}
          </div>
        </div>
      </div>

      {/* Map and OWASP Grid */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        {/* World Map */}
        <div className="glass rounded-2xl p-6">
          <div className="mb-4">
            <h3 className="text-lg font-semibold text-white">Global Attack Origins</h3>
            <p className="text-sm text-gray-400">Geographic distribution of threats</p>
          </div>
          <WorldMap data={geoData} />
        </div>

        {/* OWASP Compliance */}
        <div className="glass rounded-2xl p-6">
          <div className="mb-4">
            <h3 className="text-lg font-semibold text-white">OWASP Top 10 Coverage</h3>
            <p className="text-sm text-gray-400">Protection compliance status</p>
          </div>
          <OWASPGrid />
        </div>
      </div>

      {/* Live Feed */}
      <div className="glass rounded-2xl p-6">
        <div className="flex items-center justify-between mb-4">
          <div>
            <h3 className="text-lg font-semibold text-white">Live Attack Feed</h3>
            <p className="text-sm text-gray-400">Real-time security events</p>
          </div>
          <span className="flex items-center px-3 py-1 rounded-full bg-rose-500/10 border border-rose-500/30 text-rose-400 text-xs">
            <span className="w-1.5 h-1.5 bg-rose-400 rounded-full mr-2 animate-pulse"></span>
            Streaming
          </span>
        </div>
        <LiveFeed />
      </div>
    </div>
  )
}

export default Dashboard
