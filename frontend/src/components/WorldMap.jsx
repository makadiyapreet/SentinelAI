import { ComposableMap, Geographies, Geography, Marker } from 'react-simple-maps'

const geoUrl = "https://cdn.jsdelivr.net/npm/world-atlas@2/countries-110m.json"

const SEVERITY_COLORS = {
  CRITICAL: '#ef4444',
  HIGH: '#f97316',
  MEDIUM: '#eab308',
  LOW: '#22c55e',
}

function WorldMap({ data = [] }) {
  return (
    <div className="h-72">
      <ComposableMap
        projection="geoMercator"
        projectionConfig={{
          scale: 120,
          center: [0, 25],
        }}
        style={{ width: '100%', height: '100%' }}
      >
        <defs>
          <linearGradient id="mapGradient" x1="0%" y1="0%" x2="100%" y2="100%">
            <stop offset="0%" stopColor="#1e293b" />
            <stop offset="100%" stopColor="#0f172a" />
          </linearGradient>
          {Object.entries(SEVERITY_COLORS).map(([severity, color]) => (
            <radialGradient key={severity} id={`glow-${severity}`}>
              <stop offset="0%" stopColor={color} stopOpacity="0.8" />
              <stop offset="100%" stopColor={color} stopOpacity="0" />
            </radialGradient>
          ))}
        </defs>

        <Geographies geography={geoUrl}>
          {({ geographies }) =>
            geographies.map((geo) => (
              <Geography
                key={geo.rsmKey}
                geography={geo}
                fill="#1e293b"
                stroke="#334155"
                strokeWidth={0.5}
                style={{
                  default: { outline: 'none' },
                  hover: { fill: '#334155', outline: 'none', transition: 'all 0.3s' },
                  pressed: { outline: 'none' },
                }}
              />
            ))
          }
        </Geographies>

        {data.map((point, i) => (
          <Marker key={i} coordinates={[point.lng, point.lat]}>
            {/* Glow effect */}
            <circle
              r={Math.min(Math.sqrt(point.attacks) * 3, 30)}
              fill={`url(#glow-${point.severity})`}
              className="animate-pulse"
            />
            {/* Main circle */}
            <circle
              r={Math.min(Math.sqrt(point.attacks) * 1.5, 12)}
              fill={SEVERITY_COLORS[point.severity] || '#3b82f6'}
              fillOpacity={0.9}
              stroke="white"
              strokeWidth={1.5}
              strokeOpacity={0.5}
              style={{
                filter: `drop-shadow(0 0 6px ${SEVERITY_COLORS[point.severity]})`
              }}
            />
            {/* Inner highlight */}
            <circle
              r={Math.min(Math.sqrt(point.attacks) * 0.5, 4)}
              fill="white"
              fillOpacity={0.4}
            />
            <title>{`${point.country}: ${point.attacks} attacks`}</title>
          </Marker>
        ))}
      </ComposableMap>

      {/* Legend */}
      <div className="flex justify-center items-center gap-6 mt-3">
        {Object.entries(SEVERITY_COLORS).map(([severity, color]) => (
          <div key={severity} className="flex items-center text-xs">
            <div className="relative mr-1.5">
              <div
                className="w-3 h-3 rounded-full"
                style={{
                  backgroundColor: color,
                  boxShadow: `0 0 8px ${color}40`
                }}
              />
            </div>
            <span className="text-gray-400 font-medium">{severity}</span>
          </div>
        ))}
      </div>
    </div>
  )
}

export default WorldMap
