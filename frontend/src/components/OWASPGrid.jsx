import { CheckCircleIcon, ShieldCheckIcon } from '@heroicons/react/24/solid'
import { ExclamationCircleIcon } from '@heroicons/react/24/outline'

const OWASP_CATEGORIES = [
  { id: 'A01', name: 'Broken Access Control', covered: true, detections: 156, description: 'Path traversal, IDOR' },
  { id: 'A02', name: 'Cryptographic Failures', covered: true, detections: 23, description: 'Data exposure' },
  { id: 'A03', name: 'Injection', covered: true, detections: 892, description: 'SQL, XSS, Command' },
  { id: 'A04', name: 'Insecure Design', covered: true, detections: 12, description: 'API patterns' },
  { id: 'A05', name: 'Security Misconfig', covered: true, detections: 78, description: '.env, .git access' },
  { id: 'A06', name: 'Vulnerable Components', covered: true, detections: 34, description: 'Known exploits' },
  { id: 'A07', name: 'Auth Failures', covered: true, detections: 234, description: 'Brute force, creds' },
  { id: 'A08', name: 'Software Integrity', covered: true, detections: 45, description: 'JWT attacks' },
  { id: 'A09', name: 'Logging Failures', covered: true, detections: 0, description: 'Audit trail' },
  { id: 'A10', name: 'SSRF', covered: true, detections: 67, description: 'Internal IP access' },
]

function OWASPGrid() {
  const totalCovered = OWASP_CATEGORIES.filter(c => c.covered).length
  const totalDetections = OWASP_CATEGORIES.reduce((sum, c) => sum + c.detections, 0)

  return (
    <div className="space-y-4">
      {/* Summary Bar */}
      <div className="flex items-center justify-between p-3 rounded-xl bg-gradient-to-r from-emerald-500/10 to-teal-500/10 border border-emerald-500/20">
        <div className="flex items-center">
          <ShieldCheckIcon className="h-8 w-8 text-emerald-400 mr-3" />
          <div>
            <p className="text-sm font-medium text-white">{totalCovered}/10 Categories Protected</p>
            <p className="text-xs text-gray-400">{totalDetections.toLocaleString()} total detections</p>
          </div>
        </div>
        <div className="text-right">
          <p className="text-2xl font-bold text-emerald-400">100%</p>
          <p className="text-xs text-gray-400">Coverage</p>
        </div>
      </div>

      {/* Grid */}
      <div className="grid grid-cols-2 gap-2">
        {OWASP_CATEGORIES.map((category) => (
          <div
            key={category.id}
            className={`group relative p-3 rounded-xl border transition-all duration-200 hover:scale-[1.02] ${
              category.covered
                ? 'bg-gradient-to-br from-emerald-500/10 to-emerald-500/5 border-emerald-500/20 hover:border-emerald-500/40'
                : 'bg-gradient-to-br from-rose-500/10 to-rose-500/5 border-rose-500/20 hover:border-rose-500/40'
            }`}
          >
            <div className="flex items-start justify-between">
              <div className="flex items-center">
                {category.covered ? (
                  <CheckCircleIcon className="h-4 w-4 text-emerald-400 mr-2 flex-shrink-0" />
                ) : (
                  <ExclamationCircleIcon className="h-4 w-4 text-rose-400 mr-2 flex-shrink-0" />
                )}
                <span className="text-xs font-mono text-gray-500">{category.id}</span>
              </div>
              {category.detections > 0 && (
                <span className={`text-xs font-medium px-1.5 py-0.5 rounded ${
                  category.detections > 100
                    ? 'bg-rose-500/20 text-rose-300'
                    : category.detections > 50
                    ? 'bg-amber-500/20 text-amber-300'
                    : 'bg-gray-700 text-gray-300'
                }`}>
                  {category.detections}
                </span>
              )}
            </div>
            <p className="text-sm font-medium text-white mt-1.5 leading-tight">{category.name}</p>
            <p className="text-xs text-gray-500 mt-0.5">{category.description}</p>

            {/* Hover tooltip */}
            <div className="absolute inset-0 flex items-center justify-center bg-gray-900/90 rounded-xl opacity-0 group-hover:opacity-100 transition-opacity duration-200 pointer-events-none">
              <div className="text-center p-2">
                <p className="text-sm font-medium text-white">{category.name}</p>
                <p className="text-xs text-emerald-400 mt-1">
                  {category.covered ? 'Protected' : 'Not Covered'}
                </p>
              </div>
            </div>
          </div>
        ))}
      </div>
    </div>
  )
}

export default OWASPGrid
