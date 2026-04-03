import { useState } from 'react'
import { 
  DocumentArrowDownIcon,
  CalendarIcon,
  ClockIcon
} from '@heroicons/react/24/outline'

function Reports() {
  const [dateRange, setDateRange] = useState({ start: '', end: '' })
  const [generating, setGenerating] = useState(false)
  const [reports, setReports] = useState([
    { id: 'report-1', name: 'Security Report - Dec 2024', date: '2024-12-01', size: '2.4 MB', status: 'ready' },
    { id: 'report-2', name: 'Security Report - Nov 2024', date: '2024-11-01', size: '3.1 MB', status: 'ready' },
    { id: 'report-3', name: 'Security Report - Oct 2024', date: '2024-10-01', size: '2.8 MB', status: 'ready' },
  ])
  
  const generateReport = async () => {
    setGenerating(true)
    try {
      // In production, call API
      await new Promise(resolve => setTimeout(resolve, 2000))
      const newReport = {
        id: `report-${Date.now()}`,
        name: `Security Report - Custom Range`,
        date: new Date().toISOString().split('T')[0],
        size: '0 MB',
        status: 'generating',
      }
      setReports([newReport, ...reports])
    } finally {
      setGenerating(false)
    }
  }
  
  return (
    <div className="space-y-6">
      <h2 className="text-2xl font-bold text-white">Security Reports</h2>
      
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        {/* Generate Report */}
        <div className="bg-gray-800 rounded-xl border border-gray-700 p-6">
          <h3 className="text-lg font-semibold text-white mb-4">Generate New Report</h3>
          
          <div className="space-y-4">
            <div>
              <label className="block text-sm text-gray-400 mb-1">Start Date</label>
              <input
                type="date"
                value={dateRange.start}
                onChange={(e) => setDateRange({ ...dateRange, start: e.target.value })}
                className="w-full px-4 py-2 bg-gray-700 border border-gray-600 rounded-lg text-white focus:outline-none focus:border-blue-500"
              />
            </div>
            
            <div>
              <label className="block text-sm text-gray-400 mb-1">End Date</label>
              <input
                type="date"
                value={dateRange.end}
                onChange={(e) => setDateRange({ ...dateRange, end: e.target.value })}
                className="w-full px-4 py-2 bg-gray-700 border border-gray-600 rounded-lg text-white focus:outline-none focus:border-blue-500"
              />
            </div>
            
            <div>
              <label className="block text-sm text-gray-400 mb-2">Report Contents</label>
              <div className="space-y-2">
                {['Executive Summary', 'Attack Statistics', 'OWASP Compliance', 'Top Attacking IPs', 'AI Recommendations'].map((item) => (
                  <label key={item} className="flex items-center">
                    <input
                      type="checkbox"
                      defaultChecked
                      className="w-4 h-4 rounded bg-gray-700 border-gray-600 text-blue-600 focus:ring-blue-500"
                    />
                    <span className="ml-2 text-sm text-gray-300">{item}</span>
                  </label>
                ))}
              </div>
            </div>
            
            <button
              onClick={generateReport}
              disabled={generating}
              className="w-full px-4 py-2 bg-blue-600 text-white rounded-lg hover:bg-blue-500 disabled:opacity-50 disabled:cursor-not-allowed flex items-center justify-center"
            >
              {generating ? (
                <>
                  <ClockIcon className="h-4 w-4 mr-2 animate-spin" />
                  Generating...
                </>
              ) : (
                <>
                  <DocumentArrowDownIcon className="h-4 w-4 mr-2" />
                  Generate PDF Report
                </>
              )}
            </button>
          </div>
        </div>
        
        {/* Report History */}
        <div className="lg:col-span-2">
          <h3 className="text-lg font-semibold text-white mb-4">Report History</h3>
          
          <div className="bg-gray-800 rounded-xl border border-gray-700 overflow-hidden">
            <table className="w-full">
              <thead>
                <tr className="bg-gray-700/50">
                  <th className="px-4 py-3 text-left text-xs font-medium text-gray-400 uppercase">Report Name</th>
                  <th className="px-4 py-3 text-left text-xs font-medium text-gray-400 uppercase">Generated</th>
                  <th className="px-4 py-3 text-left text-xs font-medium text-gray-400 uppercase">Size</th>
                  <th className="px-4 py-3 text-left text-xs font-medium text-gray-400 uppercase">Status</th>
                  <th className="px-4 py-3 text-left text-xs font-medium text-gray-400 uppercase">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-gray-700">
                {reports.map((report) => (
                  <tr key={report.id} className="hover:bg-gray-700/50">
                    <td className="px-4 py-3 text-sm text-white">{report.name}</td>
                    <td className="px-4 py-3 text-sm text-gray-300">{report.date}</td>
                    <td className="px-4 py-3 text-sm text-gray-300">{report.size}</td>
                    <td className="px-4 py-3">
                      {report.status === 'ready' ? (
                        <span className="px-2 py-1 text-xs rounded-full bg-green-900 text-green-200">
                          Ready
                        </span>
                      ) : (
                        <span className="px-2 py-1 text-xs rounded-full bg-yellow-900 text-yellow-200">
                          Generating...
                        </span>
                      )}
                    </td>
                    <td className="px-4 py-3">
                      {report.status === 'ready' && (
                        <button className="px-3 py-1 text-xs bg-blue-600 text-white rounded hover:bg-blue-500">
                          Download
                        </button>
                      )}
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

export default Reports
