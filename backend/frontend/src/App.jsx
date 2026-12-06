import { useState } from 'react';
import { ShieldAlert, Search, FileText, CheckCircle, AlertTriangle, Download, ExternalLink } from 'lucide-react';

export default function App() {
  const [activeTab, setActiveTab] = useState('email');
  const [email, setEmail] = useState('');
  const [rawText, setRawText] = useState('');
  const [results, setResults] = useState(null);
  const [loading, setLoading] = useState(false);

  const handleInvestigate = async (e) => {
    e.preventDefault();
    setLoading(true);
    setResults(null);

    const endpoint = activeTab === 'email' ? '/investigate/email' : '/scan/text';
    const payload = activeTab === 'email' ? { email } : { content: rawText };

    try {
      const res = await fetch(`http://127.0.0.1:8000${endpoint}`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload),
      });
      const data = await res.json();
      setResults(data);
    } catch {
      alert('Backend is not running! Open a second terminal, go to backend/, and run: uvicorn app:app --reload');
    } finally {
      setLoading(false);
    }
  };

  const downloadReport = () => {
    const blob = new Blob([JSON.stringify(results, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `leak-investigation-${Date.now()}.json`;
    a.click();
  };

  return (
    <div className="min-h-screen bg-slate-950 text-slate-100 p-6 md:p-12 font-sans">
      <div className="max-w-3xl mx-auto">
        {/* Header */}
        <div className="flex items-center justify-between mb-8 border-b border-slate-800 pb-6">
          <div className="flex items-center gap-3">
            <ShieldAlert className="w-10 h-10 text-rose-500" />
            <div>
              <h1 className="text-2xl font-bold">Personal Data Leakage Investigator</h1>
              <p className="text-slate-400 text-sm">OSINT Breach Lookup & Sensitive PII Exposure Scanner</p>
            </div>
          </div>
          {results && (
            <button onClick={downloadReport} className="flex items-center gap-2 bg-slate-800 hover:bg-slate-700 px-3 py-2 rounded-lg text-xs font-medium cursor-pointer">
              <Download className="w-4 h-4" /> Export Report
            </button>
          )}
        </div>

        {/* Navigation Tabs */}
        <div className="flex gap-3 mb-6">
          <button
            onClick={() => { setActiveTab('email'); setResults(null); }}
            className={`flex items-center gap-2 px-4 py-2 rounded-lg font-medium text-sm cursor-pointer ${
              activeTab === 'email' ? 'bg-rose-600 text-white' : 'bg-slate-900 text-slate-400 hover:bg-slate-800'
            }`}
          >
            <Search className="w-4 h-4" /> Email Breach & OSINT Lookup
          </button>
          <button
            onClick={() => { setActiveTab('text'); setResults(null); }}
            className={`flex items-center gap-2 px-4 py-2 rounded-lg font-medium text-sm cursor-pointer ${
              activeTab === 'text' ? 'bg-rose-600 text-white' : 'bg-slate-900 text-slate-400 hover:bg-slate-800'
            }`}
          >
            <FileText className="w-4 h-4" /> Paste / Code PII Scanner
          </button>
        </div>

        {/* Input Form */}
        <form onSubmit={handleInvestigate} className="bg-slate-900 border border-slate-800 rounded-xl p-6 mb-8">
          {activeTab === 'email' ? (
            <div>
              <label className="block text-sm font-medium text-slate-300 mb-2">Target Email Address (Try: test@example.com)</label>
              <input
                type="email"
                required
                placeholder="test@example.com"
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                className="w-full bg-slate-950 border border-slate-700 rounded-lg px-4 py-3 text-slate-100 focus:outline-none focus:border-rose-500"
              />
            </div>
          ) : (
            <div>
              <label className="block text-sm font-medium text-slate-300 mb-2">Paste Logs, Text, or Code Snippet</label>
              <textarea
                rows="5"
                required
                placeholder="Paste text with emails, phone numbers, Aadhaar, PAN, or AWS keys..."
                value={rawText}
                onChange={(e) => setRawText(e.target.value)}
                className="w-full bg-slate-950 border border-slate-700 rounded-lg px-4 py-3 text-slate-100 focus:outline-none focus:border-rose-500 font-mono text-sm"
              />
            </div>
          )}

          <button
            type="submit"
            disabled={loading}
            className="mt-4 w-full bg-rose-600 hover:bg-rose-500 disabled:opacity-50 text-white font-semibold py-3 rounded-lg transition cursor-pointer"
          >
            {loading ? 'Running Investigation...' : 'Investigate Leaks'}
          </button>
        </form>

        {/* Email Breach Results */}
        {results && activeTab === 'email' && (
          <div className="bg-slate-900 border border-slate-800 rounded-xl p-6 space-y-6">
            <div className="flex items-center justify-between border-b border-slate-800 pb-4">
              <div>
                <span className="text-xs text-slate-400 block">SHA-256 Privacy Hash</span>
                <span className="text-xs font-mono text-slate-300 break-all">{results.queried_hash}</span>
              </div>
              <div className="text-right">
                <span className="text-xs text-slate-400 block">Exposure Risk Score</span>
                <span className={`text-2xl font-bold ${results.risk_score > 50 ? 'text-rose-500' : results.risk_score > 0 ? 'text-amber-400' : 'text-emerald-400'}`}>
                  {results.risk_score}/100
                </span>
              </div>
            </div>

            {results.breach_count === 0 ? (
              <div className="flex items-center gap-3 text-emerald-400 bg-emerald-950/40 border border-emerald-800/50 p-4 rounded-lg">
                <CheckCircle className="w-5 h-5 shrink-0" />
                <span>No known database breaches matched this hash.</span>
              </div>
            ) : (
              <div className="space-y-3">
                <h3 className="text-rose-400 font-semibold flex items-center gap-2 text-sm">
                  <AlertTriangle className="w-4 h-4" /> {results.breach_count} Breach Record(s) Found
                </h3>
                {results.breaches.map((b, idx) => (
                  <div key={idx} className="bg-slate-950 border border-rose-900/50 p-4 rounded-lg">
                    <div className="flex justify-between items-center mb-1">
                      <span className="font-bold text-slate-100">{b.source}</span>
                      <span className="text-xs bg-rose-950 text-rose-300 px-2 py-1 rounded">{b.date} • {b.severity}</span>
                    </div>
                    <p className="text-sm text-slate-400">Compromised Fields: {b.leaked_data.join(', ')}</p>
                  </div>
                ))}
              </div>
            )}

            {results.public_exposures?.length > 0 && (
              <div className="space-y-2 pt-2 border-t border-slate-800">
                <h3 className="text-amber-400 font-semibold text-sm">Public GitHub Mentions</h3>
                {results.public_exposures.map((repo, i) => (
                  <a key={i} href={repo.url} target="_blank" rel="noreferrer" className="flex items-center justify-between bg-slate-950 p-3 rounded-lg border border-slate-800 hover:border-amber-500/50 text-sm">
                    <span>{repo.repo}</span>
                    <ExternalLink className="w-4 h-4 text-slate-400" />
                  </a>
                ))}
              </div>
            )}
          </div>
        )}

        {/* Text Scanner Results */}
        {results && activeTab === 'text' && (
          <div className="bg-slate-900 border border-slate-800 rounded-xl p-6">
            <h2 className="font-semibold text-lg mb-4">
              PII Scan Result: <span className="text-rose-400">{results.total_leaks_found} Exposure(s) Detected</span>
            </h2>
            {results.findings.length === 0 ? (
              <p className="text-emerald-400 text-sm">Clean snippet — no sensitive PII patterns detected.</p>
            ) : (
              <div className="space-y-3">
                {results.findings.map((item, idx) => (
                  <div key={idx} className="bg-slate-950 border border-slate-800 p-4 rounded-lg flex justify-between items-center">
                    <div>
                      <span className="text-xs font-mono uppercase text-rose-400">{item.type}</span>
                      <p className="font-mono text-sm text-slate-200 mt-1">{item.masked_value}</p>
                    </div>
                    <span className="text-xs font-bold px-2.5 py-1 rounded bg-rose-950 text-rose-400">
                      {item.severity}
                    </span>
                  </div>
                ))}
              </div>
            )}
          </div>
        )}
      </div>
    </div>
  );
}