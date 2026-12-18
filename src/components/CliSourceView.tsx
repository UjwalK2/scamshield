import { Check, Copy, Terminal } from 'lucide-react';
import { useEffect, useState } from 'react';
import { GCC_COMPILE_COMMAND, type AnalysisResult } from '../utils/scamshield';

interface CliSourceViewProps {
  currentResult: AnalysisResult | null;
}

interface SourcePayload {
  source: string;
  gccCommand: string;
  binaryReady: boolean;
  platform: string;
}

export function CliSourceView({ currentResult }: CliSourceViewProps) {
  const [sourceInfo, setSourceInfo] = useState<SourcePayload | null>(null);
  const [copiedCmd, setCopiedCmd] = useState(false);
  const [copiedSrc, setCopiedSrc] = useState(false);

  useEffect(() => {
    let active = true;
    fetch('/api/source')
      .then((res) => (res.ok ? res.json() : null))
      .then((data: SourcePayload | null) => {
        if (active && data) setSourceInfo(data);
      })
      .catch(() => {
        // Ignore if running without backend
      });
    return () => {
      active = false;
    };
  }, []);

  const copyText = async (text: string, which: 'cmd' | 'src') => {
    try {
      await navigator.clipboard.writeText(text);
      if (which === 'cmd') {
        setCopiedCmd(true);
        setTimeout(() => setCopiedCmd(false), 1800);
      } else {
        setCopiedSrc(true);
        setTimeout(() => setCopiedSrc(false), 1800);
      }
    } catch {
      // Clipboard blocked in restricted context
    }
  };

  const gccCmd = sourceInfo?.gccCommand || GCC_COMPILE_COMMAND;

  return (
    <div className="space-y-6">
      {/* Linux Compile Command + Live CLI Transcript */}
      <section className="bg-white border border-slate-200 rounded-xl p-6 space-y-5">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
          <div>
            <h1 className="text-lg font-semibold text-slate-900">Linux C11 Engine &amp; CLI</h1>
            <p className="text-sm text-slate-600 mt-1">
              Runs the zero-dependency <code className="text-xs">scamshield.c</code> binary directly
              on Linux with fixed-size buffers and no dynamic allocation.
            </p>
          </div>
          {sourceInfo && (
            <div className="text-xs text-slate-500 shrink-0">
              <span>Host: {sourceInfo.platform}</span>
              <span className="mx-1.5" aria-hidden="true">
                ·
              </span>
              <span>{sourceInfo.binaryReady ? 'GCC Binary Compiled' : 'TS Fallback Mode'}</span>
            </div>
          )}
        </div>

        <div>
          <div className="flex items-center justify-between mb-1.5">
            <span className="text-xs font-medium text-slate-500">Compile &amp; Run Command</span>
            <button
              type="button"
              onClick={() => copyText(gccCmd, 'cmd')}
              className="inline-flex items-center gap-1.5 text-xs font-medium text-slate-700 hover:text-slate-900"
            >
              {copiedCmd ? (
                <>
                  <Check className="w-3.5 h-3.5 text-emerald-600" aria-hidden="true" />
                  <span>Copied</span>
                </>
              ) : (
                <>
                  <Copy className="w-3.5 h-3.5" aria-hidden="true" />
                  <span>Copy Command</span>
                </>
              )}
            </button>
          </div>
          <pre className="bg-slate-900 text-slate-100 rounded-lg p-3.5 text-xs font-mono overflow-x-auto">
            {gccCmd}
          </pre>
        </div>

        <div>
          <div className="flex items-center gap-2 mb-1.5">
            <Terminal className="w-3.5 h-3.5 text-slate-500" aria-hidden="true" />
            <span className="text-xs font-medium text-slate-500">
              Last Scan Terminal Transcript
            </span>
          </div>
          <pre className="bg-slate-950 text-slate-200 rounded-lg p-4 text-xs font-mono leading-relaxed overflow-x-auto whitespace-pre-wrap">
            {currentResult
              ? currentResult.rawCliOutput
              : 'No scan executed yet. Run a scan in the Analyzer tab to inspect the exact C terminal report here.'}
          </pre>
        </div>
      </section>

      {/* C Source Code Viewer */}
      <section className="bg-white border border-slate-200 rounded-xl p-6">
        <div className="flex items-center justify-between mb-3">
          <h2 className="text-base font-semibold text-slate-900">scamshield.c</h2>
          {sourceInfo?.source && (
            <button
              type="button"
              onClick={() => copyText(sourceInfo.source, 'src')}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-slate-700 bg-slate-100 hover:bg-slate-200 rounded-md transition-colors"
            >
              {copiedSrc ? (
                <>
                  <Check className="w-3.5 h-3.5 text-emerald-600" aria-hidden="true" />
                  <span>Copied Source</span>
                </>
              ) : (
                <>
                  <Copy className="w-3.5 h-3.5" aria-hidden="true" />
                  <span>Copy Source</span>
                </>
              )}
            </button>
          )}
        </div>
        <pre className="bg-slate-50 border border-slate-200 rounded-lg p-4 text-xs font-mono text-slate-800 leading-relaxed overflow-x-auto max-h-[520px]">
          {sourceInfo?.source || 'Loading scamshield.c...'}
        </pre>
      </section>
    </div>
  );
}
