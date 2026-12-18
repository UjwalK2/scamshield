import { ShieldAlert, ShieldCheck, ShieldQuestion, Sparkles, Trash2 } from 'lucide-react';
import { type RefObject, useMemo, useState } from 'react';
import {
  buildHighlightSegments,
  MAX_SMS_LEN,
  SAMPLE_MESSAGES,
  type AnalysisResult,
  type RiskTier,
  type RuleCategory,
} from '../utils/scamshield';

export interface ScanHistoryItem {
  id: string;
  timestamp: string;
  result: AnalysisResult;
}

interface AnalyzerViewProps {
  inputText: string;
  onChangeInput: (val: string) => void;
  onAnalyze: (text?: string) => void;
  onClearInput: () => void;
  isAnalyzing: boolean;
  errorMessage: string | null;
  currentResult: AnalysisResult | null;
  history: ScanHistoryItem[];
  onSelectHistory: (item: ScanHistoryItem) => void;
  onClearHistory: () => void;
  textareaRef: RefObject<HTMLTextAreaElement | null>;
}

const HIGHLIGHT_CLASS: Record<RuleCategory, string> = {
  'OTP/Credential': 'bg-red-100 text-red-900 rounded px-1 py-0.5 font-medium',
  'KYC/Threat': 'bg-red-100 text-red-900 rounded px-1 py-0.5 font-medium',
  Urgency: 'bg-amber-100 text-amber-900 rounded px-1 py-0.5 font-medium',
  'Link/Payment': 'bg-amber-100 text-amber-900 rounded px-1 py-0.5 font-medium',
  Formatting: 'bg-slate-200 text-slate-900 rounded px-1 py-0.5 font-medium',
};

function getTierStyles(tier: RiskTier) {
  if (tier === 'HIGH') {
    return {
      text: 'text-red-700',
      bar: 'bg-red-600',
      surface: 'bg-red-50 border-red-200',
      label: 'HIGH RISK',
      Icon: ShieldAlert,
    };
  }
  if (tier === 'MEDIUM') {
    return {
      text: 'text-amber-700',
      bar: 'bg-amber-500',
      surface: 'bg-amber-50 border-amber-200',
      label: 'MEDIUM RISK',
      Icon: ShieldQuestion,
    };
  }
  return {
    text: 'text-emerald-700',
    bar: 'bg-emerald-600',
    surface: 'bg-emerald-50 border-emerald-200',
    label: 'LOW RISK',
    Icon: ShieldCheck,
  };
}

export function AnalyzerView({
  inputText,
  onChangeInput,
  onAnalyze,
  onClearInput,
  isAnalyzing,
  errorMessage,
  currentResult,
  history,
  onSelectHistory,
  onClearHistory,
  textareaRef,
}: AnalyzerViewProps) {
  const [historyFilter, setHistoryFilter] = useState<'ALL' | RiskTier>('ALL');

  const highlightSegments = useMemo(() => {
    if (!currentResult) return [];
    return buildHighlightSegments(currentResult.rawMessage, currentResult.hits);
  }, [currentResult]);

  const filteredHistory = useMemo(() => {
    if (historyFilter === 'ALL') return history;
    return history.filter((entry) => entry.result.tier === historyFilter);
  }, [history, historyFilter]);

  const charCount = inputText.length;
  const maxChars = MAX_SMS_LEN - 1;
  const overLimit = charCount > maxChars;

  const tierStyle = currentResult ? getTierStyles(currentResult.tier) : null;

  return (
    <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
      {/* Left Primary Column: Message Composer + Trigger Breakdown */}
      <div className="lg:col-span-7 flex flex-col gap-6">
        <section
          aria-labelledby="composer-heading"
          className="bg-white border border-slate-200 rounded-xl p-6"
        >
          <div className="flex items-baseline justify-between gap-4 mb-3">
            <h1 id="composer-heading" className="text-lg font-semibold text-slate-900">
              SMS Phishing Analyzer
            </h1>
            <span
              className={`text-xs font-mono tabular-nums ${
                overLimit ? 'text-red-600 font-semibold' : 'text-slate-500'
              }`}
            >
              {charCount} / {maxChars} chars
            </span>
          </div>

          <label htmlFor="sms-input" className="sr-only">
            SMS message text
          </label>
          <textarea
            ref={textareaRef}
            id="sms-input"
            rows={4}
            value={inputText}
            onChange={(e) => onChangeInput(e.target.value)}
            onKeyDown={(e) => {
              if ((e.metaKey || e.ctrlKey) && e.key === 'Enter') {
                e.preventDefault();
                onAnalyze();
              }
            }}
            placeholder="Paste or type an SMS message to inspect for OTP theft, KYC threats, leetspeak obfuscation, or suspicious links..."
            className="w-full rounded-lg border border-slate-300 bg-slate-50/60 px-3.5 py-3 text-sm text-slate-900 placeholder:text-slate-400 focus:bg-white focus:border-slate-900 focus:outline-none transition-colors resize-y"
          />

          {errorMessage && (
            <p role="alert" className="mt-2.5 text-xs font-medium text-red-600">
              {errorMessage}
            </p>
          )}

          <div className="mt-4 flex flex-wrap items-center justify-between gap-3">
            <div className="flex items-center gap-2.5">
              <button
                type="button"
                disabled={isAnalyzing || overLimit}
                onClick={() => onAnalyze()}
                className="px-4 py-2 text-sm font-semibold text-white bg-slate-900 rounded-lg hover:bg-slate-800 disabled:opacity-50 disabled:cursor-not-allowed transition-colors whitespace-nowrap shrink-0 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
              >
                {isAnalyzing ? 'Analyzing...' : 'Analyze Message'}
              </button>
              <button
                type="button"
                onClick={onClearInput}
                disabled={inputText.length === 0 && !errorMessage}
                className="px-3.5 py-2 text-sm font-medium text-slate-700 bg-white border border-slate-300 rounded-lg hover:bg-slate-50 disabled:opacity-40 disabled:cursor-not-allowed transition-colors whitespace-nowrap shrink-0"
              >
                Clear
              </button>
            </div>
            <span className="text-xs text-slate-500">Press Ctrl+Enter to scan</span>
          </div>

          <div className="mt-5 pt-4 border-t border-slate-100">
            <p className="text-xs font-medium text-slate-500 mb-2.5">Demo Presets</p>
            <div className="flex flex-wrap gap-2">
              {SAMPLE_MESSAGES.map((sample) => (
                <button
                  key={sample.id}
                  type="button"
                  onClick={() => {
                    onChangeInput(sample.text);
                    onAnalyze(sample.text);
                  }}
                  className="px-3 py-1.5 text-xs font-medium text-slate-700 bg-slate-100 hover:bg-slate-200/80 rounded-md transition-colors whitespace-nowrap shrink-0"
                >
                  {sample.label}
                </button>
              ))}
            </div>
          </div>
        </section>

        {/* Inspection & Triggered Rules */}
        <section
          aria-labelledby="inspection-heading"
          className="bg-white border border-slate-200 rounded-xl p-6"
        >
          <div className="flex items-baseline justify-between gap-4 mb-4">
            <h2 id="inspection-heading" className="text-base font-semibold text-slate-900">
              Trigger Breakdown
            </h2>
            {currentResult && (
              <span className="text-xs text-slate-500 tabular-nums">
                {currentResult.hits.length}{' '}
                {currentResult.hits.length === 1 ? 'rule matched' : 'rules matched'}
              </span>
            )}
          </div>

          {!currentResult ? (
            <div className="py-10 text-center">
              <Sparkles className="w-6 h-6 text-slate-400 mx-auto mb-2.5" aria-hidden="true" />
              <p className="text-sm font-medium text-slate-700">Ready to inspect an SMS</p>
              <p className="text-xs text-slate-500 mt-1 max-w-md mx-auto">
                Enter a message above or select a demo preset to view normalized text, leetspeak
                decoding, and matched rule weights.
              </p>
            </div>
          ) : (
            <div className="space-y-5">
              {/* Highlighted Original + Normalized Text */}
              <div className="space-y-3 pb-4 border-b border-slate-100">
                <div>
                  <p className="text-xs font-medium text-slate-500 mb-1.5">Highlighted Message</p>
                  <p className="text-sm leading-relaxed text-slate-800 break-words">
                    {highlightSegments.map((seg, idx) =>
                      seg.highlighted && seg.category ? (
                        <mark key={idx} className={HIGHLIGHT_CLASS[seg.category]}>
                          {seg.text}
                        </mark>
                      ) : (
                        <span key={idx}>{seg.text}</span>
                      )
                    )}
                  </p>
                </div>

                <div>
                  <p className="text-xs font-medium text-slate-500 mb-1">
                    Normalized ASCII (Leetspeak Decoded)
                  </p>
                  <p className="text-xs font-mono leading-relaxed text-slate-600 bg-slate-50 border border-slate-200/80 rounded-lg px-3 py-2 break-words">
                    {currentResult.normalizedMessage}
                  </p>
                </div>
              </div>

              {/* Rules Table */}
              {currentResult.hits.length === 0 ? (
                <p className="text-sm text-slate-600 py-2">
                  None detected — no phishing keywords, suspicious links, or urgency formatting
                  heuristics triggered.
                </p>
              ) : (
                <div className="overflow-x-auto">
                  <table className="w-full text-left border-collapse">
                    <thead>
                      <tr className="border-b border-slate-200 text-xs font-medium text-slate-500">
                        <th className="py-2 pr-3">Category</th>
                        <th className="py-2 pr-3">Trigger</th>
                        <th className="py-2 pr-3">Reason</th>
                        <th className="py-2 text-right">Weight</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-100 text-sm">
                      {currentResult.hits.map((hit, idx) => (
                        <tr key={`${hit.keyword}-${idx}`} className="hover:bg-slate-50/70">
                          <td className="py-2.5 pr-3 text-xs font-medium text-slate-700 whitespace-nowrap">
                            {hit.category}
                          </td>
                          <td className="py-2.5 pr-3 font-mono text-xs text-slate-900 whitespace-nowrap">
                            {hit.keyword}
                          </td>
                          <td className="py-2.5 pr-3 text-xs text-slate-600">{hit.reason}</td>
                          <td className="py-2.5 text-right font-mono text-xs font-semibold text-slate-900 tabular-nums whitespace-nowrap">
                            +{hit.weight}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </div>
          )}
        </section>
      </div>

      {/* Right Secondary Column: Risk Verdict + Scan History */}
      <div className="lg:col-span-5 flex flex-col gap-6">
        <section
          aria-labelledby="verdict-heading"
          className="bg-white border border-slate-200 rounded-xl p-6"
        >
          <h2 id="verdict-heading" className="text-base font-semibold text-slate-900 mb-4">
            Risk Assessment
          </h2>

          {!currentResult || !tierStyle ? (
            <div className="py-6 text-sm text-slate-500">
              Run an analysis to calculate the 0–100 risk score, risk tier, and safety guidance.
            </div>
          ) : (
            <div className="space-y-4">
              <div className="flex items-baseline justify-between gap-4">
                <div className="flex items-baseline gap-1.5">
                  <span
                    data-testid="risk-score"
                    className={`text-4xl font-bold tracking-tight tabular-nums ${tierStyle.text}`}
                  >
                    {currentResult.score}
                  </span>
                  <span className="text-sm font-mono text-slate-400 tabular-nums">/ 100</span>
                </div>

                <div
                  data-testid="risk-tier"
                  className={`flex items-center gap-1.5 text-sm font-semibold ${tierStyle.text}`}
                >
                  <tierStyle.Icon className="w-4 h-4 shrink-0" aria-hidden="true" />
                  <span>{tierStyle.label}</span>
                </div>
              </div>

              {/* Risk Meter */}
              <div>
                <div
                  className="h-2.5 w-full bg-slate-100 rounded-full overflow-hidden"
                  role="progressbar"
                  aria-valuenow={currentResult.score}
                  aria-valuemin={0}
                  aria-valuemax={100}
                  aria-label="Risk score meter"
                >
                  <div
                    className={`h-full transition-all duration-200 ${tierStyle.bar}`}
                    style={{ width: `${Math.max(currentResult.score, 2)}%` }}
                  />
                </div>
                <div className="mt-1.5 flex justify-between text-[11px] font-mono text-slate-400 tabular-nums">
                  <span>0–24 Low</span>
                  <span>25–54 Medium</span>
                  <span>55–100 High</span>
                </div>
              </div>

              <div className={`border rounded-lg p-3.5 ${tierStyle.surface}`}>
                <p className="text-xs font-semibold text-slate-900 mb-1">Safety Recommendation</p>
                <p className="text-sm text-slate-800 leading-relaxed">{currentResult.advice}</p>
              </div>

              <div className="flex items-center gap-2 text-xs text-slate-500 pt-1">
                <span>
                  {currentResult.engine === 'c-binary'
                    ? 'Compiled C11 Binary'
                    : 'Offline TS Fallback'}
                </span>
                <span aria-hidden="true">·</span>
                <span className="tabular-nums">{currentResult.rawMessage.length} chars</span>
                <span aria-hidden="true">·</span>
                <span className="tabular-nums">{currentResult.hits.length} triggers</span>
              </div>
            </div>
          )}
        </section>

        {/* Scan History */}
        <section
          aria-labelledby="history-heading"
          className="bg-white border border-slate-200 rounded-xl p-6"
        >
          <div className="flex items-center justify-between gap-2 mb-3">
            <h2 id="history-heading" className="text-base font-semibold text-slate-900">
              Recent Scans
            </h2>
            {history.length > 0 && (
              <button
                type="button"
                onClick={onClearHistory}
                className="inline-flex items-center gap-1 text-xs font-medium text-slate-500 hover:text-slate-900 transition-colors"
              >
                <Trash2 className="w-3.5 h-3.5" aria-hidden="true" />
                <span>Clear History</span>
              </button>
            )}
          </div>

          <div
            role="group"
            aria-label="Filter scan history by risk tier"
            className="flex items-center gap-1 p-1 bg-slate-100 rounded-lg mb-4"
          >
            {(['ALL', 'HIGH', 'MEDIUM', 'LOW'] as const).map((tier) => (
              <button
                key={tier}
                type="button"
                onClick={() => setHistoryFilter(tier)}
                className={`flex-1 py-1.5 px-2 text-xs font-medium rounded-md transition-colors whitespace-nowrap ${
                  historyFilter === tier
                    ? 'bg-white text-slate-900 shadow-xs'
                    : 'text-slate-600 hover:text-slate-900'
                }`}
              >
                {tier === 'ALL' ? 'All' : tier.charAt(0) + tier.slice(1).toLowerCase()}
              </button>
            ))}
          </div>

          {filteredHistory.length === 0 ? (
            <p className="text-xs text-slate-500 py-4 text-center">
              {history.length === 0
                ? 'Analyzed messages will appear here for quick comparison.'
                : `No ${historyFilter.toLowerCase()} risk scans in history.`}
            </p>
          ) : (
            <ul className="divide-y divide-slate-100">
              {filteredHistory.map((item) => {
                const style = getTierStyles(item.result.tier);
                const isSelected = currentResult?.rawMessage === item.result.rawMessage;
                return (
                  <li key={item.id}>
                    <button
                      type="button"
                      onClick={() => onSelectHistory(item)}
                      className={`w-full text-left py-3 px-2.5 rounded-lg transition-colors flex items-start justify-between gap-3 ${
                        isSelected ? 'bg-slate-100/80' : 'hover:bg-slate-50'
                      }`}
                    >
                      <div className="min-w-0 flex-1">
                        <p className="text-xs font-medium text-slate-900 truncate">
                          {item.result.rawMessage}
                        </p>
                        <div className="mt-1 flex items-center gap-1.5 text-[11px] text-slate-500">
                          <span className={`font-semibold ${style.text}`}>{item.result.tier}</span>
                          <span aria-hidden="true">·</span>
                          <span className="tabular-nums">{item.result.hits.length} hits</span>
                          <span aria-hidden="true">·</span>
                          <span>{item.timestamp}</span>
                        </div>
                      </div>
                      <span
                        className={`text-sm font-mono font-semibold tabular-nums shrink-0 ${style.text}`}
                      >
                        {item.result.score}
                      </span>
                    </button>
                  </li>
                );
              })}
            </ul>
          )}
        </section>
      </div>
    </div>
  );
}
