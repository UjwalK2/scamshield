import { Search } from 'lucide-react';
import { useMemo, useState } from 'react';
import { SCAM_RULES, type RuleCategory } from '../utils/scamshield';

interface CatalogRow {
  keyword: string;
  weight: number;
  category: RuleCategory;
  reason: string;
}

const ALL_RULES: CatalogRow[] = [
  ...SCAM_RULES,
  {
    keyword: "3+ '!' marks",
    weight: 10,
    category: 'Formatting',
    reason: 'Excessive exclamation marks used for artificial urgency pressure',
  },
  {
    keyword: '2+ ALL-CAPS words',
    weight: 10,
    category: 'Formatting',
    reason: 'Repeated uppercase shouting words (>= 3 letters)',
  },
];

const CATEGORIES: Array<'All' | RuleCategory> = [
  'All',
  'OTP/Credential',
  'KYC/Threat',
  'Urgency',
  'Link/Payment',
  'Formatting',
];

export function RuleCatalogView() {
  const [query, setQuery] = useState('');
  const [category, setCategory] = useState<'All' | RuleCategory>('All');

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    return ALL_RULES.filter((rule) => {
      if (category !== 'All' && rule.category !== category) return false;
      if (!q) return true;
      return (
        rule.keyword.toLowerCase().includes(q) ||
        rule.reason.toLowerCase().includes(q) ||
        rule.category.toLowerCase().includes(q)
      );
    });
  }, [query, category]);

  return (
    <section
      aria-labelledby="catalog-heading"
      className="bg-white border border-slate-200 rounded-xl p-6"
    >
      <div className="flex flex-col md:flex-row md:items-end justify-between gap-4 pb-5 border-b border-slate-200">
        <div>
          <h1 id="catalog-heading" className="text-lg font-semibold text-slate-900">
            Detection Rule Catalog
          </h1>
          <p className="text-sm text-slate-600 mt-1">
            24 keyword triggers across 4 threat categories plus 2 formatting heuristics, matched
            against both plain lowercase and leetspeak-decoded text.
          </p>
        </div>

        <div className="relative w-full md:w-72 shrink-0">
          <Search
            className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none"
            aria-hidden="true"
          />
          <label htmlFor="rule-search" className="sr-only">
            Filter rules
          </label>
          <input
            id="rule-search"
            type="search"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Filter keyword or reason..."
            className="w-full pl-9 pr-3 py-2 text-sm bg-slate-50 border border-slate-300 rounded-lg focus:bg-white focus:border-slate-900 focus:outline-none"
          />
        </div>
      </div>

      <div className="mt-4 flex flex-wrap items-center justify-between gap-3">
        <div
          role="group"
          aria-label="Filter rules by category"
          className="flex flex-wrap items-center gap-1 p-1 bg-slate-100 rounded-lg"
        >
          {CATEGORIES.map((cat) => (
            <button
              key={cat}
              type="button"
              onClick={() => setCategory(cat)}
              className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap ${
                category === cat
                  ? 'bg-white text-slate-900 shadow-xs'
                  : 'text-slate-600 hover:text-slate-900'
              }`}
            >
              {cat}
            </button>
          ))}
        </div>
        <span className="text-xs text-slate-500 tabular-nums">
          Showing {filtered.length} of {ALL_RULES.length} rules
        </span>
      </div>

      {filtered.length === 0 ? (
        <div className="py-12 text-center">
          <p className="text-sm font-medium text-slate-700">No rules match your filter</p>
          <button
            type="button"
            onClick={() => {
              setQuery('');
              setCategory('All');
            }}
            className="mt-3 px-3.5 py-1.5 text-xs font-medium text-slate-700 bg-slate-100 hover:bg-slate-200 rounded-md transition-colors"
          >
            Reset Filters
          </button>
        </div>
      ) : (
        <div className="mt-4 overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="border-b border-slate-200 text-xs font-medium text-slate-500">
                <th className="py-2.5 pr-4">Trigger Pattern</th>
                <th className="py-2.5 pr-4">Category</th>
                <th className="py-2.5 pr-4">Detection Rationale</th>
                <th className="py-2.5 text-right">Weight</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100 text-sm">
              {filtered.map((rule) => (
                <tr key={rule.keyword} className="hover:bg-slate-50/70">
                  <td className="py-2.5 pr-4 font-mono text-xs font-medium text-slate-900 whitespace-nowrap">
                    {rule.keyword}
                  </td>
                  <td className="py-2.5 pr-4 text-xs text-slate-700 whitespace-nowrap">
                    {rule.category}
                  </td>
                  <td className="py-2.5 pr-4 text-xs text-slate-600">{rule.reason}</td>
                  <td className="py-2.5 text-right font-mono text-xs font-semibold text-slate-900 tabular-nums whitespace-nowrap">
                    +{rule.weight}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
}
