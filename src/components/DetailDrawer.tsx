import { useState } from 'react';
import { Check, Copy, ExternalLink, X } from 'lucide-react';
import type { IntelRecord } from '../../shared/types.ts';
import { formatUtcShort, isSafeHttpUrl } from '../lib/dataClient.ts';

interface DetailDrawerProps {
  record: IntelRecord | null;
  onClose: () => void;
}

export function DetailDrawer({ record, onClose }: DetailDrawerProps) {
  const [tab, setTab] = useState<'structured' | 'json'>('structured');
  const [copied, setCopied] = useState(false);

  if (!record) return null;

  const isCve = record.recordType === 'cve';
  const rawJson = JSON.stringify(record, null, 2);

  const handleCopy = async () => {
    try {
      await navigator.clipboard.writeText(rawJson);
      setCopied(true);
      setTimeout(() => setCopied(false), 1800);
    } catch {
      setCopied(false);
    }
  };

  const severityColor =
    isCve && record.severity === 'CRITICAL'
      ? 'text-[#EF4444]'
      : isCve && record.severity === 'HIGH'
        ? 'text-[#F59E0B]'
        : isCve && record.severity === 'MEDIUM'
          ? 'text-[#06B6D4]'
          : 'text-[#94A3B8]';

  return (
    <div className="fixed inset-0 z-50 flex justify-end" role="dialog" aria-modal="true">
      <div
        className="absolute inset-0 bg-black/60 backdrop-blur-[2px] transition-opacity"
        onClick={onClose}
      />
      <aside className="relative z-10 flex h-full w-full max-w-2xl flex-col border-l border-[#1D293B] bg-[#0B111C] text-[#E2E8F0]">
        {/* Header */}
        <div className="flex items-start justify-between gap-4 border-b border-[#1D293B] px-6 py-5">
          <div className="min-w-0">
            <div className="flex flex-wrap items-center gap-2 text-xs text-[#94A3B8]">
              <span className="font-mono font-semibold text-[#06B6D4]">
                {isCve ? record.cveId : record.id}
              </span>
              <span aria-hidden="true">·</span>
              {isCve ? (
                <span className={`font-medium ${severityColor}`}>
                  {record.severity}
                  {typeof record.cvssScore === 'number' && record.cvssScore > 0
                    ? ` (CVSS ${record.cvssScore.toFixed(1)})`
                    : ''}
                </span>
              ) : (
                <span className="capitalize text-[#CBD5E1]">{record.category}</span>
              )}
              <span aria-hidden="true">·</span>
              <span className="font-mono tabular-nums">Rev {record.revision}</span>
              {record.wasDeduplicated && (
                <>
                  <span aria-hidden="true">·</span>
                  <span className="text-[#10B981]">Merged ({record.sourceCount} sources)</span>
                </>
              )}
            </div>
            <h2 className="mt-2 font-display text-xl font-semibold leading-snug text-[#F1F5F9]">
              {record.title}
            </h2>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close detail drawer"
            className="shrink-0 rounded-md p-2 text-[#94A3B8] transition-colors hover:bg-[#131C2E] hover:text-[#F1F5F9]"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        {/* Sub-toolbar */}
        <div className="flex items-center justify-between gap-4 border-b border-[#1D293B] px-6 py-3">
          <div className="flex items-center gap-1 rounded-md bg-[#070B12] p-1">
            <button
              type="button"
              onClick={() => setTab('structured')}
              className={`whitespace-nowrap rounded px-3 py-1.5 text-xs font-medium transition-colors ${
                tab === 'structured'
                  ? 'bg-[#131C2E] text-[#F1F5F9]'
                  : 'text-[#94A3B8] hover:text-[#E2E8F0]'
              }`}
            >
              Structured Record
            </button>
            <button
              type="button"
              onClick={() => setTab('json')}
              className={`whitespace-nowrap rounded px-3 py-1.5 text-xs font-medium transition-colors ${
                tab === 'json'
                  ? 'bg-[#131C2E] text-[#F1F5F9]'
                  : 'text-[#94A3B8] hover:text-[#E2E8F0]'
              }`}
            >
              Raw JSON
            </button>
          </div>
          <button
            type="button"
            onClick={handleCopy}
            className="inline-flex items-center gap-1.5 whitespace-nowrap rounded-md border border-[#1D293B] bg-[#0E1522] px-3 py-1.5 text-xs font-medium text-[#CBD5E1] transition-colors hover:border-[#2A3A52] hover:text-[#F1F5F9]"
          >
            {copied ? <Check className="h-3.5 w-3.5 text-[#10B981]" /> : <Copy className="h-3.5 w-3.5" />}
            {copied ? 'Copied' : 'Copy JSON'}
          </button>
        </div>

        {/* Body */}
        <div className="flex-1 overflow-y-auto px-6 py-5">
          {tab === 'json' ? (
            <pre className="overflow-x-auto rounded-md border border-[#1D293B] bg-[#070B12] p-4 font-mono text-xs leading-relaxed text-[#CBD5E1]">
              {rawJson}
            </pre>
          ) : (
            <div className="space-y-6">
              <section>
                <h3 className="text-xs font-medium text-[#94A3B8]">Summary</h3>
                <p className="mt-2 text-sm leading-relaxed text-[#CBD5E1]">{record.summary}</p>
              </section>

              {isCve ? (
                <>
                  <section className="grid grid-cols-1 gap-4 border-t border-[#1D293B] pt-5 sm:grid-cols-3">
                    <div>
                      <div className="text-xs text-[#94A3B8]">Active Exploitation</div>
                      <div
                        className={`mt-1 text-sm font-medium ${
                          record.activelyExploited ? 'text-[#EF4444]' : 'text-[#CBD5E1]'
                        }`}
                      >
                        {record.activelyExploited ? 'Observed' : 'Not reported'}
                      </div>
                    </div>
                    <div>
                      <div className="text-xs text-[#94A3B8]">PoC Available</div>
                      <div
                        className={`mt-1 text-sm font-medium ${
                          record.pocAvailable ? 'text-[#F59E0B]' : 'text-[#CBD5E1]'
                        }`}
                      >
                        {record.pocAvailable ? 'Yes' : 'No'}
                      </div>
                    </div>
                    <div>
                      <div className="text-xs text-[#94A3B8]">CISA KEV</div>
                      <div
                        className={`mt-1 text-sm font-medium ${
                          record.cisaKev ? 'text-[#EF4444]' : 'text-[#CBD5E1]'
                        }`}
                      >
                        {record.cisaKev ? 'Listed' : 'Not listed'}
                      </div>
                    </div>
                  </section>

                  <section className="grid grid-cols-1 gap-4 border-t border-[#1D293B] pt-5 sm:grid-cols-2">
                    <div>
                      <h3 className="text-xs font-medium text-[#94A3B8]">Affected Vendors</h3>
                      <p className="mt-1.5 text-sm text-[#E2E8F0]">
                        {record.affectedVendors.length > 0
                          ? record.affectedVendors.join(', ')
                          : 'Not specified'}
                      </p>
                    </div>
                    <div>
                      <h3 className="text-xs font-medium text-[#94A3B8]">Affected Products</h3>
                      <p className="mt-1.5 text-sm text-[#E2E8F0]">
                        {record.affectedProducts.length > 0
                          ? record.affectedProducts.join(', ')
                          : 'Not specified'}
                      </p>
                    </div>
                    {record.patchedVersions && record.patchedVersions.length > 0 && (
                      <div className="sm:col-span-2">
                        <h3 className="text-xs font-medium text-[#94A3B8]">Patched Versions</h3>
                        <p className="mt-1.5 font-mono text-xs text-[#10B981]">
                          {record.patchedVersions.join(', ')}
                        </p>
                      </div>
                    )}
                  </section>

                  <section className="border-t border-[#1D293B] pt-5">
                    <h3 className="text-xs font-medium text-[#94A3B8]">Remediation</h3>
                    <p className="mt-2 text-sm leading-relaxed text-[#CBD5E1]">
                      {record.remediation}
                    </p>
                  </section>

                  {record.changelog && record.changelog.length > 0 && (
                    <section className="border-t border-[#1D293B] pt-5">
                      <h3 className="text-xs font-medium text-[#94A3B8]">Record Revision History</h3>
                      <ul className="mt-3 space-y-2.5">
                        {record.changelog.map((entry, idx) => (
                          <li
                            key={`${entry.timestamp}-${idx}`}
                            className="flex flex-col gap-0.5 border-b border-[#1D293B]/60 pb-2.5 text-xs last:border-b-0"
                          >
                            <div className="flex items-center gap-2 text-[#94A3B8]">
                              <span className="capitalize text-[#06B6D4]">{entry.action}</span>
                              <span aria-hidden="true">·</span>
                              <span className="font-mono tabular-nums">
                                {formatUtcShort(entry.timestamp)}
                              </span>
                            </div>
                            <p className="text-[#CBD5E1]">{entry.summary}</p>
                          </li>
                        ))}
                      </ul>
                    </section>
                  )}
                </>
              ) : (
                <>
                  <section className="grid grid-cols-1 gap-4 border-t border-[#1D293B] pt-5 sm:grid-cols-2">
                    <div>
                      <h3 className="text-xs font-medium text-[#94A3B8]">Threat Actors</h3>
                      <p className="mt-1.5 text-sm text-[#E2E8F0]">
                        {record.threatActors.length > 0 ? record.threatActors.join(', ') : 'None named'}
                      </p>
                    </div>
                    <div>
                      <h3 className="text-xs font-medium text-[#94A3B8]">Malware Families</h3>
                      <p className="mt-1.5 text-sm text-[#E2E8F0]">
                        {record.malwareFamilies.length > 0
                          ? record.malwareFamilies.join(', ')
                          : 'None named'}
                      </p>
                    </div>
                    <div className="sm:col-span-2">
                      <h3 className="text-xs font-medium text-[#94A3B8]">Affected Organizations</h3>
                      <p className="mt-1.5 text-sm text-[#E2E8F0]">
                        {record.affectedOrganizations.length > 0
                          ? record.affectedOrganizations.join(', ')
                          : 'Not specified'}
                      </p>
                    </div>
                  </section>

                  {record.keyTakeaways.length > 0 && (
                    <section className="border-t border-[#1D293B] pt-5">
                      <h3 className="text-xs font-medium text-[#94A3B8]">Key Takeaways</h3>
                      <ul className="mt-2 space-y-1.5 text-sm text-[#CBD5E1]">
                        {record.keyTakeaways.map((point, idx) => (
                          <li key={idx} className="leading-relaxed">
                            — {point}
                          </li>
                        ))}
                      </ul>
                    </section>
                  )}
                </>
              )}

              {/* Sources */}
              <section className="border-t border-[#1D293B] pt-5">
                <h3 className="text-xs font-medium text-[#94A3B8]">
                  Sources ({record.sources.length})
                </h3>
                <ul className="mt-3 space-y-2">
                  {record.sources.map((src, idx) => (
                    <li
                      key={`${src.url}-${idx}`}
                      className="flex items-start justify-between gap-3 rounded-md border border-[#1D293B] bg-[#070B12] px-3.5 py-2.5"
                    >
                      <div className="min-w-0">
                        <div className="text-xs text-[#94A3B8]">
                          {src.sourceName}
                          <span className="mx-1.5" aria-hidden="true">·</span>
                          <span className="font-mono tabular-nums">{formatUtcShort(src.publishedAt)}</span>
                        </div>
                        <p className="mt-0.5 truncate text-sm text-[#E2E8F0]">{src.title}</p>
                      </div>
                      {isSafeHttpUrl(src.url) && (
                        <a
                          href={src.url}
                          target="_blank"
                          rel="noopener noreferrer"
                          className="shrink-0 rounded p-1.5 text-[#06B6D4] transition-colors hover:bg-[#131C2E]"
                          aria-label={`Open article from ${src.sourceName}`}
                        >
                          <ExternalLink className="h-4 w-4" />
                        </a>
                      )}
                    </li>
                  ))}
                </ul>
              </section>

              <section className="border-t border-[#1D293B] pt-4 text-xs text-[#64748B]">
                <div className="font-mono">File: {record.path}</div>
                <div className="mt-1 font-mono tabular-nums">
                  First published: {formatUtcShort(record.publishedAt)} · Last updated:{' '}
                  {formatUtcShort(record.lastUpdatedAt)}
                </div>
              </section>
            </div>
          )}
        </div>
      </aside>
    </div>
  );
}
