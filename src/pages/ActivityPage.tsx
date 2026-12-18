import { useMemo, useState } from "react";
import type { AuditEntry, AuditVerification, DeadLetterRow } from "../types";
import { auditEventTone, formatUnix, relativeTime } from "../lib/format";
import { Icon } from "../components/Icon";
import {
  Badge,
  Callout,
  Card,
  EmptyState,
  PageHeader,
  SectionHeading,
  btn,
  cx,
} from "../components/ui";

const dotTones: Record<string, string> = {
  primary: "bg-primary",
  accent: "bg-accent",
  warning: "bg-warning",
  danger: "bg-destructive",
  neutral: "bg-muted-foreground",
};

function humanizeEvent(event: string): string {
  const spaced = event.replace(/_/g, " ");
  return spaced.charAt(0).toUpperCase() + spaced.slice(1);
}

export function ActivityPage({
  auditEntries,
  deadLetters,
  auditVerification,
  auditMessage,
  onVerifyAudit,
  onExportAudit,
}: {
  auditEntries: AuditEntry[];
  deadLetters: DeadLetterRow[];
  auditVerification: AuditVerification | null;
  auditMessage: string | null;
  onVerifyAudit: () => void;
  onExportAudit: (format: "csv" | "pdf") => void;
}) {
  const [search, setSearch] = useState("");

  const sortedEntries = useMemo(
    () => [...auditEntries].sort((a, b) => b.id - a.id),
    [auditEntries]
  );

  const filteredEntries = useMemo(() => {
    const query = search.trim().toLowerCase();
    if (!query) return sortedEntries;
    return sortedEntries.filter((entry) =>
      [
        entry.event,
        entry.object_ref ?? "",
        entry.actor,
        entry.result,
        entry.details ?? "",
      ]
        .join(" ")
        .toLowerCase()
        .includes(query)
    );
  }, [search, sortedEntries]);

  const verified = auditVerification?.valid === true;
  const tampered = auditVerification !== null && !auditVerification.valid;

  return (
    <>
      <PageHeader
        actions={
          <button className={btn.primary} onClick={onVerifyAudit} type="button">
            <Icon name="shield" size={16} />
            Verify chain
          </button>
        }
        description="A keyed, hash-chained record of what Vault Sync observed. Export it for counsel, auditors, or incident review."
        eyebrow="Governance"
        title="Audit trail"
      />

      <Card className="relative overflow-hidden p-5 sm:p-6">
        <div className="flex flex-col gap-6 lg:flex-row lg:items-start lg:justify-between">
          <div className="min-w-0 flex-1">
            <p className="text-[11px] font-semibold uppercase tracking-[0.2em] text-muted-foreground">
              Chain integrity
            </p>
            <div className="mt-3 flex items-start gap-3">
              <span
                className={cx(
                  "mt-1 flex size-10 shrink-0 items-center justify-center rounded-xl border",
                  verified && "border-primary/30 bg-primary/10 text-primary",
                  tampered && "border-destructive/30 bg-destructive/10 text-destructive",
                  !auditVerification && "border-border bg-muted text-muted-foreground"
                )}
              >
                <Icon
                  name={tampered ? "alert" : auditVerification ? "checkCircle" : "shield"}
                  size={20}
                />
              </span>
              <div className="min-w-0">
                <h2
                  className={cx(
                    "font-display text-4xl leading-none tracking-[-0.025em]",
                    verified && "text-primary",
                    tampered && "text-destructive",
                    !auditVerification && "text-foreground"
                  )}
                >
                  {auditVerification
                    ? verified
                      ? "Verified."
                      : "Tampering detected."
                    : "Not verified yet."}
                </h2>
                <p className="mt-2 max-w-xl text-sm leading-relaxed text-muted-foreground">
                  {auditVerification
                    ? verified
                      ? `${auditVerification.checked_entries} ${auditVerification.checked_entries === 1 ? "entry" : "entries"} recomputed successfully with the vault audit key. No gaps or edits detected.`
                      : `The chain breaks at entry #${auditVerification.broken_at_id ?? "unknown"}. Entries at or after that point cannot be trusted.`
                    : "Run verification to recompute the keyed BLAKE3 chain from the local encrypted audit log."}
                </p>
              </div>
            </div>

            {auditVerification && (
              <div className="mt-4 rounded-xl border border-border bg-muted/45 p-3.5">
                <p className="text-[10px] font-semibold uppercase tracking-[0.16em] text-muted-foreground">
                  Chain head
                </p>
                <p className="mt-1.5 break-all font-mono text-xs leading-relaxed text-foreground select-all">
                  {auditVerification.chain_head}
                </p>
              </div>
            )}
          </div>

          <div className="flex shrink-0 flex-wrap gap-2 lg:flex-col">
            <button className={btn.secondary} onClick={onVerifyAudit} type="button">
              <Icon name="shield" size={15} />
              Verify chain
            </button>
            <button
              className={btn.secondary}
              onClick={() => onExportAudit("csv")}
              type="button"
            >
              <Icon name="export" size={15} />
              Export CSV
            </button>
            <button
              className={btn.secondary}
              onClick={() => onExportAudit("pdf")}
              type="button"
            >
              <Icon name="download" size={15} />
              Export PDF
            </button>
          </div>
        </div>

        {auditMessage && (
          <Callout className="mt-4" icon="checkCircle" tone="success">
            {auditMessage}
          </Callout>
        )}
      </Card>

      <Callout icon="info" tone="info">
        <span className="font-medium">Tamper-evident, not tamper-proof.</span> The audit log
        records only what Vault Sync observes; it cannot see files opened or changed outside
        the app. Someone who controls this machine and its vault keys can still alter local
        data. The hash chain makes those edits detectable.
      </Callout>

      {deadLetters.length > 0 && (
        <Card className="space-y-4 border-destructive/30 p-5 sm:p-6">
          <SectionHeading
            description="Operations that exhausted automatic retries. These remain in the local queue until investigated."
            icon="alert"
            title="Dead-letter queue"
          />
          <div className="space-y-2">
            {deadLetters.map((item) => (
              <div
                className="rounded-xl border border-destructive/25 bg-destructive/[0.06] p-3.5 text-sm"
                key={item.id}
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="font-mono text-xs font-semibold text-destructive">
                    {item.op}
                  </span>
                  <Badge tone="danger">{item.attempts} attempts</Badge>
                </div>
                <p className="mt-1.5 break-words text-xs text-foreground">
                  {item.last_error ?? "Unknown error"}
                </p>
                <p className="mt-1 break-all font-mono text-[10px] text-muted-foreground">
                  op_id {item.op_id}
                </p>
              </div>
            ))}
          </div>
        </Card>
      )}

      <div className="flex flex-col gap-3 sm:flex-row sm:items-end sm:justify-between">
        <SectionHeading
          description={`Showing the ${sortedEntries.length} most recent entries from the encrypted local log.`}
          title="Recorded events"
        />
        <div className="relative w-full sm:max-w-xs">
          <Icon
            className="pointer-events-none absolute left-3 top-1/2 -translate-y-1/2 text-muted-foreground"
            name="search"
            size={15}
          />
          <input
            aria-label="Search audit log"
            className="w-full rounded-xl border border-input bg-background/70 py-2 pl-9 pr-3.5 text-xs text-foreground placeholder:text-muted-foreground/70 transition focus:border-primary/60 focus:outline-none focus:ring-2 focus:ring-ring/70"
            onChange={(event) => setSearch(event.target.value)}
            placeholder="Search events, paths, actors…"
            type="search"
            value={search}
          />
        </div>
      </div>

      <Card className="overflow-hidden">
        {filteredEntries.length === 0 ? (
          <EmptyState
            description={
              sortedEntries.length === 0
                ? "Vault Sync has not recorded any observable events yet."
                : "No recorded events match this search. Try a broader term."
            }
            icon="activity"
            title={
              sortedEntries.length === 0 ? "No audit entries yet" : "No matching events"
            }
          />
        ) : (
          <div className="divide-y divide-border">
            {filteredEntries.map((entry) => {
              const tone = auditEventTone(entry.event);
              const ok = entry.result === "ok";
              return (
                <div
                  className="grid gap-2 px-4 py-3.5 transition hover:bg-muted/30 sm:px-5 md:grid-cols-[70px_minmax(0,1fr)_140px] md:gap-4"
                  key={entry.id}
                >
                  <span className="font-mono text-[11px] text-muted-foreground">
                    #{entry.id}
                  </span>
                  <div className="min-w-0">
                    <div className="flex flex-wrap items-center gap-2">
                      <span
                        className={cx("size-1.5 rounded-full", dotTones[tone])}
                        aria-hidden="true"
                      />
                      <p className="text-sm font-medium text-foreground">
                        {humanizeEvent(entry.event)}
                      </p>
                      <Badge tone={ok ? "primary" : "danger"}>{entry.result}</Badge>
                    </div>
                    {entry.object_ref && (
                      <p className="mt-1 break-all font-mono text-xs text-muted-foreground">
                        {entry.object_ref}
                      </p>
                    )}
                    {entry.details && (
                      <p className="mt-1 break-words text-xs text-muted-foreground">
                        {entry.details}
                      </p>
                    )}
                    <p className="mt-1.5 text-[11px] text-muted-foreground/80">
                      actor {entry.actor} · chain v{entry.chain_version}
                    </p>
                  </div>
                  <div className="text-[11px] leading-relaxed text-muted-foreground md:text-right">
                    <p>{formatUnix(entry.ts)}</p>
                    <p className="text-muted-foreground/75">{relativeTime(entry.ts)}</p>
                  </div>
                </div>
              );
            })}
          </div>
        )}
      </Card>
    </>
  );
}
