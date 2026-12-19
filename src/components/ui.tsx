import {
  type ButtonHTMLAttributes,
  type FormEvent,
  type HTMLAttributes,
  type ReactNode,
  useEffect,
  useId,
} from "react";
import type { RestoreCredKind, RestoreMode } from "../types";
import { Icon, type IconName } from "./Icon";
import type { Tone } from "../lib/format";

export function cx(...values: Array<string | false | null | undefined>): string {
  return values.filter(Boolean).join(" ");
}

export const btn = {
  primary:
    "inline-flex items-center justify-center gap-2 rounded-xl border border-primary bg-primary px-4 py-2.5 text-sm font-semibold text-primary-foreground transition duration-150 hover:brightness-105 active:translate-y-px focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring focus-visible:ring-offset-2 focus-visible:ring-offset-background disabled:cursor-not-allowed disabled:opacity-45",
  secondary:
    "inline-flex items-center justify-center gap-2 rounded-xl border border-border-strong bg-card-raised px-4 py-2.5 text-sm font-medium text-foreground transition duration-150 hover:border-primary/45 hover:bg-muted focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring focus-visible:ring-offset-2 focus-visible:ring-offset-background disabled:cursor-not-allowed disabled:opacity-45",
  secondaryCompact:
    "inline-flex items-center justify-center gap-1.5 rounded-lg border border-border-strong bg-card-raised px-3 py-2 text-xs font-medium text-foreground transition duration-150 hover:border-primary/45 hover:bg-muted focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring disabled:cursor-not-allowed disabled:opacity-45",
  ghost:
    "inline-flex items-center justify-center gap-2 rounded-xl px-3 py-2 text-sm font-medium text-muted-foreground transition hover:bg-muted hover:text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring disabled:cursor-not-allowed disabled:opacity-45",
  danger:
    "inline-flex items-center justify-center gap-2 rounded-xl border border-destructive/35 bg-destructive/10 px-4 py-2.5 text-sm font-medium text-destructive transition hover:bg-destructive/15 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-destructive disabled:cursor-not-allowed disabled:opacity-45",
  icon: "inline-flex size-9 items-center justify-center rounded-xl border border-transparent text-muted-foreground transition hover:border-border hover:bg-muted hover:text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring disabled:cursor-not-allowed disabled:opacity-40",
  dangerIcon:
    "inline-flex size-9 items-center justify-center rounded-xl border border-transparent text-muted-foreground transition hover:border-destructive/30 hover:bg-destructive/10 hover:text-destructive focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-destructive disabled:cursor-not-allowed disabled:opacity-40",
} as const;

export const inputClass =
  "w-full rounded-xl border border-input bg-background/70 px-3.5 py-2.5 text-sm text-foreground placeholder:text-muted-foreground/70 transition focus:border-primary/60 focus:outline-none focus:ring-2 focus:ring-ring/70";

export const eyebrowClass =
  "text-[11px] font-semibold uppercase tracking-[0.2em] text-muted-foreground";

const badgeTones: Record<Tone, string> = {
  primary: "border-primary/25 bg-primary/10 text-primary",
  accent: "border-accent/25 bg-accent/10 text-accent",
  warning: "border-warning/30 bg-warning/10 text-warning",
  danger: "border-destructive/30 bg-destructive/10 text-destructive",
  neutral: "border-border bg-muted text-muted-foreground",
};

export function Badge({
  children,
  tone = "neutral",
  className,
}: {
  children: ReactNode;
  tone?: Tone;
  className?: string;
}) {
  return (
    <span
      className={cx(
        "inline-flex items-center gap-1.5 whitespace-nowrap rounded-full border px-2.5 py-1 text-[11px] font-semibold leading-none",
        badgeTones[tone],
        className
      )}
    >
      {children}
    </span>
  );
}

export function Card({
  children,
  className,
  ...rest
}: HTMLAttributes<HTMLElement> & { children: ReactNode }) {
  return (
    <section
      className={cx("rounded-2xl border border-border bg-card", className)}
      {...rest}
    >
      {children}
    </section>
  );
}

export function PageHeader({
  eyebrow,
  title,
  description,
  actions,
}: {
  eyebrow: string;
  title: string;
  description?: string;
  actions?: ReactNode;
}) {
  return (
    <header className="flex flex-col gap-5 pb-2 sm:flex-row sm:items-end sm:justify-between">
      <div className="min-w-0">
        <p className={cx(eyebrowClass, "flex items-center gap-2")}>
          <span className="h-px w-5 bg-primary" />
          {eyebrow}
        </p>
        <h1 className="mt-2 font-display text-4xl font-medium leading-[1.05] tracking-[-0.025em] text-foreground sm:text-[2.75rem]">
          {title}
        </h1>
        {description && (
          <p className="mt-2 max-w-2xl text-sm leading-relaxed text-muted-foreground">
            {description}
          </p>
        )}
      </div>
      {actions && <div className="flex shrink-0 flex-wrap items-center gap-2">{actions}</div>}
    </header>
  );
}

export function SectionHeading({
  title,
  description,
  icon,
  actions,
}: {
  title: string;
  description?: string;
  icon?: IconName;
  actions?: ReactNode;
}) {
  return (
    <div className="flex flex-wrap items-start justify-between gap-3">
      <div className="flex min-w-0 items-start gap-3">
        {icon && (
          <span className="mt-0.5 flex size-8 shrink-0 items-center justify-center rounded-lg border border-border bg-muted text-primary">
            <Icon name={icon} size={16} />
          </span>
        )}
        <div className="min-w-0">
          <h2 className="text-[15px] font-semibold tracking-[-0.01em] text-card-foreground">
            {title}
          </h2>
          {description && (
            <p className="mt-1 max-w-xl text-xs leading-relaxed text-muted-foreground">
              {description}
            </p>
          )}
        </div>
      </div>
      {actions && <div className="flex shrink-0 flex-wrap items-center gap-2">{actions}</div>}
    </div>
  );
}

const calloutTones: Record<"info" | "success" | "warning" | "danger" | "neutral", string> = {
  info: "border-accent/25 bg-accent/[0.07] text-foreground",
  success: "border-primary/25 bg-primary/[0.07] text-foreground",
  warning: "border-warning/30 bg-warning/[0.08] text-foreground",
  danger: "border-destructive/30 bg-destructive/[0.08] text-foreground",
  neutral: "border-border bg-muted/60 text-foreground",
};

const calloutIconTones: Record<keyof typeof calloutTones, string> = {
  info: "text-accent",
  success: "text-primary",
  warning: "text-warning",
  danger: "text-destructive",
  neutral: "text-muted-foreground",
};

export function Callout({
  tone = "neutral",
  icon = "info",
  children,
  className,
}: {
  tone?: keyof typeof calloutTones;
  icon?: IconName;
  children: ReactNode;
  className?: string;
}) {
  return (
    <div
      className={cx("flex gap-3 rounded-xl border p-3.5 text-sm", calloutTones[tone], className)}
    >
      <Icon
        className={cx("mt-0.5 shrink-0", calloutIconTones[tone])}
        name={icon}
        size={17}
      />
      <div className="min-w-0 flex-1 leading-relaxed">{children}</div>
    </div>
  );
}

export function IconButton({
  label,
  icon,
  danger = false,
  className,
  ...rest
}: ButtonHTMLAttributes<HTMLButtonElement> & {
  label: string;
  icon: IconName;
  danger?: boolean;
}) {
  return (
    <button
      aria-label={label}
      className={cx(danger ? btn.dangerIcon : btn.icon, className)}
      title={label}
      type="button"
      {...rest}
    >
      <Icon name={icon} size={17} />
    </button>
  );
}

export function Switch({
  checked,
  onChange,
  label,
  disabled = false,
}: {
  checked: boolean;
  onChange: (next: boolean) => void;
  label: string;
  disabled?: boolean;
}) {
  return (
    <button
      aria-checked={checked}
      aria-label={label}
      className={cx(
        "relative inline-flex h-6 w-11 shrink-0 items-center rounded-full border transition focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring focus-visible:ring-offset-2 focus-visible:ring-offset-card disabled:cursor-not-allowed disabled:opacity-50",
        checked
          ? "border-primary bg-primary"
          : "border-border-strong bg-muted"
      )}
      disabled={disabled}
      onClick={() => onChange(!checked)}
      role="switch"
      type="button"
    >
      <span
        className={cx(
          "inline-block size-4 rounded-full bg-primary-foreground shadow-sm transition-transform",
          checked ? "translate-x-[22px]" : "translate-x-[3px] bg-muted-foreground"
        )}
      />
    </button>
  );
}

export function Modal({
  open,
  onClose,
  eyebrow,
  title,
  children,
  footer,
  size = "md",
}: {
  open: boolean;
  onClose: () => void;
  eyebrow?: string;
  title: string;
  children: ReactNode;
  footer?: ReactNode;
  size?: "md" | "lg";
}) {
  useEffect(() => {
    if (!open) return;
    const handleKey = (event: KeyboardEvent) => {
      if (event.key === "Escape") onClose();
    };
    window.addEventListener("keydown", handleKey);
    return () => window.removeEventListener("keydown", handleKey);
  }, [open, onClose]);

  useEffect(() => {
    if (!open) return;
    const previousOverflow = document.body.style.overflow;
    document.body.style.overflow = "hidden";
    return () => {
      document.body.style.overflow = previousOverflow;
    };
  }, [open]);

  if (!open) return null;

  return (
    <div
      className="fixed inset-0 z-50 flex items-end justify-center overflow-y-auto bg-black/65 p-4 backdrop-blur-sm sm:items-center"
      onMouseDown={(event) => {
        if (event.target === event.currentTarget) onClose();
      }}
    >
      <div
        aria-label={title}
        aria-modal="true"
        className={cx(
          "animate-rise relative my-auto w-full rounded-2xl border border-border-strong bg-card shadow-[0_24px_80px_rgba(0,0,0,0.45)]",
          size === "lg" ? "max-w-2xl" : "max-w-lg"
        )}
        role="dialog"
      >
        <div className="flex items-start justify-between gap-4 border-b border-border px-5 py-4 sm:px-6">
          <div className="min-w-0">
            {eyebrow && <p className={eyebrowClass}>{eyebrow}</p>}
            <h2 className="mt-1 break-words font-display text-2xl leading-tight text-card-foreground">
              {title}
            </h2>
          </div>
          <IconButton autoFocus label="Close dialog" icon="x" onClick={onClose} />
        </div>
        <div className="max-h-[65vh] overflow-y-auto px-5 py-5 sm:px-6">{children}</div>
        {footer && (
          <div className="flex flex-wrap justify-end gap-2 border-t border-border px-5 py-4 sm:px-6">
            {footer}
          </div>
        )}
      </div>
    </div>
  );
}

export function EmptyState({
  icon,
  title,
  description,
  action,
}: {
  icon: IconName;
  title: string;
  description: string;
  action?: ReactNode;
}) {
  return (
    <div className="flex flex-col items-center justify-center px-6 py-14 text-center">
      <span className="flex size-14 items-center justify-center rounded-2xl border border-border bg-muted text-muted-foreground">
        <Icon name={icon} size={24} />
      </span>
      <h3 className="mt-4 font-display text-xl text-card-foreground">{title}</h3>
      <p className="mt-1.5 max-w-sm text-sm leading-relaxed text-muted-foreground">
        {description}
      </p>
      {action && <div className="mt-5">{action}</div>}
    </div>
  );
}

export function RestoreForm({
  credKind,
  onCredKind,
  credential,
  onCredential,
  mode,
  onMode,
  busy,
  onSubmit,
  submitLabel = "Restore vault",
}: {
  credKind: RestoreCredKind;
  onCredKind: (kind: RestoreCredKind) => void;
  credential: string;
  onCredential: (value: string) => void;
  mode: RestoreMode;
  onMode: (mode: RestoreMode) => void;
  busy: boolean;
  onSubmit: (event: FormEvent) => void;
  submitLabel?: string;
}) {
  const id = useId();
  return (
    <form className="space-y-3" onSubmit={onSubmit}>
      <div className="grid grid-cols-1 gap-3">
        <label className="min-w-0 space-y-1.5 text-sm" htmlFor={`${id}-cred-kind`}>
          <span className="block text-xs font-medium text-muted-foreground">Credential</span>
          <select
            className={cx(inputClass, "min-w-0")}
            id={`${id}-cred-kind`}
            onChange={(event) => onCredKind(event.target.value as RestoreCredKind)}
            value={credKind}
          >
            <option value="passphrase">Vault passphrase</option>
            <option value="recovery_key">Recovery key</option>
          </select>
        </label>
        <label className="min-w-0 space-y-1.5 text-sm" htmlFor={`${id}-mode`}>
          <span className="block text-xs font-medium text-muted-foreground">Restore mode</span>
          <select
            className={cx(inputClass, "min-w-0")}
            id={`${id}-mode`}
            onChange={(event) => onMode(event.target.value as RestoreMode)}
            value={mode}
          >
            <option value="download_all">Download everything</option>
            <option value="on_demand">On-demand index</option>
          </select>
        </label>
      </div>
      <label className="block space-y-1.5 text-sm" htmlFor={`${id}-credential`}>
        <span className="block text-xs font-medium text-muted-foreground">
          {credKind === "passphrase" ? "Vault passphrase" : "Recovery key"}
        </span>
        <input
          autoComplete="off"
          className={inputClass}
          id={`${id}-credential`}
          onChange={(event) => onCredential(event.target.value)}
          placeholder={credKind === "passphrase" ? "Enter vault passphrase" : "ABCD-EFGH-..."}
          required
          type={credKind === "passphrase" ? "password" : "text"}
          value={credential}
        />
      </label>
      <button className={btn.primary} disabled={busy} type="submit">
        <Icon name="restore" size={16} />
        {busy ? "Restoring…" : submitLabel}
      </button>
    </form>
  );
}
