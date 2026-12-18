import type { ReactNode, SVGProps } from "react";

export type IconName =
  | "activity"
  | "alert"
  | "arrowRight"
  | "check"
  | "checkCircle"
  | "chevronDown"
  | "chevronRight"
  | "clock"
  | "cloud"
  | "cloudOff"
  | "download"
  | "export"
  | "file"
  | "files"
  | "folder"
  | "grid"
  | "history"
  | "info"
  | "key"
  | "lock"
  | "monitor"
  | "plus"
  | "refresh"
  | "restore"
  | "search"
  | "settings"
  | "shield"
  | "shieldOff"
  | "spark"
  | "trash"
  | "unlock"
  | "x";

const paths: Record<IconName, ReactNode> = {
  activity: (
    <>
      <path d="M3 12h4l2.5-7 5 14 2.5-7h4" />
    </>
  ),
  alert: (
    <>
      <path d="M12 3.5 21 19H3L12 3.5Z" />
      <path d="M12 9v4.5" />
      <path d="M12 16.8h.01" />
    </>
  ),
  arrowRight: (
    <>
      <path d="M4 12h16" />
      <path d="m14 6 6 6-6 6" />
    </>
  ),
  check: <path d="m5 12.5 4.5 4.5L19 7" />,
  checkCircle: (
    <>
      <circle cx="12" cy="12" r="9" />
      <path d="m8 12.5 2.7 2.7L16 9.5" />
    </>
  ),
  chevronDown: <path d="m6 9 6 6 6-6" />,
  chevronRight: <path d="m9 6 6 6-6 6" />,
  clock: (
    <>
      <circle cx="12" cy="12" r="9" />
      <path d="M12 7v5l3.2 2" />
    </>
  ),
  cloud: (
    <>
      <path d="M7.5 18.5h9.2a4.3 4.3 0 0 0 .6-8.6A6 6 0 0 0 5.8 11a3.8 3.8 0 0 0 1.7 7.5Z" />
    </>
  ),
  cloudOff: (
    <>
      <path d="M7.5 18.5h9.2a4.3 4.3 0 0 0 .6-8.6A6 6 0 0 0 5.8 11a3.8 3.8 0 0 0 1.7 7.5Z" />
      <path d="m4 4 16 16" />
    </>
  ),
  download: (
    <>
      <path d="M12 4v11" />
      <path d="m7.5 11 4.5 4.5 4.5-4.5" />
      <path d="M5 20h14" />
    </>
  ),
  export: (
    <>
      <path d="M12 15V4" />
      <path d="m8 8 4-4 4 4" />
      <path d="M5 14v5h14v-5" />
    </>
  ),
  file: (
    <>
      <path d="M7 3.5h6.5L18 8v12.5H7a1 1 0 0 1-1-1v-15a1 1 0 0 1 1-1Z" />
      <path d="M13.5 3.5V8H18" />
    </>
  ),
  files: (
    <>
      <path d="M8 7.5h9.5a1 1 0 0 1 1 1V20H8a1 1 0 0 1-1-1V8.5a1 1 0 0 1 1-1Z" />
      <path d="M5.5 16.5V5a1 1 0 0 1 1-1H15" />
    </>
  ),
  folder: (
    <>
      <path d="M3.5 7.5a1.5 1.5 0 0 1 1.5-1.5h4l2 2h8a1.5 1.5 0 0 1 1.5 1.5v8a1.5 1.5 0 0 1-1.5 1.5H5a1.5 1.5 0 0 1-1.5-1.5v-10Z" />
    </>
  ),
  grid: (
    <>
      <rect x="4" y="4" width="6" height="6" rx="1.5" />
      <rect x="14" y="4" width="6" height="6" rx="1.5" />
      <rect x="4" y="14" width="6" height="6" rx="1.5" />
      <rect x="14" y="14" width="6" height="6" rx="1.5" />
    </>
  ),
  history: (
    <>
      <path d="M4 12a8 8 0 1 0 2.5-5.8L4 8.5" />
      <path d="M4 4.5v4h4" />
      <path d="M12 8v4.5l3 1.8" />
    </>
  ),
  info: (
    <>
      <circle cx="12" cy="12" r="9" />
      <path d="M12 11v5" />
      <path d="M12 7.8h.01" />
    </>
  ),
  key: (
    <>
      <circle cx="8" cy="15.5" r="3.5" />
      <path d="m10.5 13 8-8" />
      <path d="m15 8.5 2.5 2.5" />
      <path d="m17 6.5 2 2" />
    </>
  ),
  lock: (
    <>
      <rect x="5" y="10.5" width="14" height="10" rx="2" />
      <path d="M8.5 10.5V8a3.5 3.5 0 0 1 7 0v2.5" />
      <path d="M12 14.5v2.5" />
    </>
  ),
  monitor: (
    <>
      <rect x="3.5" y="4.5" width="17" height="11.5" rx="2" />
      <path d="M9 20h6" />
      <path d="M12 16v4" />
    </>
  ),
  plus: (
    <>
      <path d="M12 5v14" />
      <path d="M5 12h14" />
    </>
  ),
  refresh: (
    <>
      <path d="M20 7v5h-5" />
      <path d="M19 12a7 7 0 1 0-2.1 5" />
    </>
  ),
  restore: (
    <>
      <path d="M4 12a8 8 0 1 0 2.5-5.8L4 8.5" />
      <path d="M4 4.5v4h4" />
    </>
  ),
  search: (
    <>
      <circle cx="10.8" cy="10.8" r="6.3" />
      <path d="m15.5 15.5 4.5 4.5" />
    </>
  ),
  settings: (
    <>
      <path d="M4 7h10" />
      <path d="M18 7h2" />
      <circle cx="16" cy="7" r="2" />
      <path d="M4 17h2" />
      <path d="M10 17h10" />
      <circle cx="8" cy="17" r="2" />
    </>
  ),
  shield: (
    <>
      <path d="M12 3.5 19 6v5.3c0 4.2-2.7 7.4-7 9.2-4.3-1.8-7-5-7-9.2V6l7-2.5Z" />
      <path d="m9 12 2.2 2.2 4-4" />
    </>
  ),
  shieldOff: (
    <>
      <path d="M12 3.5 19 6v5.3c0 4.2-2.7 7.4-7 9.2-4.3-1.8-7-5-7-9.2V6l7-2.5Z" />
      <path d="m9.5 9.5 5 5" />
      <path d="m14.5 9.5-5 5" />
    </>
  ),
  spark: (
    <>
      <path d="M12 3.5c.7 4.7 3.3 7.3 8 8-4.7.7-7.3 3.3-8 8-.7-4.7-3.3-7.3-8-8 4.7-.7 7.3-3.3 8-8Z" />
    </>
  ),
  trash: (
    <>
      <path d="M4.5 7h15" />
      <path d="M9 7V4.5h6V7" />
      <path d="m6.5 7 .8 12.5h9.4L17.5 7" />
      <path d="M10 10.5v5.5" />
      <path d="M14 10.5v5.5" />
    </>
  ),
  unlock: (
    <>
      <rect x="5" y="10.5" width="14" height="10" rx="2" />
      <path d="M8.5 10.5V8a3.5 3.5 0 0 1 6.7-1.4" />
      <path d="M12 14.5v2.5" />
    </>
  ),
  x: (
    <>
      <path d="m6 6 12 12" />
      <path d="m18 6-12 12" />
    </>
  ),
};

type IconProps = Omit<SVGProps<SVGSVGElement>, "name"> & {
  name: IconName;
  size?: number;
};

export function Icon({ name, size = 18, className, ...rest }: IconProps) {
  return (
    <svg
      aria-hidden="true"
      className={className}
      fill="none"
      height={size}
      stroke="currentColor"
      strokeLinecap="round"
      strokeLinejoin="round"
      strokeWidth={1.75}
      viewBox="0 0 24 24"
      width={size}
      {...rest}
    >
      {paths[name]}
    </svg>
  );
}

export function BrandMark({ className }: { className?: string }) {
  return (
    <span
      aria-hidden="true"
      className={`relative inline-flex size-9 shrink-0 items-center justify-center overflow-hidden rounded-[11px] bg-primary text-primary-foreground ${className ?? ""}`}
    >
      <svg fill="none" height="22" viewBox="0 0 22 22" width="22">
        <path
          d="M4 6.5 11 3l7 3.5v9L11 19l-7-3.5v-9Z"
          stroke="currentColor"
          strokeLinejoin="round"
          strokeWidth="1.7"
        />
        <circle cx="11" cy="11" r="2.3" stroke="currentColor" strokeWidth="1.7" />
        <path d="M11 13.3V16" stroke="currentColor" strokeLinecap="round" strokeWidth="1.7" />
      </svg>
      <span className="pointer-events-none absolute -right-2 -top-2 size-4 rounded-full bg-background/25" />
    </span>
  );
}
