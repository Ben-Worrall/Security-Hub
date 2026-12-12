// Small inline icons (no icon library, to keep the app light).
const base = {
  width: 16,
  height: 16,
  viewBox: "0 0 24 24",
  fill: "none",
  stroke: "currentColor",
  strokeWidth: 2,
  strokeLinecap: "round" as const,
  strokeLinejoin: "round" as const,
  "aria-hidden": true,
};

export const RadarIcon = () => (
  <svg {...base}>
    <circle cx="12" cy="12" r="9" />
    <circle cx="12" cy="12" r="4" />
    <path d="M12 12 19 5" />
  </svg>
);

export const HistoryIcon = () => (
  <svg {...base}>
    <path d="M3 12a9 9 0 1 0 3-6.7L3 8" />
    <path d="M3 3v5h5M12 7v5l3 2" />
  </svg>
);

export const InfoIcon = () => (
  <svg {...base}>
    <circle cx="12" cy="12" r="9" />
    <path d="M12 11v5M12 8h.01" />
  </svg>
);

export const ShieldIcon = () => (
  <svg {...base} width={20} height={20}>
    <path d="M12 3 20 6v6c0 5-3.5 8.5-8 10-4.5-1.5-8-5-8-10V6z" />
    <path d="m9.5 10.5 2 1.5-2 1.5M13 14h2" />
  </svg>
);

export const BugIcon = () => (
  <svg {...base}>
    <rect x="7" y="8" width="10" height="12" rx="5" />
    <path d="M12 12v8M7 13H3M21 13h-4M7 17l-3 2M17 17l3 2M9 8l-2-3M15 8l2-3" />
  </svg>
);

export const WaveIcon = () => (
  <svg {...base}>
    <path d="M3 12h3l3-7 4 14 3-7h5" />
  </svg>
);

export const AlertIcon = () => (
  <svg {...base}>
    <path d="M12 3 2 20h20z" />
    <path d="M12 10v4M12 17h.01" />
  </svg>
);

export const MailIcon = () => (
  <svg {...base}>
    <rect x="3" y="5" width="18" height="14" rx="2" />
    <path d="m3 7 9 6 9-6" />
  </svg>
);
