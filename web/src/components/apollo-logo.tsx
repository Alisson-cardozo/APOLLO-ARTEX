import { cn } from "@/lib/utils";

export function ApolloLogo({ className }: { readonly className?: string }) {
  return (
    <svg
      xmlns="http://www.w3.org/2000/svg"
      viewBox="0 0 64 64"
      fill="none"
      aria-hidden="true"
      className={cn("shrink-0", className)}
    >
      <defs>
        <linearGradient id="apollo-shield-grad" x1="8" y1="6" x2="56" y2="58" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="#00FF66" />
          <stop offset="55%" stopColor="#10B981" />
          <stop offset="100%" stopColor="#059669" />
        </linearGradient>
      </defs>
      <rect
        x="2"
        y="2"
        width="60"
        height="60"
        rx="14"
        fill="#040B07"
        stroke="#00FF66"
        strokeOpacity="0.45"
        strokeWidth="1.6"
      />
      <path
        d="M32 10L51 19V34.5C51 45.2 42.9 52.6 32 56C21.1 52.6 13 45.2 13 34.5V19L32 10Z"
        fill="#071910"
        stroke="url(#apollo-shield-grad)"
        strokeWidth="2.3"
      />
      {/* Olho de Zeus */}
      <path
        d="M18 32C21.5 25.5 26.5 22.5 32 22.5C37.5 22.5 42.5 25.5 46 32C42.5 38.5 37.5 41.5 32 41.5C26.5 41.5 21.5 38.5 18 32Z"
        fill="#03120A"
        stroke="#00FF66"
        strokeWidth="2.1"
        strokeLinejoin="round"
      />
      <circle cx="32" cy="32" r="5.6" fill="#0B2E1B" stroke="#00FF66" strokeWidth="1.8" />
      <path d="M33.2 27.6L29.6 32.3H32.1L30.8 36.4L34.4 31.7H31.9L33.2 27.6Z" fill="#6BFFA8" />
      <circle cx="32" cy="14" r="1.7" fill="#6BFFA8" />
    </svg>
  );
}
