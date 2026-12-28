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
      <path
        d="M32 19L42 43H36.6L34.6 37.8H29.4L27.4 43H22L32 19ZM32 26.8L30.4 33.2H33.6L32 26.8Z"
        fill="#00FF66"
      />
      <circle cx="32" cy="14" r="1.8" fill="#6BFFA8" />
    </svg>
  );
}
