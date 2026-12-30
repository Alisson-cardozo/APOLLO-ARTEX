import { cn } from "@/lib/utils";

export function ApolloLogo({ className }: { readonly className?: string }) {
  return (
    <img
      src="/logo.png"
      alt="Olho de Zeus"
      className={cn(
        "shrink-0 rounded-lg border border-primary/40 object-cover shadow-[0_0_12px_rgba(0,255,102,0.22)]",
        className,
      )}
    />
  );
}
