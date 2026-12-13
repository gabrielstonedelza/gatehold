/** ``alive`` makes the dot look from side to side. */
export function Logo({ size = 24, alive }: { size?: number; alive?: boolean }) {
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 24 24"
      fill="none"
      strokeWidth="2.5"
      strokeLinecap="square"
      className="shrink-0 stroke-accent"
      aria-hidden
    >
      <path d="M3 4.5h18M6 4.5V21M18 4.5V21" />
      <circle cx="12" cy="13" r="2.25" className={alive ? "watch fill-accent stroke-none" : "fill-accent stroke-none"} />
    </svg>
  );
}
