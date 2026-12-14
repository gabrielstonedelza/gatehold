import type { ReactNode } from "react";

/** Made anew for every page, which plays the animation. */
export default function Template({ children }: { children: ReactNode }) {
  return <div className="rise">{children}</div>;
}
