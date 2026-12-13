"use client";

import { Pause, Play } from "lucide-react";
import { createContext, type ReactNode, useContext, useEffect, useState } from "react";

import { useSeen, useStill } from "@/components/motion";
import { Button } from "@/components/ui/button";

const Stage = createContext<{ playing: boolean; toggle: () => void }>({ playing: true, toggle: () => {} });

/** Everything on the landing page that moves by itself stops and goes on together. */
export function StageProvider({ children }: { children: ReactNode }) {
  const [playing, setPlaying] = useState(true);
  return (
    <Stage value={{ playing, toggle: () => setPlaying(!playing) }}>
      <div data-paused={playing ? undefined : ""} className="overflow-x-clip text-[16px] leading-6">{children}</div>
    </Stage>
  );
}

export function useMoving(): boolean {
  const still = useStill();
  return useContext(Stage).playing && !still;
}

export function PauseButton() {
  const { playing, toggle } = useContext(Stage);
  if (useStill()) return null;
  return (
    <Button size="sm" variant="ghost" onClick={toggle} aria-label={playing ? "Pause animations" : "Play animations"}>
      {playing ? <Pause size={14} /> : <Play size={14} />}
    </Button>
  );
}

/** Goes from one to the next while on the screen, until the person chooses one. */
export function useSequence<T extends Element>(count: number, everyMs: number) {
  const { ref, here, seen } = useSeen<T>();
  const [index, setIndex] = useState(0);
  const [chosen, setChosen] = useState(false);
  const moving = useMoving() && here && !chosen;
  useEffect(() => {
    if (!moving) return;
    const timer = setTimeout(() => setIndex((index + 1) % count), everyMs);
    return () => clearTimeout(timer);
  }, [moving, index, count, everyMs]);
  const choose = (next: number) => {
    setChosen(true);
    setIndex(next);
  };
  return { ref, index, choose, moving, seen };
}
