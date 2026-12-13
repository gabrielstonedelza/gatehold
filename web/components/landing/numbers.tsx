"use client";

import { CountUp, useSeen } from "@/components/motion";

const FACTS = [
  [2, "words to put a server behind it"],
  [8, "classes of threats that it reports"],
  [30, "days of activity kept, unless you change it"],
  [0, "bytes of telemetry"],
] as const;

export function Numbers() {
  const { ref, seen } = useSeen<HTMLDListElement>();
  return (
    <dl ref={ref} className="grid grid-cols-2 gap-8 lg:grid-cols-4">
      {FACTS.map(([value, about]) => (
        <div key={about} className="flex flex-col-reverse justify-end gap-1 border-l-2 border-accent pl-5">
          <dt className="text-sm">{about}</dt>
          <dd className="text-[44px] leading-none font-semibold text-primary">{seen ? <CountUp value={value} /> : <span>{value}</span>}</dd>
        </div>
      ))}
    </dl>
  );
}
