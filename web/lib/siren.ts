"use client";

import { useSyncExternalStore } from "react";

/**
 * The sounds, made here so that nothing has to be loaded. The alarm repeats within the audio
 * itself: a browser slows down the timers of a tab that nobody looks at, but not its sound.
 */
const RATE = 24_000;
const LOUD = 0.5;

/** [from second, for seconds, from hertz, to hertz] */
type Tone = [number, number, number, number];
const SOUNDS = {
  critical: { seconds: 2.4, tones: [[0, 0.5, 620, 1240], [0.55, 0.5, 620, 1240], [1.1, 0.5, 620, 1240]] },
  high: { seconds: 5, tones: [[0, 0.35, 880, 880], [0.4, 0.35, 660, 660], [0.8, 0.35, 880, 880], [1.2, 0.35, 660, 660]] },
  blocked: { seconds: 0.6, tones: [[0, 0.18, 740, 740], [0.22, 0.34, 494, 494]] },
} satisfies Record<string, { seconds: number; tones: Tone[] }>;
export type Sound = keyof typeof SOUNDS;

let context: AudioContext | null = null;
let ready = false;
let playing: { sound: Sound; source: AudioBufferSourceNode } | null = null;
const listeners = new Set<() => void>();

function render(audio: AudioContext, sound: Sound): AudioBuffer {
  const { seconds, tones } = SOUNDS[sound];
  const buffer = audio.createBuffer(1, seconds * RATE, RATE);
  const samples = buffer.getChannelData(0);
  for (const [start, length, from, to] of tones) {
    let phase = 0;
    for (let at = 0; at < length * RATE; at++) {
      const t = at / RATE;
      phase += (2 * Math.PI * (from + ((to - from) * t) / length)) / RATE;
      // Without fading in and out, it clicks.
      const fade = Math.min(t / 0.012, (length - t) / 0.03, 1);
      samples[Math.round(start * RATE) + at] = LOUD * fade * (0.75 * Math.sin(phase) + 0.25 * Math.sin(3 * phase));
    }
  }
  return buffer;
}

/** Makes sound possible, if the browser lets it: most want a click or a key on the page first. */
export function unlock(): void {
  if (ready) return;
  context ??= new AudioContext();
  const audio = context;
  void audio.resume().then(() => {
    if (ready) return;
    ready = true;
    rest();
    listeners.forEach((changed) => changed());
  });
}

/** Audio that runs, even silent, can keep the computer from sleeping. */
function rest(): void {
  if (!playing) void context?.suspend();
}

function start(sound: Sound, loop: boolean): void {
  if (!context || !ready) return;
  playing?.source.stop();
  const source = context.createBufferSource();
  source.buffer = render(context, sound);
  source.loop = loop;
  source.connect(context.destination);
  playing = { sound, source };
  source.onended = () => {
    if (playing?.source !== source) return;
    playing = null;
    rest();
  };
  void context.resume();
  source.start();
}

/** Goes on until it is stopped. */
export const ring = (sound: Sound) => start(sound, true);

/** Once. An alarm that is going on is not interrupted. */
export function play(sound: Sound): void {
  if (!playing?.source.loop) start(sound, false);
}

export function hush(): void {
  if (!playing?.source.loop) return;
  playing.source.stop();
  playing = null;
  rest();
}

/** Whether this page may make a sound yet. */
export function useAudible(): boolean {
  return useSyncExternalStore(
    (changed) => {
      listeners.add(changed);
      return () => listeners.delete(changed);
    },
    () => ready,
    () => false,
  );
}
