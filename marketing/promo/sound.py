"""The sound of a cut: narration over music made here. python sound.py youtube|linkedin|short -> build/<cut>/sound.wav

Tense until Gatehold is named, then a riser, a hit, and a steady beat under the rest. The music steps
back while someone speaks. Nothing is sampled: every sound is computed, so there is nobody to credit.
"""

import json
import sys
import wave

import numpy as np

CUT = sys.argv[1]
R = 48000
L = json.load(open(f"build/{CUT}/timeline.json"))
TOTAL = L["total"]
n = int(TOTAL * R)
t = np.arange(n) / R
rng = np.random.default_rng(11)
S = {s["id"]: s for s in L["scenes"]}
reveal = S["reveal"]["t"]
end = S["end"]["t"]
BPM = 112
beat = 60 / BPM


def note(midi):
    return 440 * 2 ** ((midi - 69) / 12)


def lowpass(x, a):
    """One pole: a near 1 is darker."""
    y = np.empty_like(x)
    acc = 0.0
    for i in range(len(x)):
        acc = a * acc + (1 - a) * x[i]
        y[i] = acc
    return y


def place(buf, at, sound, gain=1.0):
    a = int(at * R)
    if a >= n or a + len(sound) <= 0:
        return
    b = min(n, a + len(sound))
    s = max(0, -a)
    buf[max(0, a) : b] += sound[s : b - a] * gain


# --- Voice
voice = np.zeros(n)
for s in L["scenes"]:
    with wave.open(f"build/voice/{s['id']}.wav") as w:
        x = np.frombuffer(w.readframes(w.getnframes()), np.int16) / 32768
        r = w.getframerate()
    x = np.interp(np.arange(int(len(x) * R / r)) / R, np.arange(len(x)) / r, x)
    place(voice, s["voice"], x)
voice *= 0.9 / np.abs(voice).max()

music = np.zeros((n, 2))

# --- Before the name: a low drone, a heartbeat, and a tick.
pre = t < reveal
drone = (np.sin(2 * np.pi * note(33) * t) + 0.5 * np.sin(2 * np.pi * note(40) * t + 1) + 0.3 * np.sin(2 * np.pi * note(45) * t * 1.002)) * 0.06
drone *= np.clip(t / 2, 0, 1) * np.clip((reveal - t) / 0.4, 0, 1)
music += drone[:, None]
k = np.arange(int(0.25 * R)) / R
heart = np.sin(2 * np.pi * (55 - 30 * k) * k) * np.exp(-k * 18)
for i in range(int(reveal / (beat * 2)) + 1):
    at = 0.6 + i * beat * 2
    if at < reveal - 1.6:
        place(music[:, 0], at, heart, 0.5)
        place(music[:, 1], at, heart, 0.5)
        place(music[:, 0], at + 0.22, heart, 0.3)
        place(music[:, 1], at + 0.22, heart, 0.3)
tick = rng.standard_normal(int(0.03 * R)) * np.exp(-np.arange(int(0.03 * R)) / R * 160)
for i in range(int(reveal / (beat / 2))):
    at = 0.6 + i * beat / 2
    if at < reveal - 1.6:
        place(music[:, i % 2], at, tick, 0.05)

# The moment the data is sent: a low boom.
if "hook" in S:
    h = S["hook"]
    hit_at = h["voice"] + 5.1
    m = np.arange(int(1.6 * R)) / R
    boom = (np.sin(2 * np.pi * (70 * np.exp(-m * 3) + 30) * m) * np.exp(-m * 2.5)) * 0.9 + rng.standard_normal(len(m)) * np.exp(-m * 9) * 0.25
    place(music[:, 0], hit_at, boom, 0.7)
    place(music[:, 1], hit_at, boom, 0.7)

# A riser into the name, and a hit on it.
m = np.arange(int(2.2 * R)) / R
noise = rng.standard_normal(len(m))
riser = np.zeros(len(m))
for a in (0.995, 0.98, 0.93):
    riser += lowpass(noise, a) * (m / m[-1])
riser = riser / np.abs(riser).max() * (m / m[-1]) ** 2.5
place(music[:, 0], reveal - 2.2, riser, 0.28)
place(music[:, 1], reveal - 2.2, riser[::-1][::-1], 0.28)
m = np.arange(int(3 * R)) / R
impact = np.sin(2 * np.pi * (90 * np.exp(-m * 4) + 38) * m) * np.exp(-m * 1.6) + lowpass(rng.standard_normal(len(m)), 0.9) * np.exp(-m * 3) * 1.2
for ch in (0, 1):
    place(music[:, ch], reveal + 0.05, impact, 0.55)

# --- After the name: a beat, a bass, an arpeggio and pads, on A minor, F, C and G.
CHORDS = [[57, 60, 64], [53, 57, 60], [48, 52, 55], [55, 59, 62]]
BASS = [45, 41, 36, 43]
start = reveal + 0.05
stop = TOTAL - 1.2
bar = beat * 4
kick_m = np.arange(int(0.35 * R)) / R
kick = np.sin(2 * np.pi * (48 + 110 * np.exp(-kick_m * 26)) * kick_m) * np.exp(-kick_m * 9)
hat_m = np.arange(int(0.06 * R)) / R
hat = np.diff(rng.standard_normal(len(hat_m) + 1)) * np.exp(-hat_m * 70)
clap_m = np.arange(int(0.2 * R)) / R
clap = lowpass(rng.standard_normal(len(clap_m)), 0.4) * np.exp(-clap_m * 22)
i = 0
while start + i * beat < stop:
    at = start + i * beat
    bar_i = int(i // 4)
    chord = CHORDS[bar_i % 4]
    # Quieter while the films shows the console, louder on the cards.
    soft = 0.65
    place(music[:, 0], at, kick, 0.55 * soft)
    place(music[:, 1], at, kick, 0.55 * soft)
    place(music[:, 0], at + beat / 2, hat, 0.08)
    place(music[:, 1], at + beat / 2 + 0.004, hat, 0.08)
    if i % 2 == 1:
        place(music[:, 0], at, clap, 0.12)
        place(music[:, 1], at + 0.006, clap, 0.12)
    # Bass on the off-beats.
    bm = np.arange(int(beat / 2 * R)) / R
    f = note(BASS[bar_i % 4])
    bass = (np.sin(2 * np.pi * f * bm) + 0.35 * np.sign(np.sin(2 * np.pi * f * bm))) * np.minimum(1, bm * 200) * np.exp(-bm * 5)
    place(music[:, 0], at + beat / 2, bass, 0.16)
    place(music[:, 1], at + beat / 2, bass, 0.16)
    # Arpeggio, in sixteenths.
    for j in range(4):
        pm = np.arange(int(beat / 4 * 1.6 * R)) / R
        p = note(chord[(i * 4 + j) % 3] + 12 + (12 if j == 3 else 0))
        pluck = (np.sin(2 * np.pi * p * pm) + 0.3 * np.sin(4 * np.pi * p * pm)) * np.exp(-pm * 16)
        place(music[:, j % 2], at + j * beat / 4, pluck, 0.045)
    i += 1
# Pads, one chord a bar.
b = 0
while start + b * bar < stop:
    a = int((start + b * bar) * R)
    z = min(n, int((start + (b + 1) * bar + 0.6) * R))
    u = t[a:z] - t[a]
    env = np.clip(u / 0.5, 0, 1) * np.clip((bar + 0.6 - u) / 0.8, 0, 1)
    for k2, m2 in enumerate(CHORDS[b % 4]):
        for ch, d in enumerate((-0.6, 0.6)):
            music[a:z, ch] += env * np.sin(2 * np.pi * (note(m2) + d) * u + k2) * 0.022
    b += 1

# A swoosh at each cut, a chime when an alert comes, and a last hit.
m = np.arange(int(0.7 * R)) / R
whoosh = lowpass(rng.standard_normal(len(m)), 0.97) * np.sin(np.pi * m / m[-1]) ** 2
whoosh /= np.abs(whoosh).max()
for s in L["scenes"][1:]:
    if s["id"] != "reveal":
        place(music[:, 0], s["t"] - 0.35, whoosh, 0.09)
        place(music[:, 1], s["t"] - 0.3, whoosh, 0.09)
# The console's own alarm, with the tones of web/lib/siren.ts. Loud before the voice, then behind it.
siren = np.zeros(n)
for s in L["scenes"]:
    if "siren" not in s:
        continue
    at = s["siren"]
    while at < s["end"] - 0.2:
        for off in (0, 0.55, 1.1):
            u = np.arange(int(0.5 * R)) / R
            ph = 2 * np.pi * np.cumsum(620 + 620 * u / 0.5) / R
            fade = np.minimum(1, np.minimum(u / 0.012, (0.5 - u) / 0.03))
            sweep = fade * (0.75 * np.sin(ph) + 0.25 * np.sin(3 * ph))
            if at + off < s["end"] - 0.3:
                place(siren, at + off, sweep, 0.34 if at + off + 0.4 < s["voice"] else 0.07)
        at += 2.4
m = np.arange(int(4 * R)) / R
final = np.sin(2 * np.pi * (80 * np.exp(-m * 3) + 36) * m) * np.exp(-m * 1.2) + lowpass(rng.standard_normal(len(m)), 0.95) * np.exp(-m * 1.5) * 0.8
for ch in (0, 1):
    place(music[:, ch], end + 0.05, final, 0.4)

# Step back while someone speaks.
loud = np.convolve(np.abs(voice)[::240], np.ones(40) / 40, "same")
loud = np.interp(t, np.arange(len(loud)) * 240 / R, loud)
music *= (1 - 0.55 * np.clip(loud * 10, 0, 1))[:, None]
music *= 0.55 / max(1e-9, np.abs(music).max())

mix = voice[:, None] * 0.95 + music + siren[:, None]
mix *= np.minimum(1, np.minimum(t / 0.5, (TOTAL - t) / 1.2))[:, None]
mix = np.tanh(mix * 1.1) / np.tanh(1.1)
assert np.abs(mix).max() <= 1
with wave.open(f"build/{CUT}/sound.wav", "wb") as w:
    w.setnchannels(2)
    w.setsampwidth(2)
    w.setframerate(R)
    w.writeframes((mix * 32767).astype(np.int16).tobytes())
print(CUT, "sound", round(TOTAL, 1), "s")
