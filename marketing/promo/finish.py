"""python finish.py youtube|linkedin|short: picture + sound -> ../video/, with captions as .srt, and chapters for YouTube."""
import json, subprocess, sys
cut = sys.argv[1]
L = json.load(open(f"build/{cut}/timeline.json"))
OUT = {"youtube": "gatehold-youtube-1080p", "linkedin": "gatehold-linkedin-square", "short": "gatehold-short-vertical"}[cut]
def ts(s):
    ms = int(round(s * 1000)); h, ms = divmod(ms, 3600000); m, ms = divmod(ms, 60000); sec, ms = divmod(ms, 1000)
    return f"{h:02}:{m:02}:{sec:02},{ms:03}"
cues = [c for s in L["scenes"] for c in s["captions"]]
srt = "\n".join(f"{i}\n{ts(c['t'])} --> {ts(c['end'])}\n{c['text']}\n" for i, c in enumerate(cues, 1))
import os; os.makedirs("../video", exist_ok=True); open(f"../video/{OUT}.srt", "w").write(srt)
args = ["ffmpeg", "-y", "-v", "error", "-i", f"build/{cut}/silent.mp4", "-i", f"build/{cut}/sound.wav"]
meta = []
if cut == "youtube":
    # YouTube wants each chapter to last 10 s or more.
    names = {"hook": "An agent, talked into a leak", "question": "Meet Gatehold, in one command", "floor": "Every agent at work, and an alarm",
             "explain": "Evidence and least privilege", "kill": "Kill switch and attack simulation", "report": "A report every day", "code": "Code Guard and project checks", "who": "Who it's for, and where it runs"}
    marks = [(0 if s["id"] == "hook" else s["t"], names[s["id"]]) for s in L["scenes"] if s["id"] in names]
    ff = ";FFMETADATA1\ntitle=Gatehold\n" + "".join(f"[CHAPTER]\nTIMEBASE=1/1000\nSTART={int(a*1000)}\nEND={int((marks[i+1][0] if i+1 < len(marks) else L['total'])*1000)}\ntitle={n}\n" for i, (a, n) in enumerate(marks))
    open(f"build/{cut}/chapters.txt", "w").write(ff)
    args += ["-i", f"build/{cut}/chapters.txt", "-map_metadata", "2", "-map_chapters", "2"]
    open("../video/youtube-chapters.txt", "w").write("\n".join(f"{int(a)//60}:{int(a)%60:02} {n}" for a, n in marks) + "\n")
args += ["-map", "0:v", "-map", "1:a", "-c:v", "copy", "-c:a", "aac", "-b:a", "256k", "-shortest", "-movflags", "+faststart", f"../video/{OUT}.mp4"]
subprocess.run(args, check=True); print("wrote", OUT)
