# Marketing pack

| For | Video | Image | Copy |
|---|---|---|---|
| YouTube | `video/gatehold-youtube-1080p.mp4` (1:46, 1920×1080, chapters, `.srt`) | `images/youtube-thumbnail.png` | `copy/youtube.md` |
| LinkedIn | `video/gatehold-linkedin-square.mp4` (1:17, 1080×1080, captions burned in) | `images/linkedin-1200x1200.png` | `copy/linkedin.md` |
| Shorts, TikTok, Reels | `video/gatehold-short-vertical.mp4` (0:36, 1080×1920, captions burned in) | `images/instagram-1080x1350.png` | `copy/social.md` |
| X, Bluesky, Facebook | the square video | `images/x-1600x900.png` | `copy/social.md` |

Every `[ADD YOUR LINK HERE]` waits for the address you want people to go to.

The footage is the real console, recorded from a test server with made-up agents and data. The voice
is macOS's "Zoe (Premium)"; the music and sounds are computed in `promo/sound.py`, so nothing needs a licence.

## Make it again

From `promo/`, with a test server on port 7670 (see `walkthrough/`):

```
node record.mjs                     # console footage, into build/clips
node record-code.mjs                # the Code Guard clip, on a server of its own (7692, 7693)
node voice.mjs                      # narration
for c in y l s; do node timeline.mjs $c; done
node render.mjs youtube film        # and linkedin, short
uv run --no-project --with numpy python3 sound.py youtube
python3 finish.py youtube           # into ../video
node thumbs.mjs                     # into ../images
```

Words and timing are in `script.mjs`, the look in `film.js`. `./sheet.sh youtube 10 40` shows stills.
