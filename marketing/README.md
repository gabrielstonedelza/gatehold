# Marketing pack

| For | Video | Image | Copy |
|---|---|---|---|
| YouTube | `video/gatehold-youtube-1080p.mp4` (2:29, 1920×1080, chapters, `.srt`) | `images/youtube-thumbnail.png` | `copy/youtube.md` |
| LinkedIn | `video/gatehold-linkedin-square.mp4` (1:55, 1080×1080, captions burned in) | `images/linkedin-1200x1200.png` | `copy/linkedin.md` |
| Shorts, TikTok, Reels | `video/gatehold-short-vertical.mp4` (0:55, 1080×1920, captions burned in) | `images/instagram-1080x1350.png` | `copy/social.md` |
| X, Bluesky, Facebook | the square video | `images/x-1600x900.png` | `copy/social.md` |

Every `[ADD YOUR LINK HERE]` waits for the address you want people to go to.

The footage is the real console, recorded from a test server with made-up agents and data. One thing is only
played: in the YouTube video, the server says that it cannot save, but its disk was not full. The voice
is macOS's "Zoe (Premium)"; the music and sounds are computed in `promo/sound.py`, so nothing needs a licence.

## Make it again

From `promo/`, after `npm run build` in `web/`:

```
node record.mjs                     # console footage, into build/clips, from a server of its own (7692, 7693)
node voice.mjs                      # narration
for c in y l s; do node timeline.mjs $c; done
node render.mjs youtube film        # and linkedin, short
uv run --no-project --with numpy python3 sound.py youtube
python3 finish.py youtube           # into ../video
node thumbs.mjs                     # into ../images
```

Words and timing are in `script.mjs`, the look in `film.js`. `./sheet.sh youtube 10 40` shows stills.
