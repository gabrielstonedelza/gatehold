# Deploying Gatehold 0.4.0

From your last test to the moment anyone can install Gatehold with one command. **You** marks what only you
can do. **Claude** marks what you can ask for in the chat.

"Deploying" here means publishing. Gatehold runs on each user's own computer, so there is no server of yours
that has to stay up. To run one for your own team as well, see step 11.

## 1. Final test (you)

In the trial copy at http://localhost:7491:

- [ ] Log in with your passkey.
- [ ] Overview: the state at the top makes sense, and the bell next to Reports shows a number.
- [ ] Reports: open the newest daily report. The bell goes to 0.
- [ ] Agent floor: your agents are at their desks.
- [ ] Use an agent, and see its calls under Live activity.
- [ ] Let a rule block something. The alarm sounds, and you land on the Overview.
- [ ] Code, Project checks: check a folder with `gatehold scan`, and open the result.
- [ ] Watch the videos in `marketing/video/` from start to end, with sound.

Do not go on until you are happy with all of it.

## 2. Commit everything (Claude)

Say: **"Commit everything."** All work since the last commit is only on your Mac until then.

## 3. Set the version to 0.4.0 (Claude)

Say: **"Prepare version 0.4.0."** That covers:

- the version in `backend/pyproject.toml` and `web/package.json`, with their lock files. The release stops if it
  differs from the tag;
- the title and date of 0.4.0 in `docs/changelog.md`;
- your GitHub name in place of `OWNER` in `README.md` and the guides, or the install command that people copy
  does not work;
- the speed tests once more, on a quiet Mac.

## 4. Push, and merge into main (Claude, after your yes)

Say: **"Push and open the pull request."** The branch is `release-0.4.0`. It also has everything of pull request 14, which
is closed without merging, because its commits hold old videos. Do not push `code-guard` or `code-guard-backup`: they do too.

Wait until all checks are green, then say: **"Merge it."** Leave the pull requests of Dependabot for later.

## 5. Make the repository public (you)

> **This cannot really be undone.** Everybody can then read all code, every old version of it, all pull requests, the
> specification files and the `marketing` folder. Copies stay around even if you make it private again.

This comes before the release: GitHub signs packages only for public repositories on a personal plan.

1. Open https://github.com/gabrielstonedelza/gatehold/settings
2. At the bottom, under **Danger Zone**, choose **Change visibility**, then **Make public**.
3. Open **Settings**, **Advanced Security**, and turn on **Private vulnerability reporting**, so that people can report a
   weakness without telling everyone.

## 6. Build the release (Claude, after your yes)

Say: **"Tag v0.4.0."** Or do it yourself, with `main` up to date:

```bash
git switch main && git pull
```

```bash
git tag -a v0.4.0 -m "Gatehold 0.4.0" && git push origin v0.4.0
```

GitHub then tests everything again, also the speed, builds and signs the images for Intel and ARM computers, and prepares a **draft**
release. Follow it at https://github.com/gabrielstonedelza/gatehold/actions. Nobody can install it yet.

## 7. Make the two images public (you)

New images start private, and the installer fails until this is done.

1. Open https://github.com/gabrielstonedelza?tab=packages
2. Open **gatehold**, then **Package settings**, **Change visibility**, **Public**.
3. Do the same for **gatehold-web**.

This cannot be undone either: a public image stays public, or has to be deleted.

## 8. Try the real installer before anyone else (you)

1. Open https://github.com/gabrielstonedelza/gatehold/releases and edit the draft.
2. Tick **Set as a pre-release**, and publish it. The install command in the README does not use it yet.
3. Install it next to what you have, on other ports:

```bash
curl -fsSL https://github.com/gabrielstonedelza/gatehold/releases/download/v0.4.0/install.sh | GATEHOLD_HOME=~/gatehold-final GATEHOLD_PROJECT=gatehold-final GATEHOLD_PORT=7480 GATEHOLD_CONSOLE_PORT=7481 GATEHOLD_NO_CLI=1 sh
```

4. The setup page opens. Create an account, and look around.
5. Best of all, also try it on a computer that never had Gatehold, without the settings before `sh`.

To remove this try-out again, with its data:

```bash
docker compose -p gatehold-final down --volumes && rm -r ~/gatehold-final
```

## 9. Go live (you)

Edit the release again: untick **Set as a pre-release**, tick **Set as the latest release**, and save. From now on this works
for everyone:

```bash
curl -fsSL https://github.com/gabrielstonedelza/gatehold/releases/latest/download/install.sh | sh
```

Run it on your own Mac too. It updates your Gatehold in `~/gatehold` and keeps its data. **Back up first**, and note the
version that you have now, which is `v0.3.0`:

```bash
cd ~/gatehold && docker compose stop && docker compose cp gatehold:/data ./gatehold-backup && docker compose start
```

Copy `~/gatehold/.env` to a safe place as well. It has the key to everything that is stored encrypted.

## 10. Put the website online, and tell people (you)

The landing page and the guides, for people who do not have Gatehold yet. GitHub hosts it for free, for public
repositories only, so this comes after step 5.

1. Open https://github.com/gabrielstonedelza/gatehold/settings/pages and choose **GitHub Actions** as the **Source**.
2. Open https://github.com/gabrielstonedelza/gatehold/actions/workflows/pages.yml and choose **Run workflow**. After
   that, it updates by itself with every change on `main`.
3. Open https://gabrielstonedelza.github.io/gatehold/ and copy the install command from it once, to see that it works.

Then the posts:

1. Replace every `[ADD YOUR LINK HERE]` in `marketing/copy/` with https://gabrielstonedelza.github.io/gatehold/
2. YouTube first: `marketing/video/gatehold-youtube-1080p.mp4`, with its `.srt`, the thumbnail, and the text in
   `marketing/copy/youtube.md`.
3. Then LinkedIn, and the short video for the rest. `marketing/README.md` says which file goes where.
4. In the first days, look at the issues on GitHub every day.

## 11. Optional: one Gatehold for a whole team

On a Linux server with Docker and a name such as `gatehold.example.com`:

1. Run the install command from step 9 on the server.
2. Put Caddy or nginx in front of it for `https`, and set the address in `.env`: see `docs/team.md`.
3. Let only your own people and agents reach it, over a VPN for example. The addresses for agents have no login.
4. Go through `docs/deploy.md` from top to bottom.
5. Copy `.env` to a safe place away from the server. Without its encryption key, nobody can log in after a restore.

## If something goes wrong

| What | What to do |
|---|---|
| The release build fails | No release was made, so nobody can install it. Paste the error in the chat. Fix it, and use a new tag such as `v0.4.1` |
| The installer says it cannot download | The release is still a draft, or an image is still private: steps 7 and 8 |
| A bad version is live | Tick **Set as a pre-release** on it. The install command then uses the release before it, if there is one. Then publish a fixed version |
| Your own update went wrong | Put the backup from step 9 back: "Put a backup back" in `docs/operate.md`. Tried, and it works |
