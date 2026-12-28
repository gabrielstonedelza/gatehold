# Run and maintain

These commands are for Docker, in the folder with Gatehold.

## Start, stop, look

```bash
docker compose up --detach --wait
docker compose stop
docker compose logs --follow gatehold
```

## Update

Make a [backup](#back-up) first. Then get the new version of the folder, and:

```bash
docker compose up --build --detach --wait
uv tool install --reinstall ./backend
```

The database is brought up to date when the server starts. There is no way back to an older version other than
the backup.

## Back up

Everything is in the data directory. Stop the server, so that the copy is consistent:

```bash
docker compose stop
docker compose cp gatehold:/data ./gatehold-backup
docker compose start
```

The copy contains recorded messages and the administrator token, so keep it safe. Keep `.env` as well, but
somewhere else: with `GATEHOLD_ENCRYPTION_KEY`, stored credentials can be read.

## Put a backup back

This replaces everything that was recorded since the backup. In the folder with `compose.yaml` and the same `.env`:

1. If an update went wrong, first set `GATEHOLD_VERSION` in `.env` to the version that made the backup. An older version
   cannot open data that a newer one has changed.
2. Delete the data of now, and unpack the backup in its place:

    ```bash
    docker compose down --volumes
    tar -C gatehold-backup -cf - . | docker compose run --rm --no-deps -T --entrypoint tar gatehold -C /data -xf -
    docker compose up --detach --wait
    ```

Use `tar` as here rather than `docker compose cp`: Gatehold cannot open files that belong to another user. On a Mac, `tar` says that
it ignores `LIBARCHIVE.xattr`, which is fine.

## Disk space

Messages are kept for 30 days. Change that with `GATEHOLD_RETENTION_DAYS`. Detections and cases stay.

**With less than 1 GB free, the console warns you**, on a small disk with less than a tenth. **When Gatehold cannot save, it sounds the
[alarm](console.md#on-every-page)** and says **Not recording**, also on the login page. What agents do meanwhile may not be
recorded. The console still opens, but changes in it fail. Within 15 seconds after there is room again, the warning goes away by itself.

To make room, see what fills the disk:

```bash
df -h
docker system df
```

- **Docker Desktop** has a disk of its own, which can be full while your computer has plenty. Make it bigger under **Settings**, **Resources**.
- **Old images and build leftovers** of all your Docker projects often take the most. `docker builder prune` removes the
  build leftovers, which Docker makes again when it needs them. It asks first.
- **Never** use `docker system prune --volumes` or `docker volume prune` for this: they can delete what Gatehold recorded.

To be told elsewhere, let your monitoring read `/api/health`: `components.storage` is `ok`, `low` or `error`. The container also
becomes unhealthy, and `gatehold status` fails.

## Remove

**This deletes everything that was recorded, and cannot be undone:**

```bash
docker compose down --volumes
uv tool uninstall gatehold
```

Then take `gatehold wrap` out of your agents' configuration, so that they start their servers directly again.
