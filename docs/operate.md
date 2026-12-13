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

## Disk space

Messages are kept for 30 days. Change that with `GATEHOLD_RETENTION_DAYS`. Detections and cases stay.

## Remove

**This deletes everything that was recorded, and cannot be undone:**

```bash
docker compose down --volumes
uv tool uninstall gatehold
```

Then take `gatehold wrap` out of your agents' configuration, so that they start their servers directly again.
