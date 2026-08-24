# Running the lab in Docker

The whole point: `store_v2` is deliberately vulnerable (RCE, reverse shell, path
traversal that reads `/etc/passwd`, arbitrary memory writes). A container is a
disposable sandbox, so none of that touches your real machine. The image also
pins Ubuntu 24.04 + a fixed toolchain, which is what the memory-corruption
offsets were calibrated against — so the exploits land the same for everyone.

## One-time build

```bash
docker compose build
# or, without compose:
docker build -t ict1-store-lab .
```

## Get a shell and run exploits

```bash
docker compose run --rm lab
# or:  docker run --rm -it -v "$PWD":/opt/lab -p 4444:4444 ict1-store-lab
```

Then, inside the container:

```bash
python3 exploit_sql_auth_bypass.py     # any of the exploit_*.py scripts
python3 exploit_idor.py
bash    finding_hardcoded_creds.sh     # the no-exploit-needed finding
```

Each script prints a `[+]` line on success. They're independent — run them in
any order. Editing `store_v2.c` or any script on your host takes effect
immediately (the source is live-mounted); the compose entrypoint recompiles the
binary on every start so it always matches your source.

## The reverse-shell demo (two shells, same container)

`exploit_cmd_injection_revshell.py` needs a listener. Easiest is to keep both
sides inside the one container:

```bash
# shell A — start the container (‑‑service-ports binds 4444)
docker compose run --rm --service-ports lab
#   in shell A:
nc -lvnp 4444

# shell B — attach to the SAME running container
docker ps                       # grab the container name/id
docker exec -it <name> bash
#   in shell B:
python3 exploit_cmd_injection_revshell.py
```

The script's `HOST` is `127.0.0.1`, which resolves within the container, so the
shell pops back to your `nc` listener. Port `4444` is also published to your
host if you'd rather catch it there (edit `HOST`/`PORT` at the top of the
script to point at your host IP).

## Notes

- The container runs as root on purpose — the isolation is the container
  boundary, not in-container privilege, and it keeps the volume-mounted
  `orders/` `receipts/` `backups/` writable without UID-mapping headaches.
- Nothing here needs `sudo` or `apt` on your host; the WSL/permission caveats in
  `README.md` don't apply inside the container.
