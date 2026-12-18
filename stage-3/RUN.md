# Exposure stage 1

Build and run from the repository root:

```sh
docker build -t exposure-stage-3 ./stage-3
docker run --rm -p 8080:8080 -e PORT=8080 -v exposure-data:/data exposure-stage-3
```

The service listens on `0.0.0.0:$PORT`. SQLite state is stored in `/data/exposure.sqlite3`; keep the named volume to retain state across container restarts.
