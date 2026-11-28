# shirudo manager

A small Docker web app for the lab. It reads `shirudo status` and `upatch list` from each target, loads a signed `.upatch` you already have, and unloads by asking the operator to sign the directive. The signing keys stay on the operator. This app never stores them, and a host config that contains their directory is gitignored.

This has been tested with a fake SSH client. It has not been pointed at kore.

## Run

```bash
cp config/hosts.example.json config/hosts.json
# Edit hosts.json. keysDir is the absolute BPF key directory on the operator.
mkdir -p secrets
# A dedicated key that can SSH to the operator and, as root, to each target.
ssh-keygen -t ed25519 -f secrets/id_ed25519 -N ''
export MANAGER_TOKEN="$(openssl rand -hex 24)"
docker compose up --build
```

Open http://127.0.0.1:8090 and paste the token.

The operator account needs `memlock` unlimited, which the lab operator already has. Target commands use the runtime binary, `/run/shirudo/runtime/usr/bin/shirudo`.

On Docker Desktop for Mac the container may not reach `10.100.100.90`. Run it on the Linux host that can, or from this directory with Node 22:

```bash
export MANAGER_TOKEN="$(openssl rand -hex 24)"
export HOSTS_FILE="$PWD/config/hosts.json"
export SSH_IDENTITY="$PWD/secrets/id_ed25519"
node server.js
```
