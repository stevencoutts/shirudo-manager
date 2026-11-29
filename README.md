# shirudo manager

A small Docker web app for the lab. It reads `shirudo status` and `upatch list` from each target, loads a signed `.upatch` you already have, and unloads by asking the operator to sign the directive. The signing keys stay on the operator. This app never stores them, and a host config that contains their directory is gitignored.

The board can submit a `.bpf.c`. The manager reads that target's kernel BTF, and the operator compiles and signs the upatch. The keys never leave the operator. A build does not load the result; an operator loads those bytes afterwards. `keysDir` is the key directory on the operator.

edge is the example target. A collapsed host shows one green shield chip with the number of active upatches. Unload needs the BPF key directory on the operator, the `keysDir` path. The example `keysDir` is a placeholder.

## Run

```bash
cp config/hosts.example.json config/hosts.json
# Edit hosts.json. keysDir is the absolute BPF key directory on the operator.
mkdir -p secrets
# A dedicated key that can SSH to the operator and, as root, to each target.
ssh-keygen -t ed25519 -f secrets/id_ed25519 -N ''
export MANAGER_TOKEN="$(openssl rand -hex 24)"
# Compose bind-mounts this file, so it has to exist first.
# The first start writes the admin user into it.
touch config/users.json
docker compose up --build
```

Open http://127.0.0.1:8090 and sign in as `admin`. The initial password is the `MANAGER_TOKEN` you set above. That value is only the first admin password; it is not a shared board token. Accounts are stored in `config/users.json`, which is gitignored.

A viewer can read host status. An operator can also build, load, and unload upatches. An admin can do that and manage users. The last enabled admin cannot be removed, disabled, or given another role. A new password has to be at least 12 characters.

The operator account needs `memlock` unlimited, which the lab operator already has. Target commands use the runtime binary, `/run/shirudo/runtime/usr/bin/shirudo`.

On Docker Desktop for Mac the container may not reach `192.0.2.10`. Run it on the Linux host that can, or from this directory with Node 22:

```bash
export MANAGER_TOKEN="$(openssl rand -hex 24)"
export HOSTS_FILE="$PWD/config/hosts.json"
export USERS_FILE="$PWD/config/users.json"
export SSH_IDENTITY="$PWD/secrets/id_ed25519"
node server.js
```

That process listens on port 8080.

## Board

The header is a shield and Shirudo Manager. Signed in, it shows Hosts, and an admin also sees Users and Settings. The session and Sign out are on the right.

Host cards start collapsed. The collapsed card shows one green shield chip with the number of active upatches, not a chip per name, and the verdict is a green ok chip. Opening the card hides that count and lists each upatch with Unload, plus stats, conditions, Build, and Load. Build and Load start closed. Build is one editor: a filename bar, the source, a name field, and a green Build button. A build does not load the result. Refresh, Choose file, and Unload stay outlined. Build, Load upatch, Login, and Save are green `#9dface` with dark text.

The Hosts view has a fold titled Upatch / CVEs. It starts closed. Opening it pulls the newest 30 CVEs from upatch.dev. A viewer can read the list. An operator or an admin can click a row, pick a host, and Build and load. The source is the `.bpf.c` linked from the CVE page on copper-helm/upatch-registry. The list also includes CVE programs from stevencoutts/shirudo-upatches. Nothing loads automatically.

Settings, for an admin, edits the operator and the host list. Viewers do not see build or load.

The footer is the couttsnet logo, [Steven Coutts](https://stevec.couttsnet.com), GitHub, and MIT.

## Screenshots

Login. Username and password are empty, and the Login button is green.

![Login](docs/screenshots/login.png)

edge collapsed, with one green shield chip for the number of active upatches, an ok verdict, and the CVE fold closed.

![edge collapsed](docs/screenshots/edge-collapsed.png)

edge open. The count is hidden, each loaded upatch is listed with Unload, and Build and Load start closed.

![edge open](docs/screenshots/edge-expanded.png)

Settings. Operator and host fields use the documentation placeholders. The keys directory field is empty.

![Settings](docs/screenshots/settings.png)
