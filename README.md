# SecretRotator

Automated OpenBao secret rotation for the homelab. The `secret-rotator` command checks every leaf
of OpenBao's `kv` mount against its rotation annotations, rotates the keys that are due, and rolls
each new value out to its consumers. A data key's annotations are one custom-metadata entry,
`rotation_<key>`, a JSON object of its kind, interval, args, activation, `expires_at` and notes.
The rotator's run state — each key's rotation stamp, each leaf's status, each VM a rotation left
up — is its own leaf, `kv/rotator/state`, never a secret leaf's metadata.

- The design: AnsibleSpecs `secret-rotation/design.md`, and each leaf's kind, interval and
  activation in `secret-rotation/catalog.md`.
- The operator's side, in Ansible: `docs/runbooks/openbao.md` §5 (rotation and these commands) and
  `docs/runbooks/secret-rotator-go-live.md` (bringing it up) and `docs/runbooks/external-key-due.md`
  (an `external` key that fell due).

## Commands

| Command | What it does |
|---|---|
| `secret-rotator audit [--keys FILE]` | Checks every leaf against the annotation contract, and against the prd cluster: whether an ExternalSecret still references each `eso/prd/*` leaf or a copy of it, and whether each workload an `activate` names exists. Offline with `--keys`: the seed over FILE's key names, without the cluster. |
| `secret-rotator annotate [--apply]` | Makes each seed leaf's custom metadata exactly its `rotation_<key>` entries by metadata patch: it adds or changes the entries, removes every other key, sets an automatic leaf's `max_versions` to 20, and creates the marker leaves the seed declares. A dry run without `--apply` lists every write. With and without `--apply`, it names each key the seed may have forgotten: one without fields of its own, on a leaf of several keys, that takes a default kind which any added key would take. |
| `secret-rotator plan <path> [--keys FILE [--snapshot FILE]]` | Prints the leaf's plans and executes nothing. Offline with `--keys`; with `--snapshot`, the audit's checks against the cluster, the ExternalSecrets the plan syncs and the workloads it rolls out come from FILE, a read-only snapshot of the prd cluster's ExternalSecrets, Deployments, StatefulSets and DaemonSets (`plan --help` prints the `kubectl get` that takes it). Without it, an offline plan that reads the cluster cannot be built: one of a leaf activated through the cluster, or of a `terraform` marker. |
| `secret-rotator run <path>` | Runs one plan of the leaf in the terminal, its operator steps as prompts. A plan a failure stopped offers Retry, Abort (roll back) and Details. Then takes the backup, and pushes the run state's metrics. |
| `secret-rotator ui` | The operator's terminal UI. It lists every plan with an operator step as a box, due or not: the plans in flight and failed first, then by when they fall due, the earliest first, then those of keys without a due date. It runs one plan at a time as a wizard: each operator step is a screen, and the tool steps between them show their progress. An `external` key's box shows the key's notes and Done, which stamps it. `f` narrows the list to the selected box's type, a `manual` key's credential type or else its kind. Each plan that has ended is followed by the backup. |
| `secret-rotator run` | The nightly run. After its plans it takes the backup, in a dry run too, then posts the card and the digest, and pushes its metrics. |
| `secret-rotator stamp <path> <key> [--rotated-at DATE] [--expires-at DATE \| --clear-expires-at]` | Sets the key's rotation stamp in the run state to the date its current value was written, for a value written outside a rotation; sets or clears the `expires_at` in its entry. Takes at least one option. Then pushes the run state's metrics. |
| `secret-rotator render` | Leaves srviac's `/etc/iac/secrets.yaml`, each `!bao` reference replaced by the value OpenBao holds, in `/dev/shm/secrets.yaml` of its container, mode 0600, and uploads and prints nothing. |

Exit status: 0 on success, 1 on a finding or a failure, 2 on a usage error; a backup that failed
changes none. No output carries a secret value.

The live commands log in to OpenBao at `https://secrets.home:8200` with the `rotator` AppRole, from
`SECRET_ROTATOR_ROLE_ID` and `SECRET_ROTATOR_SECRET_ID`; `render` takes any AppRole there that reads
the file's references, such as srviac's own, `iac-agent`. All but `annotate`, `stamp` and `render`
also read the prd cluster with the ServiceAccount token in `SECRET_ROTATOR_K8S_TOKEN`; a plan that
rotates that token switches the running command to the new one before it deletes the old. `run` and
`stamp` push their metrics with that token; `stamp` without it stamps all the same. The rotator has
no identity on the dev cluster: the `k8s-sa-token` and `cephx` kinds, and `approle` for `eso-dev`'s
Secret there, reach its apiserver with the dev write token the KubeCoder catalog holds
(`devcluster`). The AppRole is bound to srviac's address, so they run on srviac, in the `iac`
container:

```sh
ssh -t ansible@srviac "sudo iac -c 'secret-rotator plan <leaf>'"
```

`run <path>` and `ui`, which wait on the operator, each run in a tmux session of their own on srviac.
Ansible's `support/iac-agent/bin/` has a script for each:

```sh
ssh -t ansible@srviac secret-rotator-run <leaf>   # the session secret-rotator-run
ssh -t ansible@srviac secret-rotator-ui           # the session secret-rotator
```

A lost SSH session leaves the command running there, and the same script reattaches to it: to the
`run` that is there, whichever leaf it is given.

Ansible's playbooks and the rotator's own `ssh` log in to hosts as `ansible` with
`~/.ssh/id_ed25519_ansible`, which `iac-impl` writes from `kv/iac/ansible-ssh-key#private` when the
container starts. In a plan with a step that logs in as `ansible` (`Step.logs_in`), the executor
rewrites that file from the leaf before each step, undo and re-run (`ansiblekey`): a plan that
rotates the key switches the running command to the new key at its `kv.write`, and back at that
write's undo. The backup does the same before each of its parts.

srvk8sdev, the dev cluster's VM, is off by default, wrkdev may be off, and a scratch VM may be off
or not exist. A plan with a step on such VMs (`Step.vms`) starts with a `vm.start` of each, which
finds the VM through a PVE node (SSH as `ansible`, `sudo -n pvesh`), asks the VM's own node whether
it runs and starts it if it is stopped (`sudo -n qm`), hands the steps on it where it runs,
`<node>/<vmid>`, and waits up to 15 min until its guest agent and what the plan acts on in it
answer. Where the plan started the VM, they must have answered for 60 seconds without a break: after
a boot MicroK8s restarts dev's apiserver once more when it has answered already. The cluster's list
has a VM's status up to ten seconds late, so a start and a shutdown go by the node's own answer
(`Pve.live`). A VM the PVE cluster does not list is absent: there is nothing
to start, and where it runs is handed on as `absent`. A list that holds VMs without their names, as
those of an offline node, shows no VM absent, and the step fails. Once the plan is done, rolled back
or stopped failed, the executor shuts the VM down again if the plan started it, and leaves running
one it found running. A VM that does not answer in time skips the nightly run's plan and fails a
`run <path>` one.

A shutdown that fails fails no plan. The VM then has a record in the run state, `vm:<PVE name>`,
until it is down, does not exist, or was started again by somebody else: the next plan with a step
on it and every nightly run, after its plans, try again (`vmsteps.shut_down`), and a night that ends
with the record standing has the VM on the standing card.

The hosts a plan reaches by group come from the Ansible clone's `inventories/prd/hosts.yml`, read
anew for each plan and each lookup of a VM (`inventory`): the PVE nodes from `proxmox`, the hosts
that hold the Ansible key from `ansible_key_always_up` and `ansible_key_may_be_off`, and those of the
operator's own Linux account from `operator_password`. A host added to a group is in the next plan,
with no edit here. A plan that goes by a group the inventory lacks, or by one it cannot read, cannot
be built.

## The backup

Every run ends with a backup (`backup`), so that a store restored from it has every rotation and a
cold boot is one decrypt. It follows the nightly run, one that rotated nothing, a dry run and one
that found the lock held included; `run <path>`, whatever became of its plan; and each plan that has
ended in the UI, where no other plan starts and the app does not quit until it has ended. A plan
tried in the UI that quitting leaves failed or in flight has its backup first. A run that `paused`
stopped and a `run <path>` that tried no plan take none. It has two parts, each tried whatever
became of the other:

- **The snapshot.** It starts `openbao-backup.service` (Ansible's `openbao` role) on the hosts of the
  inventory's group `openbao`, one after the other, until one has uploaded, which its log says: a
  follower exits 0 and uploads nothing. It waits for the end of each node's run, also when an
  upgrade of the node makes systemd execute itself again and so drop that wait.
- **The rendered `secrets.yaml`.** It reads `/etc/iac/secrets.yaml` on srviac over SSH, puts the
  value OpenBao holds in the place of each reference (`secretsfile`) and uploads the file to
  backup-server's scope `srviac-secrets`, always as `secrets.yaml` and valid for 52 hours.
  backup-server encrypts it as it arrives. The upload token comes from backup-server's credentials
  API, with the management token of `kv/eso/prd/storage/prd/backup-server`. A reference that does not
  resolve, and a file without any, which is a cold boot's, upload nothing.

Each part is a line of the output: `backup: <part> is uploaded …`, or `backup: <part> is not
uploaded: <why>`. What failed is also on the standing card, for a nightly run, and in Telegram. A
failed backup undoes no rotation and changes no exit status, and the next run takes both parts again.
A night that found the lock held has no list to write the card from, so it adds what failed to the
card and leaves the rest of it as it was.

## How it ships and runs

- **Build.** `IaC/SecretRotator` runs this repo's `Jenkinsfile` on a push to `main`: lint and tests.
  When both are green it resets the `prd` branch to that commit and starts `IaC/IaC Docker Image`
  with `image=iac`. Its last stage publishes `dashboards/` into the Grafana folder "Secret
  rotation" with JenkinsPipelineUtils' `grafanaDashboards.publish` and Jenkins' Grafana token,
  `kv/jenkins/grafana-api`; until the operator has stored that token, the stage fails. A build red
  at its lint or tests moves nothing; one red at the publish has already moved `prd`.
- **Install.** The `iac` image (Ansible `support/iac-image/Dockerfile`) installs SecretRotator from
  `prd` as a uv tool with a venv of its own. Every rebuild of the image installs `prd`'s tip, so
  srviac runs the last commit whose lint and tests were green. `run` names that commit in its first line.
- **Schedule.** `IaC/Scheduled Secret Rotation` (Ansible
  `Jenkinsfile.iac-scheduled-secret-rotation`) runs `secret-rotator run` on srviac at 05:30.
- **Switches.** `src/secret_rotator/switches.yaml` ships in the package: `dry_run`, `paused` (the
  kill switch), `kinds_enabled`, `max_rotations_per_run`, `card_tag` and `telegram_chat_id`. A change
  takes effect once its build has reset `prd` and the image is rebuilt. Disabling `IaC/Scheduled Secret Rotation`
  is the immediate stop. They govern the nightly run: `run <path>` and `ui` read `telegram_chat_id`
  alone.
- **Cluster identity.** `k8s/cluster-identity.yaml` holds the `secret-rotator` ServiceAccount on prd,
  bound to `cluster-admin`, and its token Secret, named by `generateName`. Nothing reconciles it: the
  operator creates it by hand, once, with `kubectl create -f` (`apply` refuses a `generateName`), and
  copies the token into OpenBao `kv/iac/rotator-k8s-token`. The `k8s-sa-token` kind replaces the
  token yearly: it creates a token Secret, writes its token to the leaf, then deletes the Secret it
  replaced. An `iac` container takes the leaf's token when it starts.

## Metrics and the dashboard

At its end, the nightly run, `run <path>`, `stamp` and `ui` each PUT the group `state` to the
Pushgateway in `prometheus-prd`, through the Kubernetes API's service
proxy with the `SECRET_ROTATOR_K8S_TOKEN` token: each key's due day and rotation stamp, and each
leaf's status. The nightly run adds `audit`, the findings, and `nightly`, its run health; a night
that found the lock held or that `paused` stopped pushes `nightly` alone. A group not pushed is one
line, `metrics: the <group> group is not pushed: <error>`, and changes nothing else. The series are
AnsibleSpecs design §3.4's. The rule group `secret-rotator` of PlatformAddOnsDeploy's
`prometheus/` alerts on them: `SecretRotatorStale`, `SecretRotationFailed` and
`SecretRotationOverdue`.

`dashboards/secret-rotation.json` is the Grafana dashboard "Secret rotation" (uid
`secret-rotation`), kept by hand, which the build publishes. A change made in Grafana's UI is lost
at the next publish unless it is exported and committed here. The dashboard takes its Prometheus
datasource from its variable `datasource`, and `tests/test_dashboard.py` holds its queries to the
series `metrics.HELP` names.

## Layout

- `src/secret_rotator/` is the core: the annotation contract, the audit and the schedule, plans and
  their step factory (`plan`), the executor with its lock, the staging leaf that records a plan in
  flight (`staging`) and the run state (`state`), the run handling `run <path>` and the UI share
  (`session`), the list the UI shows (`listing`), the generic steps
  (`kvsteps`, `k8ssteps`, `argocdsteps`, `jenkinssteps`, `githubsteps`, `ansiblesteps`, `sshsteps`,
  `opsteps`), the start and shutdown of a VM that may be off and the PVE client they go through,
  which also runs a command in a VM through its guest agent (`vmsteps`), the reader of the Ansible
  inventory (`inventory`), the reach of the dev cluster and the sync of an ExternalSecret there,
  which waits until a dev that just booted takes the write (`devcluster`), the parsing of a
  kubeconfig (`kubeconfig`), the key file the rotator logs in as `ansible` with, which follows its
  leaf, and srviac's own copy of that key (`ansiblekey`), the nightly run (`nightly`), the backup
  (`backup`) and the rendering of srviac's `secrets.yaml` (`secretsfile`), the standing card, the
  metrics (`metrics`), and the clients for OpenBao, Kubernetes, Jenkins, GitHub, YouTrack and
  Telegram.
- `src/secret_rotator/exchange.py` is the one place that sends an HTTP request: every client, the
  core's and a kind's, builds its own and sends it there, and no other module may import
  `urllib.request` or `http.client` (`tests/test_exchange.py`). It also has the one rule for what a
  failed request did (`refused`): a 4xx answer, or a request that could not be built, changed
  nothing, and a step reports its write as not landed. After any other failure the write may have
  landed, one answered with a 2xx that is not JSON included, and a rollback undoes it. No failure's
  text holds a header or a URL, since either may hold a credential. Home Assistant's websocket is
  not HTTP through it and keeps a rule of its own.
- `src/secret_rotator/patience.py` is how long the rotator keeps trying a system that is gone for a
  moment: OpenBao (`OpenBao.call`) and a host's sshd (`Ssh`), for 15 seconds from the first failure,
  a second between two tries, and no other system. What got no connection is sent again, and so is a
  read, a login or a lookup that was cut off or answered with a 5xx. A write is sent again only when
  OpenBao says that it did not take it up. The lock's own writes find out whether they landed
  (`Lock._write`). An SSH command that may have begun is not run again, and a step that polls a host
  itself has each login made once (`Ssh.once`). Once the 15 seconds are over, each request is tried
  once until one is answered, so a plan does not wait again at every request. What was tried again is
  one line of the run, `tried again: …`, which the UI does not show.
- `src/secret_rotator/ui/` is `secret-rotator ui`, a Textual app over the executor: the app
  (`app.py`) and its stylesheet (`app.tcss`), the widgets, the wizard's screens collated from a
  plan's steps (`collate`), and `run.py`, which runs a plan's executor on a thread of its own.
- `src/secret_rotator/kinds/<name>/` holds one package per kind: `random`, `manual`, `approle`,
  `keycloak_client`, `cnpg_role`, `jenkins_token`, `jenkins_job_token`, `grafana_admin`, `external`,
  `pve_root_password`, `samba_user`, `step_ca_password`, `github_webhook_secret`, `youtrack_token`,
  `home_assistant_token`, `google_sa_key`, `elastic_user`, `kubecoder_client`, `k8s_sa_token`,
  `terraform`, `rgw_admin`, `cephx`, `ssh_key` and `operator_password`. Each is registered as a
  `secret_rotator.kinds` entry point in `pyproject.toml`, under its kind's name (`keycloak-client`
  for `keycloak_client`). The leaves of a kind the contract knows but no package implements are
  skipped. No kind imports another kind's package, and no core module imports a kind
  (`tests/test_kinds.py`): what two kinds share is the core's. A kind that reaches a system of its
  own keeps that system's address in its package: Keycloak's two realms (`keycloak_client`, the one
  place a realm's URL is set), Postgres (`cnpg_role`), Grafana (`grafana_admin`), step-ca
  (`step_ca_password`), Home Assistant (`home_assistant_token`), Google's token endpoint and IAM API
  (`google_sa_key`), Elasticsearch (`elastic_user`), KubeCoder's controller (`kubecoder_client`),
  each cluster's RGW admin API on the storage backplane (`rgw_admin`) and each cluster's Ceph VMs,
  which `cephx` reaches through the guest agent from their PVE node (`sudo -n qm guest exec`).
  `youtrack_token` reaches YouTrack and its Hub through the core's YouTrack client,
  `github_webhook_secret` GitHub through the core's `github.webhook` step, and `k8s_sa_token`,
  `cephx` and `approle` the dev cluster through the core's `devcluster`, at the apiserver and CA the
  KubeCoder catalog's `kubeconfig-dev-write` names. `approle` destroys `eso-dev`'s old secret_id
  only once dev's external-secrets has restarted and synced an ExternalSecret with the new one.
  `terraform` commits its keeper file to GitHub through `Commit`, the base of the core's
  `github.commit` step, under its own token `rotator/terraform/credentials`, and reaches Argo CD
  through the core's `argocd.sync` step. For a stage whose Application follows `prd`, its own
  `promoted.py` makes the commit on `prd`'s tip, brings it into `main` and then moves `prd` to it,
  so no promotion is needed and nothing else of `main` goes along. `ssh_key`'s own step
  `ssh_key.reach` runs `true` as `ansible` on each always-up host, and one that does not answer
  skips the nightly plan. It runs Ansible's `playbooks/rotate-ansible-key.yml` through `ansible.run`
  and commits the public half to the Ansible repo's `ansible/roles/bootstrap/files/ansible.pub`
  through `github.commit`, under its own token `rotator/ssh-key/credentials`. The undo of its first
  run, which takes the new key off again, skips a host that does not answer until the leaf may have
  been written (`Step.undo_skips`); every other run and undo fails there. `operator_password` sets
  one password, which the operator types, on every host of their Linux account: through the guest
  agent on the VMs that may be off, over SSH on the others. Before it asks for it, it checks that
  the leaf `rotator/operator-password` holds a password and that every host lets the rotator in. The
  operator enters that first password in OpenBao by hand, and a rollback sets back what the leaf
  held. `kinds/manual/types/<type>.md` holds one document per credential type: the standard
  instructions a `manual` key's `type` arg picks, under a front matter of the credential's name, the
  shape a pasted value has (and whether it is entered as lines) and whether it expires.
- `src/secret_rotator/seed.yaml` holds the annotations `annotate` writes, transcribed from the
  catalog, in a compact form: per leaf, a default and per-key fields under `keys:`, which `annotate`
  expands into one entry per data key. `store-keys.json` lists the store's leaves and key names,
  without values, for the offline `--keys` runs and the seed's tests. A key added to a leaf gets
  fields of its own under `keys:`, whatever the leaf's default. `tests/test_seed.py` lists the keys
  that are not alone on their leaf and still take a default any added key would take; Ansible's
  `docs/runbooks/openbao.md` and `notifications.md` name the same ones. It also refuses the kind
  `none` on any key but a user name or a client id, and on a copy of one: OpenBao keeps no other
  value that is no secret. It goes by the key's name (`user`, `username`, `client_id` or
  `client-id`, alone or after a `-` or a `_`), with `iac/rotator-approle#role_id` the one exception.
- `dashboards/` holds the Grafana dashboards the build publishes, one `*.json` file each.

## Development

Python 3.13 and poetry live in the KubeCoder `iac` sidecar. `kc project setup`, `lint` and `test`
run them there: `ruff check`, `ruff format --check` and `pytest`. The tests drive fakes of OpenBao,
the cluster with Argo CD's Applications and the Pushgateway behind it, CloudNativePG with its
Postgres login, Keycloak, Jenkins, Grafana, YouTrack and its Hub, Telegram, step-ca, GitHub,
Home Assistant, Google, Elasticsearch, KubeCoder's controller, `ansible-playbook`, `ssh` and
step-cli, the PVE nodes' `pvesh` and `qm`, the Ceph CLI in a Ceph VM, RGW's admin API and
backup-server, never a live system: `tests/conftest.py` fails a test that runs the real `ssh` or
writes the Ansible key file of the machine it runs on, and gives every test `tests/inventory.yml` in
place of the Ansible clone's inventory. A run in a test takes its backup from
`tests/fake_backup.py`. `tests/answers.py` has the HTTP
answers no fake gives of itself, such as a write that takes effect and is answered with no JSON.
`tests/fake_ansible_playbook.py` stands in for `ansible-playbook` by named scenario; its `rotate`
scenario plays `rotate-ansible-key.yml` on a simulated estate, logins with the controller's key
file included.
`nightly.run` and `Night` take what the plans reach as seams (`pve`, `ansible`, `ssh`, `github`) and
the rotator's Ansible key files as `ansible_key`, which a test of the `ssh-key` kind sets to
temporary files: without them the executor follows no leaf and the plan's `ssh.key_copy` writes the
real copy. `cli.main` has no such seam and always hands the real files, so a test through it must
not run a plan that logs in as `ansible` with `iac/ansible-ssh-key` in its store: the `iac` sidecar
shares the dev environment's `~/.ssh`.
The UI's pilot tests (`test_ui`, `test_wizard`, `test_wizard_failure`, `test_filter`,
`test_ui_backup`) drive the Textual app over the executor and the fake OpenBao, with `tests/sim.py`'s
steps standing in for a vendor's side.
