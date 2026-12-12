# kvm-rdp rollout: handoff to luma-homeops

2026-11-16. Written in the kvm-rdp repo for the agent that deploys kvm-rdp
in luma-homeops.

## Your task

Deploy kvm-rdp on galaxy following luma-homeops' companion spec,
`docs/superpowers/specs/2026-10-07-kvm-rdp-deployment-design.md`. It covers
rdpgw plus the bridge in `cluster/kvm/`, rolled out in stages 0–7.

That spec still sets the deployment's shape. This note adds what it could
not know on 2026-10-07:

- the published image;
- the exact config;
- what changed in kvm-rdp since;
- which steps only Chris can do.

Where the two disagree, this note wins on kvm-rdp facts and the spec wins on
cluster conventions.

The bridge's own design is
`~/Repos/kvm-rdp/docs/superpowers/specs/2026-10-05-kvm-rdp-design.md`. It is
now at rev 6.4; the companion spec was written against rev 6.1. Its §9.4
lists what this deployment must provide, and its §4.4 is the config
reference.

## Where kvm-rdp stands

- **Done.** Plans A–E are built, reviewed, merged and pushed. CI is green
  on `main` (run 43813057812, commit `f0f18b6`).
- **Not done.** The bridge has never driven the real KVM, and Windows App
  has never connected to it. Every test so far ran against `kvm-sim` and
  FreeRDP.
- So this rollout is also the bridge's first run on real hardware. Plan the
  stages so Chris is present for every step that touches the KVM or the Mac.

## The image

```
ghcr.io/christopherjmiller/kvm-rdp:sha-f0f18b6@sha256:6fbb81196525706889f281bfda2489b1fae39eec2892b0e38032c89e9a72c5b2
```

- **Access and platform.** The image is public: an anonymous pull works.
  It is built for amd64 only. That matters if isolation option C ever runs
  on a Pi.
- **Base and user.** Distroless `cc-debian13:nonroot`, about 51 MiB. It runs
  as user `65532:65532`.
- **Entrypoint and ports.** The entrypoint is `/usr/local/bin/kvm-rdp`. It
  listens on 3389/tcp for RDP and 9464/tcp for admin.
- **Filesystem.** The bridge writes nothing, so it needs no writable path
  and no `emptyDir`.
- **Environment.** The image sets `MALLOC_ARENA_MAX=2`, the setting the
  memory figures were measured under; don't override it. The bridge reads
  no environment variable except `KVM_RDP_CONFIG`, so set no `env` at all.
- **kvm-probe.** It ships in the image at `/usr/local/bin/kvm-probe`. You
  use it below to take the KVM's pin.
- **Verification.** Both commands below passed on 2026-11-16. Run them again
  on every image bump. They need cosign v3 or later (`nix-shell -p cosign`
  works).

```sh
D=sha256:6fbb81196525706889f281bfda2489b1fae39eec2892b0e38032c89e9a72c5b2
cosign verify ghcr.io/christopherjmiller/kvm-rdp@$D \
  --certificate-identity 'https://github.com/ChristopherJMiller/kvm-rdp/.github/workflows/ci.yml@refs/heads/main' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
gh attestation verify oci://ghcr.io/christopherjmiller/kvm-rdp@$D \
  --repo ChristopherJMiller/kvm-rdp \
  --cert-identity 'https://github.com/ChristopherJMiller/kvm-rdp/.github/workflows/ci.yml@refs/heads/main' \
  --deny-self-hosted-runners
```

**CI already tests this image with the spec's layout.** Its smoke test
mounts:

| Mount | Holds |
|---|---|
| `/etc/kvm-rdp` (ConfigMap) | `config.toml` |
| `/run/secrets/kvm-rdp` (Secret) | `kvm-password`, `nla-password` |
| `/run/secrets/kvm-rdp-tls` (TLS Secret) | `tls.crt`, `tls.key` |

- Each mount is `..data`-linked the way kubelet links them.
- The test runs as UID 65532, and again as UID 4242.
- It uses a read-only root, no capabilities and `no-new-privileges`.

Keep these names and paths, and the deployment matches what CI tested.

## The four things the spec asked of kvm-rdp are done

The list is in the companion spec's §11, under "What this spec asks of
kvm-rdp in return".

1. **The certificate poll follows symlinks.** A Secret's `..data` swap counts
   as a renewal, and a test covers it.
2. **The image is published as `sha-<commit>` with a digest.** It runs
   non-root, on a read-only root, with no writable paths.
3. **`/livez` and `/readyz` are unauthenticated** on the admin port.
4. **The restart on certificate renewal waits until the bridge is idle**
   (decision 8).
   - The bridge restarts on a new certificate only when no client is
     connected.
   - A client still in TLS or CredSSP can delay the restart by at most
     45 s.
   - A renewal never cuts a live session.

## What changed since the 2026-10-07 spec

| Spec section | It says | Now |
|---|---|---|
| §2, kvm-rdp row | Plans C–E being built; no image | Done; the image is published, signed and verified |
| §2, KVM row | SPKI pin `f948…614f` | Full value below. Take it again after the factory reset |
| §4.2, resources | `MALLOC_ARENA_MAX=2` if the image is glibc-based | It is glibc-based, and the image sets it. Add nothing |
| §4.2, memory limit | 128Mi until Plan E's soak runs | Still 128Mi for now. The soak's first CI run is tonight (see Memory) |
| §4.5, cost line; §10, risk 9 | A renewal restart ends a live session | It waits until no client is connected. Risk 9's residual is gone |
| §4.6, kvm-rdp | amd64, plus arm64 if a Pi | amd64 only |
| §7, `KvmBridgeUpstreamFatal` | "Plan C names the series" | `kvm_rdp_disconnects_total{cause}` (see Alerts) |
| §8, stage 0 | Plans C–E done; kvm-sim dry run; image published | All three are done. CI's L2/L3 tiers and image smoke test served as the dry run |

**Checklists.** The Windows App acceptance checklist in kvm-rdp's spec §12
now has 15 items, and L5 in §11.6 adds three more (listed under Rollout).

## The bridge config: `config/bridge-mac.toml`

These are the keys CI's smoke test validates, with the real KVM host:

```toml
[rdp]
listen = "0.0.0.0:3389"
username = "kvm"
nla_password_file = "/run/secrets/kvm-rdp/nla-password"
tls_cert_file = "/run/secrets/kvm-rdp-tls/tls.crt"
tls_key_file = "/run/secrets/kvm-rdp-tls/tls.key"

[admin]
listen = "0.0.0.0:9464"

[kvm]
host = "192.168.0.2"
spki_sha256 = "<64 hex digits from kvm-probe fingerprint, taken after the factory reset>"
scheme = "https"
password_file = "/run/secrets/kvm-rdp/kvm-password"
```

- **The ConfigMap key must be `config.toml`**, because the container runs
  `--config /etc/kvm-rdp/config.toml`. In `configMapGenerator`, use
  `files: [config.toml=config/bridge-mac.toml]`.
- **Keep the `*_file` paths absolute.** A relative path resolves against
  the config's directory.
- **Unknown keys are refused, and so is any `[test]` table**; either one
  exits with code 2.
- **Write durations as strings**, such as `"1.6s"`.
- **Leave the acceptance-tuned keys at their defaults.** kvm-rdp §4.4 marks
  three keys *acceptance*: `video.first_ack_grace`,
  `input.key_repeat_timeout` and `input.mac_remap`. Chris's acceptance runs
  retune them later, through git. The same goes for `paste.pace` and
  `input.reassert_after`, which Leg D sets.
- **A config error exits with code 2** and prints one line on stderr. The
  line names the file, a line and column, and a fixed category; it never
  echoes the file's text. Open the file at that position.

### Secret files

- **`nla-password` and `kvm-password`.**
  - At most 4 KiB each, and neither may be empty.
  - One trailing newline is trimmed.
  - The NLA password must be at least 22 characters. `openssl rand -base64
    24` gives 32.
- **`tls.crt` and `tls.key`.**
  - PEM, at most 64 KiB each.
  - cert-manager's chain, leaf first, works as is; CredSSP uses the leaf's
    key.
  - Use RSA 2048, as the spec says. RSA keys under 2048 bits are refused.
  - At startup the bridge logs `TLS identity loaded` with `key_type` and
    `key_bits`.
- **Permissions.** With a Secret `defaultMode: 0400`, set the pod's
  `fsGroup: 65532`; otherwise the non-root process can't read the files.
- **No `subPath`** on any of the three mounts. A `subPath` mount never
  receives Secret updates.

### The KVM pin

- **Pin before the reset.** kvm-rdp's October census recorded
  `f94841875ec7fa56220d48ffadaa5c0f2d84ffbbd1beeb060245ded1419b614f`.
- **Take it again after the reset.** The factory reset may regenerate the
  KVM's certificate. All three TLS ports must print the same value:

```sh
IMG=ghcr.io/christopherjmiller/kvm-rdp:sha-f0f18b6@sha256:6fbb81196525706889f281bfda2489b1fae39eec2892b0e38032c89e9a72c5b2
for p in 443 8881 8889; do
  docker run --rm --entrypoint /usr/local/bin/kvm-probe "$IMG" fingerprint --host 192.168.0.2 --port "$p"
done
```

- **What `fingerprint` does.** It makes one TLS handshake with no pin and
  prints the SPKI SHA-256. It sends no login, so it can't disturb the KVM's
  sessions.
- **Where to run it.** Use a LAN host such as rowlett. Phase 1 has no
  isolation, so every LAN host can reach `.2`.
- **If the pin is wrong**, every session fails with `kvm_cert_mismatch`
  before any login is sent.

## The Deployment: kvm-rdp specifics

The spec's §4.2 already gives the Deployment's shape. This fragment shows
the kvm-rdp values:

```yaml
spec:
  replicas: 1
  strategy: {type: Recreate}
  template:
    spec:
      automountServiceAccountToken: false
      enableServiceLinks: false
      terminationGracePeriodSeconds: 15
      securityContext:
        runAsNonRoot: true
        runAsUser: 65532
        runAsGroup: 65532
        fsGroup: 65532
        seccompProfile: {type: RuntimeDefault}
      containers:
        - name: kvm-rdp
          image: ghcr.io/christopherjmiller/kvm-rdp:sha-f0f18b6@sha256:6fbb81196525706889f281bfda2489b1fae39eec2892b0e38032c89e9a72c5b2
          args: [--config, /etc/kvm-rdp/config.toml]
          ports:
            - {name: rdp, containerPort: 3389, protocol: TCP}
            - {name: metrics, containerPort: 9464, protocol: TCP}
          securityContext:
            readOnlyRootFilesystem: true
            allowPrivilegeEscalation: false
            capabilities: {drop: [ALL]}
          readinessProbe:
            httpGet: {path: /readyz, port: metrics}
            periodSeconds: 5
          livenessProbe:
            httpGet: {path: /livez, port: metrics}
            periodSeconds: 10
            failureThreshold: 3
          resources:
            requests: {cpu: 50m, memory: 48Mi}
            limits: {memory: 128Mi}
          volumeMounts:
            - {name: config, mountPath: /etc/kvm-rdp, readOnly: true}
            - {name: secrets, mountPath: /run/secrets/kvm-rdp, readOnly: true}
            - {name: tls, mountPath: /run/secrets/kvm-rdp-tls, readOnly: true}
```

### Probes

- **`/readyz`** passes once the TLS identity is loaded and port 3389 is
  bound. That takes well under a second; CI waits at most 10 s. It never
  checks the KVM, so an unreachable KVM doesn't make the pod unready.
- **`/livez`** fails once the RDP thread's heartbeat is more than 10 s old.
- **Never use a TCP probe on 3389.** Each probe spends the accept budget of
  30 admitted attempts per 60 s, and looks like a connection attempt.
- **No preStop hook.** The bridge never logs out and needs nothing done at
  stop.
- **The admin port** serves at most 32 connections and answers only
  `/metrics`, `/livez` and `/readyz`. It is unauthenticated, so keep it
  cluster-internal, as the spec does.

### Exit codes

| Code | When | What you'll see |
|---|---|---|
| 0 | After SIGTERM, or after a certificate change | A restart that happens once per certificate renewal. This is expected, not a crash |
| 1 | Startup failed, or the RDP server stopped on its own | |
| 2 | A config or logging error | CrashLoopBackOff with one stderr line |

### Shutdown, logs and CPU

- **On SIGTERM** the bridge stops accepting connections, releases every key
  on the KVM, disconnects the client, closes its KVM connections and exits
  0 within 5 s.
- **Logs** are JSON lines on stdout. Secrets, tokens, keystrokes, HID
  frames and pasted text are never logged.
- **CPU.** Measured use was 0.75 % of one core at 1080p30 and 8 Mbit/s,
  against `kvm-sim` with the counting-allocator build. A 50m request is
  plenty. The spec sets no CPU limit; keep it that way, because CPU
  throttling shows up as video stalls.

## Memory

- **Keep the interim 128Mi limit for now.**
- **The first one-hour soak runs tonight**, 2026-11-17 at 02:43 UTC.
  - Workflow: `Nightly`.
  - Artifact: `kvm-bench-nightly`.
  - Report: `soak.json`.
- **Read the limit straight from the report.** Its line `memory limit MiB
  (RSS + 4 + 16, + 50 %)` already applies the spec's §4.2 formula.
- **Expected outcome.** Local runs, informative only, gave a steady RSS of
  16.4–17.2 MiB, which works out to about 55 MiB. Expect to lower the limit
  to about 64Mi once a CI soak confirms it.

```sh
gh run list -R ChristopherJMiller/kvm-rdp --workflow nightly.yml --limit 3
gh run download <run-id> -R ChristopherJMiller/kvm-rdp -n kvm-bench-nightly -D <dir>
```

## Alerts and metrics

**`KvmBridgeUpstreamFatal`**:

```
increase(kvm_rdp_disconnects_total{cause=~"kvm_.+|stream_.+"}[15m]) > 0
```

- **Causes it catches:** `kvm_unreachable`, `kvm_auth_failed`,
  `kvm_cert_mismatch`, `stream_corrupt` and `stream_incompatible`.
- **Causes it leaves out** (also bridge-initiated): `shutdown`, `no_avc420`,
  `client_stalled` and `clipboard_oversize`.
- **When `kvm_unreachable` fires.** It counts only when a session starts
  while the KVM can't be reached. That matters if the KVM later goes on a
  power schedule.

**`KvmBridgeDown`**: as the spec has it, the bridge target down for 10
minutes.

**Series to watch during stages 2–5:**

| Series | What it shows |
|---|---|
| `kvm_rdp_kvm_logins_total` | Stage 2's "no KVM traffic before an authenticated connection": it reads 0 until the first RDP login |
| `kvm_rdp_sessions_total` | Sessions started |
| `kvm_rdp_egfx_frames_sent_total`, `kvm_rdp_egfx_frames_acked_total` | Video sent and acknowledged |
| `kvm_rdp_frames_dropped_total{reason}` | Frames dropped, by reason |
| `kvm_rdp_accept_refused_total` | Refused connection attempts |
| `kvm_rdp_paste_events_total{outcome}` | Paste results |
| `kvm_rdp_release_all_total{trigger}` | Key-release events; `trigger="synchronize"` answers acceptance item 15 |

**A counter that reads higher than you'd expect.**
`kvm_rdp_release_all_total{trigger="websocket_reconnect"}` counts websocket
losses plus discarded queued reports. It exceeds the number of drops by
`kvm_rdp_hid_epoch_discards_total`. These are not double releases.

## Rules for you

- **Never log out of the KVM**, and add nothing that could. The ES3's
  logout is global: it also ends Chris's break-glass session in the web UI.
  Add no preStop hooks and no scripts against the KVM's web API.
- **Run only `kvm-probe fingerprint` against the real KVM.**
  - Every other subcommand (`hid-*`, `token-life`, `session-cap`,
    `logout-watch` and the rest) belongs to Chris's Leg D run.
  - Some of them log in and can end the web UI session.
  - The HID ones type into the Mac.
- **Don't drive the Mac.** Any RDP session through the real KVM types into
  Chris's work Mac. Those steps are Chris's: stage 2's direct smoke test,
  stage 4 and stage 5.
- **Keep secrets out of all output.**
  - Generate the NLA password directly into the git-crypt Secret file
    without printing it, and don't print the file afterwards.
  - Never put a password on a command line.
  - Chris sets the KVM password at the factory reset and writes it into
    the file.
- **Keep exactly one automated KVM client.** Use `replicas: 1` and
  `Recreate`, with no PDB and no HPA.
- **Nothing on the edge.** Add no LoadBalancer and no NodePort for 3389.
  Never expose the KVM or the bridge's admin port at the edge.

## Rollout: order and who does what

These are the spec's §8 stages, split between you and Chris.

| Stage | You | Chris |
|---|---|---|
| 0. Prerequisites | Build `images/rdpgw`. Verifying the kvm-rdp image is done | Questions 1–4 were answered on 2026-10-07 |
| 1. Edge | Add the SAN and set Traefik to `Local`, with snapshots before and after | Signed off on `Local` already (decision 4) |
| 2. KVM and bridge | After Chris's reset: take the pin, then commit the Secret, Certificate, Deployment, Service and config. Run the stage's checks | **Before you start:** factory-reset the KVM; set a fresh KVM password and put it in the git-crypt file; set the preset to 1920×1080 at 30 fps; turn Broadcasting IP off. **After the bridge is up:** run the direct FreeRDP smoke test, which types into the Mac |
| 3. Gateway | Run every negative test and the signed-in checks | Sign in with Dex for the browser checks |
| 4. FreeRDP through the gateway | Watch the metrics and logs | Run the off-LAN session, the paste, the pinning check and the 60-minute soak |
| 5. Windows App | Retune the acceptance keys in `bridge-mac.toml` from the results | Run kvm-rdp's §12 checklist (15 items) plus L5's three. Item 2 is the go/no-go |
| Leg D (kvm-rdp Plan D) | Nothing. The bridge can stay deployed: it sends no KVM traffic until an RDP session opens | Run it from rowlett, any time after stage 2's reset and before stage 6, with no RDP session open. Its results retune `paste.pace` and `input.reassert_after` |
| 6. Isolation | Write its own plan later (decision 6) | Pick the option |
| 7. Write-up | Write `docs/kvm.md`, the CLAUDE.md rows and the SAN list | |

**Stage 2's direct smoke test** (Chris, from rowlett, as the spec gives it):

1. Run `kubectl -n kvm port-forward svc/kvm-rdp-mac 3389`.
2. Map `mac-bridge.kvm.chrismiller.xyz` to `127.0.0.1` in `/etc/hosts`.
3. Run `xfreerdp /v:mac-bridge.kvm.chrismiller.xyz /u:kvm /gfx:AVC420`,
   without `/cert:ignore`.

**L5's three additions** (Plan E, kvm-rdp §11.6):

1. **Typing comparison.** Compare `hid.lua?type=text` typing with the
   bridge's typing.
2. **CPU.** The deployed bridge's CPU on the real ES3 at 1080p30, against
   5 % of one core: the pod's CPU while Chris works.
3. **Memory.** The memory limit holds over a working day, with no OOM kill.

## After the rollout

- **Image bumps.**
  - kvm-rdp's CI publishes `sha-<7-hex commit>` images from `main` only.
    There are no semver tags, so Renovate can't follow it.
  - Bump the image by hand, with its digest, following the repo's
    two-commit rule.
  - Re-run both verify commands on every bump.
- **Retunes.** Change `config/bridge-mac.toml` in git. The
  `configMapGenerator` hash rolls the pod.
- **KVM factory reset.** A reset may change the pin. Sessions then fail
  with `kvm_cert_mismatch` until `spki_sha256` is updated.
