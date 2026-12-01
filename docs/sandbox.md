# Workspace sandbox

In **Settings → Open Terminal → Sandbox**, turn on **Enable sandbox**, choose an
existing local folder, then select **Apply and restart**. Wait for **Sandbox active**
before giving the agent work. Existing installations start with this option off.

All Open WebUI connections share the selected folder. Open Terminal and commands
it launches can read, change, and delete files there. They also receive private
temporary storage and read access to required program files. Other personal files
are outside the sandbox's allowed paths. This is access control, not a backup or
an undo feature.

Sandboxed commands run offline by default. Enable **Network access** to allow
outbound internet connections, then select **Apply and restart**. The workspace
restrictions remain in force. Incoming network connections remain blocked;
Windows also blocks private-network and host-loopback traffic. On macOS, outbound
connections can reach local-network and host services as well. Network requests
can send workspace data, and filesystem restrictions do not control what a
reachable service can do on the agent's behalf.

Browser automation, desktop control, and the direct HTTP endpoint remain disabled
regardless of the network toggle. Tether itself still connects to Open
WebUI and forwards authenticated requests through a local IPC endpoint. Previous
browser, desktop, and HTTP preferences are retained for when sandboxing is off.
The separately labelled **Host shell (unrestricted)** is a user-operated shell and
does not run inside this sandbox.

If the device, filesystem, or launch checks cannot enforce the policy, Open Terminal
stays stopped. Tether never silently starts an unrestricted replacement. The UI
distinguishes an enabled setting from an active, verified process.

## Supported mechanisms

| Platform | Enforcement                                        | Availability                                                                                                      |
| -------- | -------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------- |
| macOS    | Seatbelt applied before Python starts              | Requires a working system `sandbox-exec`; each launch runs containment checks                                     |
| Linux    | Not available                                      | Tether remains available on Linux without workspace sandboxing                                                    |
| Windows  | MXC ProcessContainer with native filesystem denial | Requires the SDK's BaseContainer, filesystem-deny, and UI capabilities; no administrator setup or weaker fallback |

No Docker, Podman, WSL, VM image, or separately installed container engine is
required. Unsupported Windows devices report that sandboxing is unavailable.
Linux does not include a sandbox backend. If an enabled sandbox setting is copied
to Linux, Open Terminal stays stopped until the user explicitly disables it.

Use a dedicated folder on a local APFS/HFS+ or fixed NTFS volume. Home roots, filesystem roots, Tether's own files, network locations,
outward/broken symlinks, hard links, nested mounts, and special files are rejected.
Validation and operating-system enforcement both matter: a directory picker alone
does not provide containment.

## Changes and process lifetime

Applying a changed workspace or network permission disconnects the old Open Terminal services, cancels
pending starts, stops their process groups or containers, cleans up temporary
storage, saves the setting, and starts fresh services. A policy revision prevents
a stale service from being exposed after a change. Failed cleanup blocks further
starts instead of reusing uncertain state.

Seatbelt is inherited by descendants but has no container-wide termination handle.
A macOS command that detached from its process group can outlive the Open Terminal
service and retain its **original** workspace access. Restarting Tether alone is
not proof that such a command exited. Stop those commands, or reboot, when complete
revocation of an old workspace is required. Programs launched before sandboxing
was enabled can likewise retain their original access. On macOS, the **Apply and
restart** button explains this in a tooltip when a change removes access.

Normal shutdown removes session storage. An application or machine crash can leave
temporary directories behind; there is no automatic crash-recovery garbage
collector. Workspace files persist. A malicious host application or administrator
changing mounts, links, or workspace contents concurrently is outside this threat
model. Sandboxing also does not prevent destructive actions within the workspace
or resource exhaustion.

## Build and verification

Use Node 24.21 or later. macOS uses its system sandbox facility. Windows packages
include the pinned MXC SDK's matching native binaries with their original Microsoft
signatures. Release CI signs the Tether installer. No Linux sandbox binaries or
libraries are bundled.

Run `npm run lint`, `npm run format:check`, and `npm run build`.
These checks do not establish native containment. Before release, verify sandbox
behavior on supported macOS and Windows devices and test the signed installers.

The Windows policy uses explicit volume-root denials with narrower grants to
counter implicit application-package access. See Microsoft's
[filesystem policy and overlap rules](https://github.com/microsoft/mxc/blob/main/docs/schema.md#filesystem-policy).
Keep the startup checks when updating the SDK or OS support.
The Windows policy sets `ui.disable: false`.
With `ui.disable: true`, `user32.dll` initialization fails, which breaks `ctypes` (loaded through `ole32.dll`) and therefore Open Terminal's CLI. The startup check imports `ctypes` to catch a regression. The container still cannot read clipboard contents, inject input, enumerate other applications' windows, or send messages to them. It can create windows on the user's desktop and observe clipboard metadata such as available formats.
Windows sandbox endpoints use the `LOCAL` named-pipe namespace because ordinary
names have a [reported ProcessContainer namespace mismatch](https://github.com/microsoft/mxc/issues/1706).
Host-to-container IPC must pass the startup readiness check before any service is exposed.
