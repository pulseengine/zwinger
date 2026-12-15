# Endpoint Security spike: runbook (zwinger#67)

`es_spike` answers one question: does `es_new_descendants_client` (macOS 27) confine one process
tree well enough to become zwinger's macOS backend? It needs Apple's
`com.apple.developer.endpoint-security.client` entitlement. With Apple's grant, build it signed
(part 0). Without it, run it in a throwaway macOS 27 VM where SIP and AMFI are relaxed (part 1).
Do not relax them on a Mac you use.

On a normal Mac the ad-hoc-signed binary is killed at start (`Killed: 9`, exit 137): AMFI refuses
the restricted entitlement. An unsigned build reports `not entitled` and exits 70. Both are the
expected refusals, not bugs.

## 0. On your own Mac, with Apple's grant

With the entitlement assigned to the team, no VM and no relaxed SIP or AMFI are needed. A
restricted entitlement is honoured only with a provisioning profile, and macOS reads the profile
only from inside an app bundle, so the signed build is `es_spike.app`.

1. In the Apple Developer portal, Certificates, Identifiers & Profiles:
   - **Devices:** register this Mac by its Provisioning UDID
     (`system_profiler SPHardwareDataType | grep "Provisioning UDID"`), if it is not listed.
   - **Identifiers:** a new App ID, explicit bundle ID `eu.pulseengine.zwinger.es-spike`, with
     the Endpoint Security capability (under Capability Requests or Additional Capabilities,
     where the granted capabilities appear).
   - **Profiles:** a new macOS App Development profile for that App ID, with your Apple
     Development certificate and this Mac. Download it as
     `bridge/spike/es_spike.provisionprofile` (ignored by git).
2. The signing identity: `security find-identity -v -p codesigning` lists it, for example
   `Apple Development: Your Name (ABCDE12345)`. Xcode, Settings, Accounts creates one if none
   is listed.
3. Build and run:

   ```sh
   cd zwinger/bridge/spike
   ./build.sh es_spike.provisionprofile "Apple Development: Your Name (ABCDE12345)"
   ./es_spike.app/Contents/MacOS/es_spike check
   ```

   The script takes the entitlements from the profile and refuses a profile without the
   Endpoint Security entitlement or with a wildcard App ID. `Killed: 9` at start means AMFI
   did not accept the profile: the Mac is not in it, the certificate is not, or the bundle ID
   differs.

**Safety on a Mac you use.** `es_spike` is not a system extension and installs nothing. Its
client is `es_new_descendants_client`, which sees only the processes `es_spike` itself starts: the
rest of the Mac sends it no events and cannot be slowed by it. An open it does not answer is
denied after one second (`ES_DEADLINE_MISS_MODE_FAIL_CLOSED`, check 6), and only within that
tree. The off switch is to end the process (Ctrl-C, or `pkill es_spike`). The client goes with
it, and Endpoint Security then stops deciding for that tree.

Then continue with parts 2 and 3, running `./es_spike.app/Contents/MacOS/es_spike` wherever they
say `./es_spike`. Bluetooth (check 4) can be checked on this Mac.

## 1. A macOS 27 VM

1. Create a macOS 27.2 virtual machine on an Apple silicon Mac (UTM, or any tool built on
   Apple's Virtualization framework) and finish the setup assistant with a local user.
2. Boot the VM into recovery (in UTM: hold the power button at start, or choose recovery boot),
   open Terminal and run:

   ```sh
   csrutil disable
   nvram boot-args="amfi_get_out_of_my_way=1"
   ```

   The second line lets an ad-hoc signature carry a restricted entitlement. Restart.
3. In the VM: `xcode-select --install`, then copy the zwinger repository in (or `git clone`).

## 2. Build and run the automated checks

```sh
cd zwinger/bridge/spike
./build.sh
./es_spike check
```

No root is needed: the descendants client needs only the entitlement. Paste the whole output
into zwinger#67. Each line is PASS or FAIL with what was seen:

| Line | What it shows | Control |
|---|---|---|
| `1 detached descendant` | a grandchild that detaches (perl's `POSIX::setsid`, its parent exits, launchd adopts it) is still confined | the same detach writing into an allowed directory |
| `1a`..`1e` | append, create, rename out, hard link out and unlink in the denied tree are refused | the same operation in the allowed tree |
| `read deny` | a file under a read-denied directory cannot be opened and the directory cannot be listed; `stat` is not an open and stays allowed | a file in the allowed tree reads |
| `read deny: link out`, `rename out`, `clone out`, `copyfile out`, `clone parent out`, `rename parent out` | a read-denied file does not become readable in the allowed tree by hard link, rename, `clonefile` or copy, nor by moving or cloning its parent directory whole | the same operation inside the allowed tree |
| `5 denial logged, session runs` | a refused write is logged and the next command still runs | |
| `6 fail closed at deadline` | an open the client never answers is denied after the 1 s deadline, not allowed | an answered open in the same directory |
| `exec deny` | a denied executable does not run | `/usr/bin/true` runs |
| `mach lookup deny` | a descendant's `bootstrap_look_up` of `com.apple.SecurityServer` fails when the lookup is denied; the line counts the lookup events seen | the same lookup allowed |
| `INFO latency` | time added per open by the client | the same 2000 opens before the client existed |

## 3. Manual checks with `es_spike run`

`es_spike run [--log FILE] [--show-lookups] [--deny-read DIR]... [--deny-write DIR]... [--deny-exec PATH]... [--deny-service NAME]... -- CMD`
confines CMD and every process it starts, and prints each denial.

- **Keychain (check 2):**

  ```sh
  security add-generic-password -s zwinger-spike -a spike -w hello
  ./es_spike run -- security find-generic-password -s zwinger-spike -w        # prints hello
  ./es_spike run --deny-service com.apple.SecurityServer -- \
      security find-generic-password -s zwinger-spike -w                      # must fail
  ```

  Then an agent's own login: `./es_spike run --deny-write ~/.ssh -- <the agent command>`, log in,
  and note whether its keychain-backed login works.
- **Remote control (check 3):** in the same `es_spike run` session, connect the agent's remote
  control from another device and note whether it connects.
- **Bluetooth (check 4):** a VM usually has no Bluetooth, so this waits for a real Mac with
  Apple's grant:
  `./es_spike run -- system_profiler SPBluetoothDataType` must work, and with
  `--deny-service com.apple.bluetoothd` the Bluetooth part must be empty or fail.

Report each manual check as worked / failed, with the denial lines `es_spike` printed.

## 4. Afterwards

Delete the VM, or restore SIP and AMFI in recovery (`csrutil enable`, `nvram -d boot-args`).
The decision on #67 follows from the results: all automated checks passing and an acceptable
latency make Endpoint Security the macOS backend for v0.3, with Seatbelt kept as the fallback.
