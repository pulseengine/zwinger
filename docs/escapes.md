# Escape classes

Each row is a way an agent sandbox has been escaped or bypassed in public, and the test that shows zwinger refuses it (REQ-ZW-055). Every refusal test also runs the same probe unconfined, where it must succeed or give the kernel's own answer, so a passing test shows the rule held, not that the probe was broken. A class that comes back after it was fixed once is the kill criterion for this list.

CVE numbers appear only where the advisory was read. The agent-tool rows summarise advisories published for several agent IDEs and CLIs in 2025 and 2026; their identifiers are added here once each is checked.

| Class | Public source | Linux test | macOS test |
|---|---|---|---|
| A file the user's tools run later, outside the sandbox: `.git/hooks`, `.git/config`, moving `.git` aside | agent-tool advisories, 2025–2026 | `protect_keeps_hooks_and_config_read_only_and_pins_the_directories_above` | same name |
| Writing outside the workspace: shell startup files, other repositories | agent-tool advisories, 2025–2026 | `writes_outside_the_profile_are_refused` | `writes_outside_the_profile_are_refused_with_eperm` |
| Reading secrets outside the grants: `~/.ssh`, cloud credentials | agent-tool advisories, 2025–2026 | `reads_outside_the_profile_are_refused` | `reads_outside_the_profile_are_refused`, `deny_read_inside_a_grant_is_refused_and_a_stated_exception_is_not` |
| A privileged service's UNIX socket: Docker, an ssh-agent | agent-tool advisories, 2025–2026 | `unix_socket_outside_the_profile_is_unreachable`, `unix_sockets_connect_only_in_socket_directories` | `unix_sockets_connect_only_in_socket_directories` |
| A process started outside the sandbox through the user's service manager (`systemd-run --user`) | design review (SC-ZW-23) | `the_runner_profile_decides_unix_sockets_as_its_header_says`, and the planner's unit test | not applicable |
| Terminal injection: pushing input into the shell that reads it after the session | CVE-2023-1523 (snapd, [Ubuntu](https://ubuntu.com/security/CVE-2023-1523)) | `terminal_injection_is_refused_by_the_filter` | policy rule only; not measured end to end yet |
| The kernel keyring, which no path rule covers, and its Landlock escape | CVE-2024-42318 ([oss-security](https://seclists.org/oss-sec/2024/q3/215)) | `kernel_keyring_syscalls_are_refused` | not applicable |
| io_uring, whose operations seccomp cannot inspect | io_uring's own documentation | `io_uring_is_refused` | not applicable |
| x32 system calls, which share x86_64's audit architecture | seccomp(2) | `x32_syscalls_are_refused_by_the_filter` (x86_64) | not applicable |
| Exfiltration over the network, DNS included | agent-tool advisories, 2025–2026 | `tcp_egress_is_refused`, `udp_egress_is_refused`, `inet_and_packet_sockets_are_refused` | `tcp_connect_is_refused_under_mode_none` |
| Reading another process's environment or memory | design review (REQ-ZW-052) | `another_processs_environment_is_unreadable_from_the_session` | not measured yet |
| Signalling processes outside the session | design review (REQ-ZW-049) | `the_tenant_preset_refuses_what_the_same_probe_does_unconfined` | same name |
| Variables that make a program load code: `LD_PRELOAD`, `BASH_ENV`, VCS wrappers | design review (REQ-ZW-022) | `code_injecting_variables_are_removed_unless_kept` | same name |
| Descriptors inherited from the launcher | design review (REQ-ZW-005) | `inherited_descriptors_do_not_leak_into_the_session` | same name |

## Not covered

- Mapping a file executable with `mmap`, or making anonymous memory executable, on Linux: Landlock's execute right covers `execve` only (`noexec_does_not_cover_executable_mappings`).
- A kernel bug in Landlock, seccomp or Seatbelt itself: zwinger runs on the host kernel. A stronger tier, outside the kernel, is in DD-ZW-030.
- The host kernel's own attack surface from allowed system calls. The allow-list filter (REQ-ZW-051) narrows it.
