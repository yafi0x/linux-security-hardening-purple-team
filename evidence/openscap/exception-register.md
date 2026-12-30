# Project 2 — OpenSCAP Exception Register

## Assessment

- Target: Ubuntu Server 24.04.5 LTS
- Benchmark: CIS Level 1 Server
- OpenSCAP: 1.3.9
- Security Content: SSG 0.1.84
- Assessment date: 2026-12-30
- Applicable pass rate: 98.32%
- Passed: 352
- Failed: 6
- Errors: 0
- Not applicable: 49
- Not checked: 0
- Not selected: 242
- Remaining rule severity: Medium (all six)

**Published assessment:** The authoritative assessment is the completed 30 December 2026 run. It records 352 passed, 6 failed, 49 not applicable, and 242 not selected.

**SCE rule handling:** The rule `sysctl_net_ipv4_conf_all_accept_redirects` was excluded using `--skip-rule` after its SCE integration stalled during the full assessment. It is recorded as `notselected`, not as a passing benchmark result. The embedded SCE check was subsequently executed independently and returned its configured PASS code (101), confirming the expected configuration and runtime value. This independent result does not change the benchmark result. The earlier 29 December assessment had recorded this rule as passing; that result is superseded by the 30 December assessment.

**Exit status:** OpenSCAP returned status 2 because the completed assessment contains six failed rules and zero unknown results. This is the compliance-evaluation result, not a scan execution failure. The six failed rules are documented below as exceptions.

**Authoritative assessment artifacts:** [30 December assessment directory](assessment-2026-12-30/)

---

## EX-01 — AppArmor profile confinement

**Evidence date:** The AppArmor profile-state and unconfined-profile inventories referenced below were captured on 29 December 2026. They are contextual system-state evidence, separate from the 30 December benchmark assessment.


**Rule:** `all_apparmor_profiles_in_enforce_complain_mode`

**Severity:** Medium

**Why it fails:**
The benchmark expects every loaded AppArmor profile to be in
enforce or complain mode. The system has 90 profiles in
unconfined mode. The inventory includes desktop applications,
browsers, container tools and utilities. Vendor-provided
profiles explicitly marked unconfined were preserved rather
than indiscriminately forced into enforcement.

**Risk remaining:**
Applications without effective AppArmor confinement have less
mandatory-access-control protection if compromised.

**What reduces the risk:**
- AppArmor kernel module is loaded and service is active.
- 23 profiles are enforced and four are in complain mode.
- rsyslogd is running under an enforced profile.
- UFW restricts inbound network access.
- Only SSH is externally bound; DNS and mail listeners are
  loopback-only, and DHCP is bound to the NAT interface.
- The unconfined profile inventory is preserved as evidence.

**When to revisit:**
Review after installing or enabling network-facing services,
adding applications that process untrusted input, or changing
AppArmor profiles. Assess individual profiles for safe
enforcement rather than applying blanket enforcement.

**Evidence:**
- [`apparmor-profile-states.txt`](apparmor-profile-states.txt)
- [`apparmor-unconfined-profiles.txt`](apparmor-unconfined-profiles.txt)
- [`network-listeners.txt`](network-listeners.txt)
- [`ufw-after-reboot.txt`](ufw-after-reboot.txt)

---

## EX-02 — Native nftables service

**Rule:** `service_nftables_enabled`

**Severity:** Medium

**Why it fails:**
The benchmark expects the native nftables service to be
enabled. This system deliberately uses UFW as its firewall
management interface instead.

**Risk remaining:**
Firewall protection depends on UFW starting correctly and
retaining its intended configuration.

**What reduces the risk:**
- UFW is enabled and active.
- Incoming and outgoing default policies are deny.
- Routed traffic is disabled.
- SSH is restricted to the Kali lab source address.
- Required network traffic is explicitly allowed.
- Ansible manages the firewall configuration.
- UFW remained enabled and active after reboot.

**When to revisit:**
If UFW becomes inactive, the firewall architecture changes,
new interfaces or services are introduced, or policy requires
native nftables.

**Evidence:**
- [`ufw-after-reboot.txt`](ufw-after-reboot.txt)
- [`oscap-console.log`](assessment-2026-12-30/oscap-console.log)

---

## EX-03 — Permanent native nftables rules

**Rule:** `nftables_rules_permanent`

**Severity:** Medium

**Why it fails:**
The benchmark expects persistent native nftables rules.
Firewall policy is persisted through UFW instead.

**Risk remaining:**
A UFW configuration or startup failure could leave the
intended firewall policy unapplied.

**What reduces the risk:**
- UFW is the selected persistent firewall manager.
- The active rules were inspected after deployment.
- UFW service enablement and active policy were confirmed
  after reboot.
- Expected default policies and firewall rules survived
  system startup.
- Ansible manages the firewall configuration.

**When to revisit:**
After UFW upgrades, firewall configuration changes,
service failures, or migration to native nftables.

**Evidence:**
- [`ufw-after-reboot.txt`](ufw-after-reboot.txt)
- [`firewall-backend.txt`](firewall-backend.txt)
- [`oscap-console.log`](assessment-2026-12-30/oscap-console.log)

---

## EX-04 — Native nftables loopback rules

**Rule:** `set_nftables_loopback_traffic`

**Severity:** Medium

**Why it fails:**
The benchmark checks for native nftables loopback rules.
This system implements loopback policy through UFW.

**Risk remaining:**
Loopback protections could be weakened if corresponding
UFW rules are removed or the firewall is disabled.

**What reduces the risk:**
- Explicit IPv4 and IPv6 UFW loopback allow rules exist.
- Explicit inbound denial rules for 127.0.0.0/8 and ::1 exist.
- The exact UFW loopback benchmark SCE check passed.
- Ansible manages these rules.
- The rules were confirmed after reboot.

**When to revisit:**
If UFW loopback rules change, the firewall manager changes,
or targeted loopback validation fails.

**Evidence:**
- [`ufw-after-reboot.txt`](ufw-after-reboot.txt)
- [`oscap-console.log`](assessment-2026-12-30/oscap-console.log)

---

## EX-05 — Native nftables table configuration

**Rule:** `set_nftables_table`

**Severity:** Medium

**Why it fails:**
The benchmark expects a native nftables table configuration.
The system uses UFW with the iptables-nft compatibility
backend rather than independently administered native tables.

**Risk remaining:**
Another tool or service could introduce conflicting firewall
rules or cause configuration drift.

**What reduces the risk:**
- UFW is the sole intended firewall manager.
- Native nftables service management is not enabled.
- `iptables --version` reports `nf_tables`, confirming
  the compatibility backend.
- Active UFW rules were inspected.
- Ansible manages firewall changes through UFW.

**When to revisit:**
Before introducing another firewall manager, container
networking stack, or independently managed native nftables
configuration.

**Evidence:**
- [`firewall-backend.txt`](firewall-backend.txt)
- [`ufw-after-reboot.txt`](ufw-after-reboot.txt)
- [`oscap-console.log`](assessment-2026-12-30/oscap-console.log)

---

## EX-06 — UFW package removal

**Rule:** `package_ufw_removed`

**Severity:** Medium

**Why it fails:**
The benchmark expects UFW to be absent. This directly
conflicts with the deliberate choice to use UFW as the
system's firewall manager.

**Risk remaining:**
The system does not meet this particular benchmark
expectation. Incorrect UFW configuration could weaken
firewall protection.

**What reduces the risk:**
- UFW is deliberately retained as the sole firewall manager.
- Default incoming and outgoing policies are deny.
- Required traffic is explicitly allowed.
- Ansible automates firewall configuration.
- Targeted UFW benchmark checks passed.
- Firewall policy survived reboot.

**When to revisit:**
If the firewall architecture is migrated to native nftables
or a client or policy explicitly requires
UFW removal.

**Evidence:**
- [`ufw-after-reboot.txt`](ufw-after-reboot.txt)
- [`firewall-backend.txt`](firewall-backend.txt)
- [`oscap-console.log`](assessment-2026-12-30/oscap-console.log)

---

## Exception review policy

Reassess exceptions:
- After significant OS or security-policy upgrades.
- After installing or enabling new services.
- After firewall or AppArmor architecture changes.
- Before production deployment.
- Whenever a relevant benchmark rule changes.

Retain an exception only after verifying its original failure,
remaining risk, compensating controls, and revisit condition.
