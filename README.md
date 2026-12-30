# Linux Security Hardening & Purple Team Validation

I hardened an Ubuntu Server 24.04 lab host with Ansible, tested its SSH service from Kali, validated automated SSH failure detection and firewall blocking, traced authentication attempts in host logs, and assessed the system against the CIS Level 1 Server benchmark.

## Highlights

- **Attack-to-log correlation:** SSH authentication scenarios traced from Kali to Ubuntu security records.
- **Automated SSH detection:** Fail2ban detected three invalid-user attempts and triggered a temporary UFW block, followed by automatic unban.
- **98.32% applicable CIS pass rate:** 352 passed, 6 failed, 0 errors.
- **Ansible validation:** syntax check passed; the latest check-mode run completed with `ok=66 changed=2 unreachable=0 failed=0 skipped=40`. The two changes are check-mode predictions, not applied changes; zero-change idempotence is not claimed for this run.
- **Transparent risk handling:** All six failed benchmark checks are documented in the exception register.

**Skills:** Linux hardening · Ansible · OpenSCAP and CIS · Fail2ban · auditd and log analysis · SSH · PAM · UFW · AppArmor

## Purple Team Validation

Both Kali-originated SSH tests and the Fail2ban detection test used Kali (`192.168.56.20`) against the Ubuntu target (`192.168.56.30`).

| Scenario | Ubuntu evidence | Result |
|---|---|---|
| Login attempt using non-existent user `project2_detection_probe` | SSH journal, authentication log and auditd `USER_LOGIN` failure | Rejected and recorded |
| Login attempt as `annonoymous` using an unauthorised Ed25519 key | SSH connection-closure record and auditd `USER_LOGIN res=failed` | Rejected and recorded |
| Three repeated invalid-user SSH attempts | SSH journal, Fail2ban status and ban/unban events | Detected; source IP temporarily blocked through UFW and automatically unblocked |

Records were correlated using timestamps, source address, account and SSH process information.

For the unauthorised public-key test, the Kali transcript confirms the use of an unauthorised public key. The SSH journal records connection closure during authentication but does not explicitly identify the failed authentication method.

### Evidence

**Invalid-user authentication test**

- Kali transcript: [`kali-invalid-user-ssh.txt`](evidence/validation/ssh-authentication/kali-invalid-user-ssh.txt)
- Ubuntu SSH journal: [`ubuntu-ssh-journal.txt`](evidence/validation/ssh-authentication/ubuntu-ssh-journal.txt)
- Ubuntu authentication log: [`ubuntu-authlog-invalid-user.txt`](evidence/validation/ssh-authentication/ubuntu-authlog-invalid-user.txt)
- Ubuntu audit record: [`ubuntu-invalid-user-audit.txt`](evidence/validation/ssh-authentication/ubuntu-invalid-user-audit.txt)

**Unauthorised public-key test**

- Kali transcript: [`kali-failed-publickey.txt`](evidence/validation/ssh-authentication/kali-failed-publickey.txt)
- Ubuntu audit record: [`ubuntu-failed-publickey-audit.txt`](evidence/validation/ssh-authentication/ubuntu-failed-publickey-audit.txt)

### Fail2ban SSH Detection and Blocking

Fail2ban validation was captured across two separate test sequences.

**First sequence — temporary ban and automatic unban**

Three invalid-user SSH attempts from the Kali host (`192.168.56.20`) were recorded on the Ubuntu target. Fail2ban detected the attempts and temporarily banned the source IP through UFW. The recorded Fail2ban events show the ban at 08:25:45 UTC and automatic unban at 08:26:44 UTC on 30 December 2026.

**Second sequence — subsequent blocking verification**

A separate later sequence recorded three additional invalid-user SSH attempts from the same Kali source IP. The captured Fail2ban status and UFW rules at 09:32:08 UTC show the source IP actively banned.

These captures demonstrate SSH failure detection, temporary firewall blocking, and automatic unban. The two sequences are separate validation captures, not one continuous attack session.

Evidence:
- [Active ban and UFW rule](evidence/validation/fail2ban-ssh/fail2ban-active-ban-evidence.txt)
- [Kali attack transcript](evidence/validation/fail2ban-ssh/kali-attack-test.txt)
- [Fail2ban status](evidence/validation/fail2ban-ssh/fail2ban-status.txt)
- [SSH failure events](evidence/validation/fail2ban-ssh/ssh-failures.txt)

**Scope:** Validation demonstrates SSH authentication event collection, cross-source correlation, and automated repeated-failure detection with Fail2ban. Three invalid-user attempts triggered a temporary UFW block of the Kali source IP, followed by automatic unban. SIEM integration, centralized alerting and full incident response are outside this lab's scope.

## Benchmark Results

**Benchmark:** CIS Ubuntu Linux 24.04 LTS Level 1 Server  
**Scanner:** OpenSCAP 1.3.9  
**Security content:** SCAP Security Guide 0.1.84  
**Assessment:** Privileged evaluation

| Pass | Fail | Error | Not applicable | Not checked | Not selected |
|---:|---:|---:|---:|---:|---:|
| 352 | 6 | 0 | 49 | 0 | 242 |

The 242 not-selected results are taken from the completed 30 December 2026 assessment summary. The retained console log independently records 407 evaluated results: 352 passed, 6 failed, and 49 not applicable.

The applicable pass rate is calculated from passed and failed results only:

**352 / (352 + 6) × 100 = 98.32%.**
**Assessment date:** 2026-12-30

**AppArmor evidence date:** The profile-state and unconfined-profile inventories were captured on 29 December 2026. They document that system-state snapshot and are not a 30 December remeasurement.

**Published assessment:** The authoritative assessment is the completed 30 December 2026 run. It records 352 passed, 6 failed, 49 not applicable, and 242 not selected. The applicable-rule pass rate is 98.32%.

**SCE rule handling:** The rule `sysctl_net_ipv4_conf_all_accept_redirects` was excluded using `--skip-rule` after its SCE integration stalled during the full assessment. It is recorded as `notselected`, not as a passing benchmark result. The embedded SCE check was subsequently executed independently and returned its configured PASS code (101), confirming the expected configuration and runtime value. This independent result does not change the benchmark result. The earlier 29 December assessment had recorded this rule as passing; that result is superseded by the 30 December assessment.

**Exit status:** OpenSCAP returned status 2 because the completed assessment contains six failed rules and zero unknown results. This is the compliance-evaluation result, not a scan execution failure. The six failed checks are documented as exceptions.

**Published evidence:** [OpenSCAP console log](evidence/openscap/assessment-2026-12-30/oscap-console.log) · [Independent SCE check](evidence/openscap/assessment-2026-12-30/sce-independent-pass.log). The raw XML, ARF and HTML reports are intentionally not included in this public release because the original reports contained sensitive system authentication data.

**Applicable-rule pass rate:**

`352 / (352 + 6) × 100 = 98.32%`

The six retained failures concern AppArmor profile coverage and native nftables requirements. UFW remains the intended firewall manager.

These failures are documented exceptions, not successful benchmark results.

See the [OpenSCAP exception register](evidence/openscap/exception-register.md) for each finding's rationale, residual risk, compensating controls and review conditions.

## Lab Architecture

| Component | Configuration |
|---|---|
| Controller and attacker | Kali Linux — `192.168.56.20` |
| Target | Ubuntu Server 24.04.5 LTS — `192.168.56.30` |
| Target hostname | `ubuntu` |
| Network | Host-only for testing; NAT for required outbound traffic |
| Hypervisor | Oracle VirtualBox |
| Automation | Ansible |

Automation was performed against an updated clone of the clean pre-lab Ubuntu snapshot. The original hardened VM was preserved.

## Security Controls

| Area | Implemented configuration |
|---|---|
| SSH | Public-key authentication, restricted users, root login disabled, forwarding disabled, authentication attempt limits and verbose authentication logging |
| Authentication | PAM password quality, password history, account lockout and sudo policy |
| Firewall | UFW default-deny incoming and outgoing policies with explicit required allowances |
| SSH abuse protection | Fail2ban SSH jail with a three-failure threshold and temporary UFW blocking |
| Network and kernel | Source-route and redirect protections, reverse-path filtering, martian logging, ASLR and restricted core dumps |
| System protection | AppArmor with selected profiles enforcing, GRUB protection and `/tmp` mounted with `nosuid,nodev,noexec` |
| Monitoring | auditd rules for authentication, identity and security-related events |
| Integrity | AIDE installed and initialised with a database |

UFW is the sole intended firewall manager. Its use of the kernel's nftables backend does not mean that the separately managed native nftables service and ruleset requirements are satisfied.

Validation included Ansible syntax and check-mode runs, reboot-persistence checks and independent verification of effective settings.

## Repository Structure

```text
.
├── README.md
├── ansible.cfg
├── requirements.yml
├── inventory/
│   └── hosts.example.ini
├── playbooks/
│   ├── harden-all.yml
│   └── ...
├── roles/
│   ├── ssh/
│   ├── audit/
│   ├── firewall/
│   ├── fail2ban/
│   ├── sysctl/
│   ├── apparmor/
│   ├── permissions/
│   ├── pam/
│   ├── grub/
│   ├── sudo/
│   ├── aide/
│   ├── filesystems/
│   └── benchmark_fixes/
├── scripts/
│   └── verify.sh
└── evidence/
    ├── openscap/
    │   ├── apparmor-profile-states.txt
    │   ├── apparmor-unconfined-profiles.txt
    │   ├── exception-register.md
    │   ├── firewall-backend.txt
    │   ├── network-listeners.txt
    │   ├── assessment-2026-12-30/
    │   │   ├── oscap-console.log
    │   │   └── sce-independent-pass.log
    │   └── ufw-after-reboot.txt
    └── validation/
        ├── ssh-authentication/
        │   ├── kali-invalid-user-ssh.txt
        │   ├── ubuntu-invalid-user-audit.txt
        │   ├── ubuntu-ssh-journal.txt
        │   ├── ubuntu-authlog-invalid-user.txt
        │   ├── kali-failed-publickey.txt
        │   └── ubuntu-failed-publickey-audit.txt
        └── fail2ban-ssh/
            ├── fail2ban-events.txt
            ├── fail2ban-status.txt
            ├── ssh-failures.txt
            └── ufw-ban.txt
```

## Reproducing the Lab

### 1. Clone the repository

```bash
git clone https://github.com/YOUR_USERNAME/NEW_REPOSITORY.git
cd linux-security-hardening-purple-team
```

### 2. Prerequisites

- Kali Linux controller with Ansible installed.
- Ansible collections `community.general` and `ansible.posix` (install using the command below).
- Ubuntu Server 24.04.5 LTS target reachable over SSH.
- A dedicated SSH key for the Ansible account.
- `grub-mkpasswd-pbkdf2` and `ansible-vault` available on the controller.

Install the required Ansible collections from the repository root:

```bash
ansible-galaxy collection install -r requirements.yml
```

### 3. Configure the inventory

Copy the example inventory and edit it for your target:

```bash
cp inventory/hosts.example.ini inventory/hosts.ini
```

Update `ansible_host`, `ansible_user`, `ansible_ssh_private_key_file` and `ansible_python_interpreter` to match your environment. The live `inventory/hosts.ini` is intentionally excluded from version control.

### 4. Configure the vaulted GRUB password hash

The GRUB role requires the variable `vault_grub_password_hash`. Generate a PBKDF2 hash interactively:

```bash
grub-mkpasswd-pbkdf2
```

Create the encrypted group-vars file:

```bash
mkdir -p inventory/group_vars/ubuntu_test
ansible-vault create inventory/group_vars/ubuntu_test/vault.yml
```

In the editor opened by Ansible Vault, add the generated hash:

```yaml
---
vault_grub_password_hash: 'PASTE_THE_GENERATED_PBKDF2_HASH_HERE'
```

Save and close the editor. Choose and retain a strong Ansible Vault password. Do not commit a plaintext vault file, the Vault password, or the generated hash outside the encrypted vault file. The encrypted `vault.yml` is excluded from Git.

### 5. Validate and apply

From the repository root, first check connectivity:

```bash
ansible ubuntu_test -m ping
```

Review the proposed changes, then apply the hardening:

```bash
ansible-playbook playbooks/harden-all.yml --check --ask-vault-pass -K
ansible-playbook playbooks/harden-all.yml --ask-vault-pass -K
```

Ansible prompts for the Vault password and the target's sudo password. Review the playbook and adapt role defaults and firewall allowances before using this lab configuration on a different host. The `benchmark_fixes` role also blocks the `usb-storage` kernel module; this can prevent USB mass-storage devices from working. Remove or adapt that control if removable storage is required. The published inventory example reflects the original isolated VirtualBox lab, not a universal production configuration.

## Limitations and Next Steps

| Limitation | Next step |
|---|---|
| Only a limited number of SSH authentication scenarios tested | Test additional authentication and attack scenarios and correlate their events |
| No SIEM or centralized alerting integration | Extend the lab with centralized log collection and alert correlation |
| AppArmor enforcement is selective: 23 profiles enforced, 4 in complain mode and 90 unconfined | Review profile coverage and validate enforcement for exposed services |
| Scheduled AIDE checks not demonstrated | Configure scheduled integrity checks and retain their results |
| Six CIS checks remain failed | Review exceptions periodically and after relevant configuration changes |
| Virtualised lab, not production | Validate the controls in a representative production-like environment before deployment |
