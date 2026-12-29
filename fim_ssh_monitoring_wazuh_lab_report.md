# SSH Authentication Monitoring and File Integrity Detection with Wazuh

## Overview

This lab demonstrates an end-to-end attack-and-detection workflow inside a virtual Security Operations Center (SOC) environment. The lab setup consists of two virtual machines on the same `10.0.2.0/24` local network: a Kali Linux virtual machine (`10.0.2.15`) serving as the victim host with Wazuh installed for security monitoring, and a separate virtual machine (`10.0.2.10`) serving as the attacker.

The objective of the exercise is to simulate a realistic intrusion lifecycle from the separate attacker VM against the Kali Linux victim, from initial reconnaissance through post-exploitation file tampering, and then verify how Wazuh—installed on the victim Kali machine—detects and records each stage using its authentication rules and File Integrity Monitoring (FIM) engine.

| Phase | Lab Activity | MITRE ATT&CK Mapping |
| ----- | ----- | ----- |
| Reconnaissance | Host discovery (`nmap -sn`) and port scanning (`nmap`) on `10.0.2.0/24` | Network Service Discovery (`T1046`) |
| Credential Access | Manual SSH password-guessing attempts against port `22/tcp` | Brute Force: Password Guessing (`T1110.001`) |
| Initial Access | Successful SSH login using unchanged default credentials (`kali`/`kali`) | Valid Accounts: Default Accounts (`T1078.001`) |
| Impact | Unauthorized read and overwrite of `/home/kali/fim_test/secret.txt` | Data Manipulation: Stored Data Manipulation (`T1565.001`) |

### Lab Environment Summary

| Component | Details |
| ----- | ----- |
| Network Subnet | `10.0.2.0/24` (Netmask `255.255.255.0`) |
| Attacker VM Interface & IP | `enp0s17` — `10.0.2.10` |
| Victim Host IP | `10.0.2.15` (Kali Linux with Wazuh installed; SSH open on `22/tcp`) |
| Monitoring Platform | Wazuh Manager & Dashboard (`manager.name: kali`, `agent.id: 000`) |
| Monitored Target File | `/home/kali/fim_test/secret.txt` (FIM `realtime` mode) |

## Section 1: Baseline

Before starting any reconnaissance or attack activity, the Wazuh Threat Hunting dashboard on the victim Kali machine was checked to establish a clean baseline. With the dashboard scoped to the monitored host (`manager.name: kali`), both **Authentication failure** and **Authentication success** counters stood at `0` (with `0` Level 12 or above alerts). Recording this starting state ensures that every authentication alert observed later in the lab can be attributed directly to the simulated attack.

![Screenshot S1](screenshots/s1.png)

*Caption (S1): Wazuh Threat Hunting dashboard prior to the attack, showing zero authentication failures and zero authentication successes to establish a clean baseline.*

## Section 2: Reconnaissance and Attack (Attacker Side)

### Host Discovery and Service Enumeration

The attack phase began on the separate attacker VM by verifying its network configuration using `ifconfig enp0s17`, confirming the assigned IP address `10.0.2.10` on the `10.0.2.0/24` subnet. Next, a ping sweep (`nmap -sn 10.0.2.0/24`) was executed from the attacker VM to discover active hosts on the network, identifying the victim Kali machine (with Wazuh installed) at `10.0.2.15`. A subsequent port scan (`nmap 10.0.2.15`) revealed that port `22/tcp` (`ssh`)—along with `443/tcp` (`https`)—was open on the victim host, presenting SSH as a viable entry vector.

![Screenshot S2](screenshots/s2.png)

*Caption (S2): Attacker terminal output showing `ifconfig enp0s17` (`10.0.2.10`), an `nmap -sn 10.0.2.0/24` ping sweep discovering `10.0.2.15`, and a port scan confirming SSH (`22/tcp`) is open.*

### Connectivity Verification and SSH Brute-Force Attack

From the separate attacker VM (`10.0.2.10`), a `ping` test to the victim Kali machine (`10.0.2.15`) confirmed stable network reachability with 4 packets transmitted, 4 received, and `0%` packet loss. The attacker then performed six manual SSH login attempts (`ssh kali@10.0.2.15`). The first five attempts failed with `Permission denied` errors across two SSH sessions, while the sixth attempt succeeded.

Critically, access was gained using the default Kali Linux credentials (`kali` as both username and password). Leaving default credentials unchanged on an exposed remote-access service is a **critical security vulnerability**, as attackers routinely test default username-and-password pairs before resorting to larger wordlists.

![Screenshot S3](screenshots/s3.png)

*Caption (S3): Ping test returning four successful packets to `10.0.2.15`, followed by five failed SSH login attempts and a successful sixth login using the unchanged default `kali`/`kali` credential.*

### Post-Exploitation Discovery and Unauthorized File Access

After gaining SSH shell access to the victim Kali machine as `kali`, the attacker checked the current working directory (`pwd` returning `/home/kali`) and listed its contents (`ls`), locating a directory named `fim_test`. Navigating into the directory (`cd fim_test`) and listing its contents revealed a file named `secret.txt`. Reading the file with `cat secret.txt` exposed its original contents, which included a placeholder name (`Rohith Ratnakaran`) and a fake social media password (`123345`).

![Screenshot S4](screenshots/s4.png)

*Caption (S4): Attacker shell session running `pwd`, `ls`, `cd fim_test`, `ls`, and `cat secret.txt` to inspect the original contents containing the fake name and social media password.*

### File Tampering

To simulate post-exploitation data manipulation, the attacker overwrote `secret.txt` using an `echo` command with the single greater-than (`>`) redirect operator:

```bash
echo "hello,rohith your system is been compromised,you are hacked" > secret.txt
```

Running `cat secret.txt` immediately afterward confirmed that the original contents had been completely replaced with the compromise message.

![Screenshot S5](screenshots/s5.png)

*Caption (S5): Attacker overwriting `secret.txt` with a compromise message using `echo` and the `>` redirect operator, then verifying the modified content with `cat`.*

## Section 3: Detection (Victim and SOC Side)

### Authentication Failure Overview and Rule Filtering

On the victim Kali machine, the Wazuh SOC dashboard was opened after the intrusion. The **Threat Hunting** overview filtered on `Authentication failure` recorded **16 total authentication failures** (spanning Rule Levels 5 and 10), mapped to the MITRE ATT&CK techniques **Password Guessing**, **SSH**, and **Brute Force**.

![Screenshot S6](screenshots/s6.png)

*Caption (S6): Wazuh Threat Hunting dashboard registering 16 total authentication failures generated during the SSH login attempts.*

Filtering the dashboard further by `rule.mitre.technique: Password Guessing` and `rule.mitre.technique: SSH` narrowed the view to **6 relevant authentication failures** directly tied to the SSH password-guessing activity.

![Screenshot S7](screenshots/s7.png)

*Caption (S7): Threat Hunting dashboard filtered to Password Guessing and SSH rule categories, isolating 6 authentication failures tied directly to the attack.*

Removing the failure-only filter displayed the combined **Threat Hunting** view, showing all **16 authentication failures** alongside the recorded **authentication success** events (20 total in the 24-hour window, 236 total alerts), with MITRE ATT&CK tags covering Valid Accounts, Password Guessing, SSH, Brute Force, and Stored Data Manipulation.

![Screenshot S8](screenshots/s8.png)

*Caption (S8): Combined Wazuh Threat Hunting dashboard displaying both the 16 authentication failures and recorded authentication success events.*

### Expanded Authentication Event Logs

Opening the **Events** tab provided a chronological breakdown of the alerts. The failure-filtered view (16 hits) captured repeated `sshd: authentication failed.` (Rule `5760`, Level 5), `unix_chkpwd: Password check failed.` (Rule `5557`, Level 5), `PAM: User login failed.` (Rule `5503`, Level 5), and an escalated `syslog: User missed the password more than one time` (Rule `2502`, Level 10).

![Screenshot S9](screenshots/s9.png)

*Caption (S9): Expanded Wazuh Events view showing failed SSH authentication, PAM user login failed, `unix_chkpwd` password check failed, and repeated password miss alerts.*

The unfiltered events timeline (37 hits) revealed the full sequence leading up to compromise: the burst of failed SSH and PAM entries immediately followed by `PAM: Login session opened.` (Rule `5501`, Level 3) and `sshd: authentication success.` (Rule `5715`, Level 3).

![Screenshot S10](screenshots/s10.png)

*Caption (S10): Expanded Events list showing the progression from repeated SSH/PAM authentication failures to `PAM: Login session opened` and `sshd: authentication success`.*

### Detailed Event Inspection

Inspecting individual alerts in the **Document Details** table view confirmed the exact source, user, and log evidence for the compromise:

- **Login Session Opened (S11):** Logged via the `pam` decoder (`predecoder.program_name: sshd-session`), recording `pam_unix(sshd:session): session opened for user kali(uid=1000) by kali(uid=0)`.

![Screenshot S11](screenshots/s11.png)

*Caption (S11): Individual Document Details table for the `PAM: Login session opened` event confirming an active SSH session for user `kali`.*

- **SSH Authentication Failed (S12):** Logged via the `sshd` decoder with `data.dstuser: kali`, `data.srcip: 10.0.2.10`, `data.srcport: 60450`, and `rule.firedtimes: 6`, showing `Failed password for kali from 10.0.2.10 port 60450 ssh2`.

![Screenshot S12](screenshots/s12.png)

*Caption (S12): Individual Document Details table for an `sshd: authentication failed` event, attributing the failed login attempts to attacker IP `10.0.2.10`.*

- **SSH Authentication Success (S13):** Logged via the `sshd` decoder from the same attacker IP and source port (`10.0.2.10`, port `60450`), recording `Accepted password for kali from 10.0.2.10 port 60450 ssh2`.

![Screenshot S13](screenshots/s13.png)

*Caption (S13): Individual Document Details table for the `sshd: authentication success` event proving the attacker at `10.0.2.10` successfully authenticated as `kali`.*

### File Integrity Monitoring (FIM) Detection

On the victim Kali machine, navigating to the **File Integrity Monitoring** module (`rule.groups: syscheck`) confirmed that Wazuh detected the unauthorized modification of `/home/kali/fim_test/secret.txt`. The FIM events list logged `Integrity checksum changed.` (Rule `550`, Level 7) alongside related `File deleted.` (Rule `553`, Level 7) and `File added to the system.` (Rule `554`, Level 5) events in `/home/kali/fim_test`.

![Screenshot S14](screenshots/s14.png)

*Caption (S14): Wazuh File Integrity Monitoring view catching changes in `/home/kali/fim_test`, including `Integrity checksum changed` and file added/deleted entries for `secret.txt`.*

Drilling into the `Integrity checksum changed.` alert (Rule `550`, `decoder.name: syscheck_integrity_changed`) confirmed real-time detection (`Mode: realtime`) on `/home/kali/fim_test/secret.txt`, flagging changes across `size`, `inode`, `mtime`, `md5`, `sha1`, and `sha256`—including a file size change from `60` bytes to `109` bytes.

![Screenshot S15](screenshots/s15.png)

*Caption (S15): Detailed view of the `Integrity checksum changed` alert (Rule `550`) for `/home/kali/fim_test/secret.txt` showing modified attributes and file size growth.*

Scrolling through the Document Details table revealed the exact cryptographic before-and-after hashes and metadata, mapped to MITRE ATT&CK `T1565.001` (*Stored Data Manipulation*, Tactic: *Impact*):

| Attribute | Before Tampering | After Tampering |
| ----- | ----- | ----- |
| File Path | `/home/kali/fim_test/secret.txt` | `/home/kali/fim_test/secret.txt` |
| Inode | `664036` | `664086` |
| Modification Time (`mtime`) | `Dec 28, 2026 @ 21:32:34.000` | `Dec 28, 2026 @ 21:57:08.000` |
| MD5 Hash | `4cb18bb50fd1a635007b7dc90e770375` | `988b06a0e4e933f0acab6719ff62cdbc` |
| SHA1 Hash | `5fefa5d6f6b4134d379c4519ec7d7a8990264cfd` | `3fb36f0f2b54b74ad4ce6a4c160068c441826d21` |

![Screenshot S16](screenshots/s16.png)

*Caption (S16): Document Details table comparing the before and after MD5, SHA1, inode, and modification-time values for `secret.txt`, proving the file contents changed.*

Finally, the **Discover** view displayed the raw `wazuh-alerts-*` log entries containing the full `syscheck` before-and-after attributes (`syscheck.size_before`, `syscheck.size_after`, `syscheck.md5_before`/`after`, `syscheck.sha1_before`/`after`, and `syscheck.sha256_before`/`after`), providing complete forensic evidence linking the file tampering to the compromise.

![Screenshot S17](screenshots/s17.png)

*Caption (S17): Underlying Wazuh alert log in Discover showing the complete `syscheck` before-and-after hash and metadata values as final forensic proof of tampering.*

## Conclusion

This lab successfully simulated and detected a complete attack kill chain inside a virtual SOC environment:

1. **Discovery:** The attacker enumerated the `10.0.2.0/24` subnet with `nmap`, locating the victim at `10.0.2.15` and identifying an exposed SSH service on port `22/tcp`.

2. **Brute Force and Default Credential Exploitation:** Five failed SSH password attempts were followed by a successful sixth login exploiting the unchanged default `kali`/`kali` credential.

3. **Unauthorized Access and File Tampering:** After logging in, the attacker located `/home/kali/fim_test/secret.txt`, read its contents, and overwrote the file with a compromise message.

4. **SOC Detection:** Wazuh detected both phases of the intrusion—capturing the authentication failures and brute-force pattern through its SSH/PAM/syslog rules (`5760`, `5557`, `5503`, `2502`) and catching the unauthorized file modification in real time via File Integrity Monitoring (`syscheck` Rule `550`), complete with before-and-after cryptographic hashes.

A key takeaway from this exercise is that while Wazuh's authentication rules reliably caught the repeated login failures and brute-force pattern, **Wazuh did not raise a high-severity alert on the successful login itself**. Because a login using valid credentials looks normal to standard rules (recorded only as a low-severity Level 3 informational event), defenders must pair Wazuh monitoring with strong credential hygiene—eliminating default passwords, enforcing SSH key-based authentication, and writing custom correlation rules to flag successful logins that immediately follow multiple authentication failures.
