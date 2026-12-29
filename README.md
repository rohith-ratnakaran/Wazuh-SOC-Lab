# Wazuh-SOC-Lab
Wazuh lab detecting an SSH brute-force attack and monitoring file integrity, using Kali and Metasploitable in VirtualBox
# SSH Authentication Monitoring and File Integrity Detection with Wazuh

## Overview

A hands-on SOC lab demonstrating SSH-based attack simulation and security monitoring using Wazuh. The exercise involves a separate attacker VM targeting a Kali Linux victim machine, where Wazuh monitors authentication activity and detects unauthorized file modifications through File Integrity Monitoring (FIM).

The investigation covers network reconnaissance, SSH authentication attempts, unauthorized file access, file tampering and subsequent security event analysis.

## Lab Environment

- **Victim:** Kali Linux (`10.0.2.15`) with Wazuh installed.
- **Attacker:** Separate virtual machine (`10.0.2.10`).
- **Tools:** Wazuh, Nmap, SSH and Kali Linux.
- **Detection:** SSH authentication monitoring and File Integrity Monitoring (FIM).

## Documentation

The complete lab report contains the attack methodology, investigation findings, Wazuh detection analysis, MITRE ATT&CK mapping and 17 supporting screenshots.


