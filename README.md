# Security Homelab

Segmented virtual enterprise lab for practicing attack, detection, and hardening. Built in VMware Workstation as a self-directed project.

**Status:** Core project complete (built November 24–28, 2026). See Known Gaps and Future Work below for planned extensions.

## Goals
- Build a segmented network with a firewall separating attacker, internal, and DMZ zones
- Run common attacks from Kali against machines I built myself
- Detect them in Wazuh and write custom rules mapped to MITRE ATT&CK
- Harden the systems and measure the difference by rerunning the attacks

## Architecture

![Network diagram](docs/network-diagram.svg)

| Zone | Network | Machines |
|------|---------|----------|
| Attacker | 10.10.10.0/24 | Kali Linux |
| Internal | 10.10.20.0/24 | Ubuntu Server 24.04 (ubuntu-srv), Wazuh (SIEM, custom detection rules) |
| DMZ | 10.10.30.0/24 | dmz-web (nginx) |

The three lab zones are isolated VMware networks. Only the OPNsense WAN connects out, through VMware NAT.

## Tools
VMware Workstation, OPNsense, Ubuntu Server 24.04, Kali Linux, Wazuh, Nmap, Hydra

## Safety
This lab is isolated and only attacks machines I built. No credentials, keys, or real IPs are committed to this repo.

## Results

**Segmentation tests:** firewall rules were tested from Kali and ubuntu-srv, and all six tests passed. See [docs/segmentation-tests.md](docs/segmentation-tests.md).

**Attack and detection tests:** three attacks tested against ubuntu-srv and dmz-web (Nmap scan, SSH brute force, web vulnerability scan). Two were detected entirely by Wazuh's default rules with full MITRE ATT&CK mapping; the third (network scanning) required a custom decoder and correlation rule, also built and documented. See [docs/attack-detection-tests.md](docs/attack-detection-tests.md).

**Attack and detection results:**

| Attack | Technique (MITRE ATT&CK) | Detected before hardening? | Detected/handled after hardening? |
|--------|--------------------------|------------------------------|------------------------------------|
| Nmap scan (-sV -A) | T1046 | No (OPNsense blocked it before it reached the host) | Yes, custom Wazuh rule built to detect it via ufw logs |
| SSH brute force (Hydra) | T1110.001, T1021.004 | Yes, auto-detected and MITRE-tagged by default Wazuh rules | N/A, vulnerability eliminated (SSH key-only auth); fail2ban now bans repeated connection attempts, detected via a second custom Wazuh rule (T1110) |
| Web scan (Nikto) | T1595.002, T1059, T1059.007, T1190, T1210, T1055, T1083 | Yes, across 8+ distinct rule types, auto-MITRE-tagged | nginx updated (1.24.0 → 1.30.8); 6 security headers added, including HSTS after HTTPS/TLS was configured; Nikto findings reduced from 8 to 2 (both remaining items are expected/cosmetic: a self-signed cert hostname mismatch, and a minor version-string flag) |

See [docs/attack-detection-tests.md](docs/attack-detection-tests.md) for 
full command output, Wazuh evidence screenshots, and the debugging story 
behind both custom rules.

**Summary:** The three lab zones are isolated VMware networks. Only the OPNsense WAN connects out, through VMware NAT.

## Repo layout

- `docs/segmentation-tests.md` — firewall rule tests and results
- `docs/attack-detection-tests.md` — attack simulations, Wazuh detections, 
  and the custom detection rule writeup
- `docs/evidence/` — supporting screenshots
- `docs/network-diagram.svg` — current network diagram
- `configs/` — sanitized, reusable copies of the custom Wazuh decoder/rule 
  files and agent config additions

## Challenges and lessons learned

- **Dnsmasq interface list:** ubuntu-srv got no DHCP lease on the Internal segment. Cause: Dnsmasq's interface list only included ATTACKER and DMZ. Fix: added INTERNAL to the interface list under Services > Dnsmasq DNS & DHCP > General.

- **DHCP reservations need a reboot:** after adding a host reservation in OPNsense (binding a VM's MAC to a fixed address outside the dynamic pool), running `networkctl renew` on the VM did not pick up the new address. A full reboot did. Reservations should be added before building a VM, or expect to reboot after adding one.

- **Ubuntu installer ISO errors look worse than they are:** after the Wazuh VM's install finished and the "Reboot Now" prompt appeared, leaving the installer ISO connected through the reboot printed a wall of `SQUASHFS error: Failed to read block` messages. The install had already completed; the errors were the installer losing access to its own ISO during shutdown, not a failed install. Disconnecting the CD/DVD drive (Connect at power on unticked) before rebooting avoids the scare.

- **Wazuh agent version should match the manager:** Wazuh recommends keeping agents on the same or an older version than the manager, since a newer agent can lose compatibility. After installing the agent on ubuntu-srv, I pinned its version with `apt-mark hold wazuh-agent` so a routine `apt upgrade` can't silently update it out of sync with the server.

- **Host-only routing only covers directly-connected segments:** the laptop can reach Internal (VMnet3) directly since it has a host adapter there, but has no route to DMZ (VMnet4) since that adapter is intentionally disconnected for isolation. Pings and SSH to dmz-web from the laptop failed with no firewall log entry at all, confirming the packets never left the laptop. Rather than add a static route (which would undermine the isolation), management of DMZ/Attacker hosts is done from Kali instead, which already has firewall-permitted access.

- **Custom Wazuh decoders need explicit parent relationships:** building a custom decoder for ufw firewall logs initially failed silently, Wazuh kept matching events against its built-in generic `kernel` decoder instead of mine, with no error shown. The fix was declaring my decoder as a child (`<parent>kernel</parent>`) rather than competing with the built-in one on the same `program_name`. A second false alarm came from checking in the wrong place: `wazuh-logtest` confirmed the rule logic worked, but live traffic produced no visible alerts until I enabled `<logall>yes</logall>` on the manager and confirmed via `archives.log` that events were in fact arriving correctly the whole time.

- **Ubuntu cloud-init overrides sshd_config:** disabling PasswordAuthentication in /etc/ssh/sshd_config had no effect at first, Ubuntu's cloud-init had dropped an override file at /etc/ssh/sshd_config.d/50-cloud-init.conf explicitly setting PasswordAuthentication yes, which takes precedence. The fix required editing that file instead.

## Known gaps and future work

Hardening in this project was applied where a vulnerability was actually 
demonstrated, rather than uniformly across every system. This mirrors how 
real prioritization tends to work (fix what's proven exploitable first), 
but it does mean the lab is not uniformly hardened:

- **ubuntu-srv (hardened):** SSH key-only authentication and fail2ban were 
  added after Hydra successfully demonstrated brute-force risk against it. 
  Both changes were verified against a re-run of the same attack.
  
- **dmz-web (hardened):** nginx was updated (1.24.0 → 1.30.8), and all 6 
  recommended security headers were added, including HSTS once HTTPS/TLS 
  was configured with a self-signed certificate. A re-scan confirmed 
  findings dropped from 8 to 2, both expected and explained (a 
  hostname/certificate-name mismatch inherent to using a self-signed cert 
  without real DNS, and a minor nginx version-string flag).

- **wazuh and OPNsense:** neither was attack-tested directly in this 
  project. Wazuh served purely as the detection layer; OPNsense's 
  segmentation rules were built and verified (see 
  [docs/segmentation-tests.md](docs/segmentation-tests.md)), but general 
  firewall hardening (admin credential review, disabling unused services, 
  etc.) wasn't in scope here.

**Natural next steps**, in rough priority order:

1. Attack-test the Wazuh and OPNsense hosts themselves, not just the 
   endpoints they protect
   
3. Use the attack data already generated here (Nmap, Hydra, Nikto traffic 
   and the resulting Wazuh alerts) as a labeled dataset for a follow-up 
   machine learning project comparing rule-based detection against an 
   ML-based classifier
