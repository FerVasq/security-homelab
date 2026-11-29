# Attack and Detection Tests

Tested from Kali (Attacker, 10.10.10.144) against ubuntu-srv and dmz-web, 
with Wazuh monitoring both as agents.

## Test 1: Nmap scan against ubuntu-srv

**Command:** `sudo nmap -sV -A 10.10.20.10`

**Result:** Scan completed, only port 22/tcp (SSH) showed open; all 999 other 
ports reported as filtered (no response).

**Wazuh detection:** 0 alerts generated (searched `agent.name: ubuntu-srv` 
in Discover, 0 hits).

**Finding: Firewall-level prevention vs. host-level detection**

Checking OPNsense's Live View log confirmed why: the "Block attacker to internal" 
rule (written and tested in segmentation-tests.md) blocked every probed port in 
real time, dozens of distinct destination ports all logged as blocked from 
10.10.10.144 to 10.10.20.10. Because the traffic never reached ubuntu-srv, 
neither its local ufw logs nor Wazuh's host-based monitoring saw most of the 
scan, only the one ICMP packet type explicitly allowed through (echo/timestamp 
requests) appeared in ufw's log.

This demonstrates that network-layer segmentation can make host-based detection 
largely redundant for already-blocked traffic, while still leaving a clear audit 
trail at the firewall itself. Wazuh's host-based model (HIDS) relies on logs 
generated on the monitored machine; traffic stopped upstream by the firewall 
never produces those logs.

**Evidence:**

![OPNsense blocking the Nmap scan port by port](evidence/opnsense-nmap-scan-blocked.png)

## Test 2: SSH brute force against ubuntu-srv (Hydra)

**Command:** `hydra -l internal -P /tmp/passlist.txt ssh://10.10.20.10`

**Result:** 5 login attempts, 0 valid passwords found (custom wordlist used 
intentionally to avoid risk of an accidental successful login).

**Wazuh detection:** 10 alerts generated (one per failed attempt), rule 
description `sshd: authentication failed` (rule ID 5760, rule level 5).

**MITRE ATT&CK mapping (automatic, built-in Wazuh rule):**
- T1110.001 — Password Guessing
- T1021.004 — Remote Services: SSH
- Tactics: Credential Access, Lateral Movement

Unlike the Nmap scan, SSH brute force traffic is allowed through the firewall 
(by design, since ubuntu-srv's only exposed service to the Attacker zone is SSH), 
so it reaches the host and generates real auth.log entries. Wazuh's default 
`sshd` decoder and rule set detected every failed attempt in real time and 
automatically mapped it to the correct MITRE techniques, no custom rule was 
needed for this detection.

**Evidence:**

![Wazuh detecting the SSH brute force attempt, showing rule details and MITRE mapping](evidence/wazuh-ssh-bruteforce-detected.png)

### Hardening applied: SSH key-only authentication

Based on Test 2's results, password authentication was disabled on ubuntu-srv 
and replaced with SSH key-based login only.

**Changes made:**
1. Generated a dedicated ed25519 key pair for this host
2. Installed the public key to `~/.ssh/authorized_keys`
3. Set `PasswordAuthentication no` in sshd config

**Gotcha:** the change initially had no effect. Ubuntu's cloud-init had 
dropped an override file at `/etc/ssh/sshd_config.d/50-cloud-init.conf` 
explicitly setting `PasswordAuthentication yes`, which takes precedence 
over the main `sshd_config`. The fix required editing that override file 
instead.

### Re-test: Hydra after hardening

**Command:** `hydra -l internal -P /tmp/passlist.txt ssh://10.10.20.10`

**Result:** Hydra's connection is rejected immediately during SSH's 
authentication-method negotiation: `does not support password authentication 
(method reply 4)`. No password is ever submitted.

**Wazuh detection:** 0 alerts, confirmed consistent across repeated runs. 
This differs meaningfully from the Nmap test's "0 alerts" result: there, 
traffic reached the firewall and was logged there, just not by Wazuh's 
host-based rules. Here, no log exists anywhere, because no authentication 
attempt actually occurs for sshd to log. The rejection happens at the 
protocol level, before the point any system would normally record it.

**Finding: prevention vs. detection, a real tradeoff**

Disabling password authentication eliminates the vulnerability outright: 
brute force cannot succeed, because there is no password to guess, 
regardless of attempts. This is a stronger guarantee than detection alone, 
which only flags an attack that might otherwise succeed if missed.

The cost is visibility. Before hardening, Wazuh generated 10 alerts and a 
MITRE-tagged signal every time Hydra ran, clear evidence an attacker was 
actively probing the server. After hardening, the same attacker bounces off 
silently, with no indication in any log that an attempt occurred at all. 
A mature security posture treats prevention and detection as complementary, 
not substitutes: prevention closes the vulnerability, but a separate layer 
(such as fail2ban watching connection patterns) is needed to restore 
awareness that probing is still happening, even when it cannot succeed.

**Evidence:**

![Hydra rejected during SSH protocol negotiation, no password submitted](evidence/hydra-blocked-after-hardening.png)

### Hardening applied: fail2ban

SSH key-only authentication eliminated the brute-force vulnerability, but it 
also removed visibility: an attacker probing the server now fails silently, 
with no log entry generated at all (see the "prevention vs. detection" 
finding above). fail2ban was added to restore detection and automatic 
response for repeated connection attempts, even when they can no longer 
succeed.

**Setup:**
```
sudo apt install fail2ban -y
```

**Configuration** (`/etc/fail2ban/jail.local`):
```ini
[sshd]
enabled = true
port = ssh
filter = sshd[mode=aggressive, publickey=any]
logpath = /var/log/auth.log
maxretry = 3
bantime = 600
findtime = 120
```

**Finding: fail2ban ignores publickey failures by default.** The first test, 
connecting from Kali with no valid key, produced zero bans even after 5 
failed attempts. Investigating fail2ban's own `sshd.conf` filter revealed a 
`publickey = nofail` default: fail2ban's maintainers assume key-based auth 
is secure enough that rejected key attempts don't warrant a ban, since 
brute-forcing a key is computationally infeasible. This default made sense 
for the threat model fail2ban normally protects (password auth), but it 
meant our key-only setup had no fail2ban protection at all until explicitly 
overridden with `publickey=any` (and `mode=aggressive`, to also catch the 
`[preauth]` connection-closed patterns OpenSSH logs for rejected keys, 
rather than only the older "Failed publickey for..." line format).

**Re-test:** with the corrected config, 5 connection attempts with no valid 
key from Kali triggered a ban after the 3rd attempt. The 4th and 5th 
attempts were refused outright (`Connection refused`, confirmed via 
`fail2ban-client status sshd` showing `10.10.10.144` banned).

### Getting fail2ban's ban events into Wazuh

fail2ban's own ban action was confirmed working via `fail2ban-client status` 
and its local log file, but it wasn't visible in Wazuh at all initially, a 
second, separate integration problem from the ban itself working.

**Finding: fail2ban's default log format breaks Wazuh's pre-decoder.** 
`/var/log/fail2ban.log` uses a non-standard timestamp (`2026-11-28 
22:05:13,349`, comma-separated milliseconds) and includes no hostname field. 
Wazuh's generic syslog pre-decoder expects `timestamp hostname program[pid]: 
message`, and silently failed to extract a usable `program_name` from this 
format, every custom decoder attempted against it (prematch-only, anchored 
with `^`, with and without a declared `type`) failed to match, because the 
pre-decoding step itself had already failed to structure the line correctly.

**Fix:** rather than writing an increasingly complex custom pre-decoder, 
fail2ban was reconfigured to log through syslog instead of its own file 
(`/etc/fail2ban/fail2ban.conf`: `logtarget = SYSLOG`). This gave its 
messages a standard syslog header for free, confirmed in 
`/var/log/syslog`:
```
2026-11-28T22:30:47.638422+00:00 internal fail2ban.actions[5933]: NOTICE [sshd] Ban 10.10.10.144
```

**A second subtlety:** even with proper syslog structure, the custom decoder 
still didn't match until the `<program_name>` pattern was changed from an 
escaped regex (`fail2ban\.actions`) to a literal string (`fail2ban.actions`). 
Unlike `<prematch>` and `<regex>`, which are true regex fields, Wazuh's 
`<program_name>` match behaves as a literal string comparison, a backslash 
escape character was itself breaking the match.

**Final working decoder and rule:**
```xml
<decoder name="fail2ban">
  <program_name>fail2ban.actions</program_name>
  <prematch>Ban</prematch>
  <regex>Ban (\S+)</regex>
  <order>srcip</order>
</decoder>
```
```xml
<group name="fail2ban,">
  <rule id="100102" level="8">
    <decoded_as>fail2ban</decoded_as>
    <description>fail2ban banned IP $(srcip) after repeated failed SSH attempts</description>
    <mitre>
      <id>T1110</id>
    </mitre>
    <group>fail2ban,authentication_failures,</group>
  </rule>
</group>
```

Reusable copies of these configs: [fail2ban-jail.local](../configs/fail2ban-jail.local), 
[fail2ban-decoder.xml](../configs/fail2ban-decoder.xml), 
[fail2ban-rule.xml](../configs/fail2ban-rule.xml)

### Result

Triggering a fresh ban (3+ failed key attempts from Kali) produced a correctly 
decoded, correctly ruled, MITRE-tagged alert in Wazuh: **T1110 (Brute Force)**, 
`fail2ban banned IP 10.10.10.144 after repeated failed SSH attempts`.

**Evidence:**

![fail2ban ban event detected by Wazuh, correctly tagged T1110 Brute Force](evidence/wazuh-fail2ban-detected.png)

This closes the full loop on the hardening story: SSH key-only auth removed 
the vulnerability, fail2ban restored detection and automatic response, and 
a working custom Wazuh integration now surfaces that detection in the same 
dashboard as every other alert in this project.


### Note: dmz-web was not hardened in this phase

Hardening in this round of testing focused on ubuntu-srv (SSH key-only auth, 
fail2ban). dmz-web's nginx version and missing security headers (identified 
in Test 3) remain unaddressed, a natural next hardening target for a future 
session.

## Test 3: Web scan against dmz-web (Nikto)

**Command:** `nikto -h http://10.10.30.10`

**Result:** 8,167 requests made in 20 seconds. Findings included the nginx 
version (1.24.0, outdated vs. current 1.31.3) and 8 missing security headers 
(CSP, HSTS, X-Frame-Options, X-Content-Type-Options, Permissions-Policy, 
Referrer-Policy).

**Wazuh detection:** 8,039 alerts generated. Wazuh parses nginx's access log 
directly (`/var/log/nginx/access.log`) via its built-in web-accesslog decoder, 
no additional configuration was needed.

Checking the `rule.description` breakdown across the scan window revealed at 
least 8 distinct rule types firing, each handling a different category of 
request:

| Rule description | MITRE ID(s) | Level |
|---|---|---|
| Multiple web server 400 error codes from same source ip | T1595.002 | 10 |
| Multiple common web attacks from same source ip | T1055, T1083 | 10 |
| Multiple XSS attempts from same source ip | T1059 | 10 |
| SQL injection attempt | T1190 | 7 |
| Suspicious URL access | T1055 | 6 |
| Common web attack | T1055, T1083, T1190 | 6 |
| XSS (Cross Site Scripting) attempt | T1059.007 | 6 |
| PHP CGI-bin vulnerability attempt | T1210 | 6 |

Filtering specifically for `rule.mitre.id: exists` returned 1,316 of the 8,039 
total alerts (about 16%) carrying explicit MITRE mapping.

**Finding:** Wazuh's default web ruleset distinguishes between isolated, 
low-signal events and correlated attack patterns. A single 400 error 
(rule 31101, level 5) carries no MITRE tag on its own, since it could be 
caused by something as mundane as a typo'd URL. Once Wazuh correlates 
repeated 400s from the same source IP, or detects a specific malicious 
payload pattern (XSS, SQL injection, PHP CGI exploitation attempts), the 
resulting alert is escalated to level 6-10 and automatically tagged with 
the appropriate MITRE technique (T1595.002, T1059.007, T1190, T1210, etc.), 
all without any custom rule configuration.

**Evidence:**

![Wazuh detecting the Nikto web scan via nginx access log](evidence/wazuh-web-scan-detected.png)

![Filtered view of alerts with MITRE mapping, showing the variety of rule descriptions and techniques](evidence/wazuh-web-scan-rule-breakdown.png)

### Hardening applied: nginx update and security headers

Based on Test 3's findings, dmz-web's nginx was upgraded and the missing 
security headers were added.

**nginx upgrade:** Ubuntu 24.04's default repo caps nginx at 1.24.0 
regardless of `apt upgrade`. Installing from nginx's official repository 
instead brought it to 1.30.8 (current mainline at the time of testing).

**Security headers** added globally in `/etc/nginx/nginx.conf`:
```nginx
add_header X-Frame-Options "SAMEORIGIN" always;
add_header X-Content-Type-Options "nosniff" always;
add_header Referrer-Policy "strict-origin-when-cross-origin" always;
add_header Permissions-Policy "geolocation=(), microphone=(), camera=()" always;
add_header Content-Security-Policy "default-src 'self'" always;
```

HSTS (`Strict-Transport-Security`) was deliberately left out: that header 
instructs browsers to always use HTTPS, and dmz-web only serves HTTP. Adding 
it without TLS configured would be incorrect and could break access; it's 
noted as a prerequisite for a future HTTPS setup rather than added now.

**Re-test:** `curl -I` confirmed all five headers are sent. A full Nikto 
re-scan dropped from 8 findings to 2, the remaining items being the expected 
missing HSTS (no TLS configured) and a minor version-string flag (Nikto's 
database flags 1.30.8 as outdated against 1.31.3, both are current mainline 
releases).

**Evidence:**

![curl showing all five security headers present after hardening](evidence/kali-dmz-web-headers-after-hardening.png)

![Nikto re-scan showing findings reduced from 8 to 2](evidence/kali-nikto-after-hardening.png)

## Test 4: Custom rule for Nmap/port-scan detection (addressing the Test 1 gap)

Test 1 showed that OPNsense blocks Nmap scans before they reach ubuntu-srv, so 
Wazuh's host-based monitoring saw nothing. To close this gap, a custom decoder 
and rule were built to parse ubuntu-srv's local `ufw` firewall log and detect 
scan-like patterns.

### Setup

1. **Enabled local firewall logging** on ubuntu-srv:
   ```
   sudo ufw allow ssh
   sudo ufw logging on
   sudo ufw enable
   ```

2. **Configured the Wazuh agent** (`/var/ossec/etc/ossec.conf`) to monitor the new log:
   ```xml
   <localfile>
     <log_format>syslog</log_format>
     <location>/var/log/ufw.log</location>
   </localfile>
   ```

3. **Wrote a custom decoder** (`/var/ossec/etc/decoders/local_decoder.xml`) to parse UFW's kernel-log format and extract source/destination IPs:
   ```xml
   <decoder name="ufw-block">
     <parent>kernel</parent>
     <prematch>UFW BLOCK</prematch>
     <regex>SRC=(\S+) DST=(\S+)</regex>
     <order>srcip, dstip</order>
   </decoder>
   ```

4. **Wrote two custom rules** (`/var/ossec/etc/rules/local_rules.xml`): a base rule
   flagging any single UFW block, and a correlation rule escalating to a 
   port-scan alert when 8+ blocks arrive from the same source IP within 60 
   seconds:
   ```xml
   <group name="ufw,">
     <rule id="100100" level="5">
       <decoded_as>kernel</decoded_as>
       <description>UFW blocked a connection attempt from $(srcip)</description>
       <group>ufw,firewall_block,</group>
     </rule>

     <rule id="100101" level="10" frequency="8" timeframe="60">
       <if_matched_sid>100100</if_matched_sid>
       <same_source_ip />
       <description>Possible port scan: multiple UFW blocks from the same source IP ($(srcip)) in a short window</description>
       <mitre>
         <id>T1046</id>
       </mitre>
       <group>ufw,firewall_block,recon,</group>
     </rule>
   </group>
   ```
   Reusable copies of these configs:
   [ufw-localfile.xml](../configs/ufw-localfile.xml), 
   [ufw-block-decoder.xml](../configs/ufw-block-decoder.xml), 
   [ufw-portscan-rules.xml](../configs/ufw-portscan-rules.xml)

### Result

Injecting 10 blocked-connection log lines from one source IP within 10 seconds 
triggered rule 100100 ten times and rule 100101 once, correctly tagged with 
**T1046 (Network Service Discovery)**.

**Evidence:**

![Custom rule detecting repeated UFW blocks and escalating to a port-scan alert with T1046 mapping](evidence/wazuh-custom-rule-portscan-detected.png)

### Debugging notes

Getting this working surfaced a non-obvious Wazuh decoder behavior worth 
recording: a custom decoder targeting `program_name: kernel` does not take 
priority over Wazuh's built-in base `kernel` decoder by default. `wazuh-logtest` 
repeatedly reported the event as decoded by the generic base decoder 
(`name: 'kernel'`) rather than ours, with no indication of a conflict or error.

The fix was to explicitly declare the custom decoder as a **child** of the 
built-in one (`<parent>kernel</parent>`), which lets it run as a continuation 
of the base decoder rather than competing with it. The rule's `<decoded_as>` 
then had to reference `kernel` (the reported top-level decoder name) rather 
than the custom decoder's own name, since Wazuh reports the parent's name in 
the `name` field even when a child decoder successfully extracted fields.

A second, separate issue came from checking in the wrong place: individually 
testing lines with `wazuh-logtest` confirmed the rule logic worked, but the 
real pipeline (agent → manager) initially appeared to produce no alerts at 
all for live traffic. This turned out to be a visibility gap, not a bug: 
Wazuh's `archives.log` (which records every event the manager receives, not 
just alerted ones) was not enabled by default. Turning on `<logall>yes</logall>` 
in the manager's `ossec.conf` confirmed the agent was in fact delivering the 
events correctly all along, and once compared side-by-side the live pipeline 
matched the logtest behavior exactly.

## Summary

| Attack | Target | Technique(s) | Detected by default rules? | Hardening applied | Result after hardening |
|---|---|---|---|---|---|
| Nmap scan (-sV -A) | ubuntu-srv | T1046 | No (blocked upstream by OPNsense) | N/A | Custom rule built (Test 4), detects via ufw logs, T1046 tagged |
| SSH brute force (Hydra) | ubuntu-srv | T1110.001, T1021.004 | Yes, auto-tagged | SSH key-only auth + fail2ban | Brute force impossible (no password to guess); repeated probing detected and auto-banned by fail2ban, surfaced in Wazuh as T1110 |
| Web scan (Nikto) | dmz-web | T1595.002, T1059, T1059.007, T1190, T1210, T1055, T1083 | Yes, across 8+ rule types | nginx updated (1.24.0 → 1.30.8); HTTPS/TLS configured; all 6 security headers added including HSTS | Nikto findings reduced from 8 to 2, both expected (self-signed cert hostname mismatch, minor version-string flag) |

All three targets were attacked, detected or explained, and hardened based 
on their findings. ubuntu-srv's SSH vulnerability was eliminated outright 
(key-only auth) with fail2ban and a custom Wazuh rule restoring detection 
for connection probing. dmz-web's web server was updated and fully 
header-hardened, including adding HTTPS/TLS specifically to enable HSTS, 
a change that also surfaced a real nginx configuration gotcha (add_header 
inheritance breaking when overridden in a more specific block), documented 
above. The remaining gaps, OPNsense and Wazuh not being attack-tested 
themselves, are tracked in the README's Known Gaps section as deliberate, 
deferred future work.
