/* FRQ Funhouse — original practice cases modeled on the AP Cybersecurity
   "Device Security Analysis" free-response format (6 sources, Parts A–E, 14 points).

   CONTENT SCOPE: Units 1–3 only (Introduction to Security, Securing Spaces, Securing Networks).
     S1 firewall rules ............ 3.4  Protecting Networks: Firewalls
     S2 website login log ......... 1.2  Suspicious Website Logins
     S3 firewall log .............. 3.4 / 3.5
     S4 network monitor / IDS log . 3.1 / 3.5  Network attacks + detection
     S5 door badge log ............ 2.3 / 2.4  Protecting + detecting physical attacks
     S6 network security policy ... 3.2  Managerial controls and wireless security
   When Units 4–5 are taught, new cases can add device/application sources.

   All organizations, people, and IPs are fictional (IPs use documentation/private ranges).
   Line ids: "S2-4" = Source 2, line 4 (for tables: row 4; for S1 that is rule 4).
   Firewall rule format used by Write parts (CED 3.4.D.2 style):
     ALLOW inbound TCP port 8443 from 10.20.0.31
*/
window.FRQ_CASES = [
{
  id: 'riverside',
  name: 'RIVERSIDE CLINIC',
  org: 'Riverside Family Clinic: patient records server and clinic network',
  intro: 'The following sources come from Riverside Family Clinic and describe its patient records server (10.20.0.15) and the network around it.',
  blocked: [{ src: '198.51.100.77', port: 23, proto: 'TCP' }, { src: '10.20.0.31', port: 8443, proto: 'TCP' }],
  sources: [
    { id: 'S1', title: 'Perimeter firewall rules (evaluated top to bottom, first match wins)', type: 'table',
      head: ['Rule', 'Action', 'Source', 'Destination', 'Direction', 'Port', 'Protocol'],
      rows: [
        ['1', 'Allow', 'ALL', '10.20.0.15', 'Inbound', '443', 'HTTPS'],
        ['2', 'Allow', '10.20.0.0/24', '10.20.0.15', 'Inbound', '22', 'SSH'],
        ['3', 'Allow', 'ALL', '10.20.0.15', 'Inbound', '80', 'HTTP'],
        ['4', 'Allow', '10.20.0.40', '10.20.0.15', 'Inbound', '3306', 'MySQL'],
        ['5', 'Allow', 'ALL', '10.20.0.15', 'Inbound', '3389', 'RDP'],
        ['6', 'Deny', 'ALL', 'ALL', 'Inbound', 'ALL', 'ALL']
      ] },
    { id: 'S2', title: 'Patient portal login log', type: 'log', cmd: 'portal login history, Nov 18',
      lines: [
        'Nov 18 07:58:02 LOGIN OK      user=tlee      src=10.20.0.22     device=CLINIC-PC14',
        'Nov 18 08:14:30 LOGIN FAILED  user=admin     src=198.51.100.77  device=unknown',
        'Nov 18 08:14:31 LOGIN FAILED  user=root      src=198.51.100.77  device=unknown',
        'Nov 18 08:14:31 LOGIN FAILED  user=backup    src=198.51.100.77  device=unknown',
        'Nov 18 08:14:32 LOGIN FAILED  user=clinic    src=198.51.100.77  device=unknown',
        'Nov 18 08:14:32 LOGIN FAILED  user=tlee      src=198.51.100.77  device=unknown',
        'Nov 18 08:14:33 LOGIN FAILED  user=nurse1    src=198.51.100.77  device=unknown',
        'Nov 18 08:14:33 LOGIN FAILED  user=frontdesk src=198.51.100.77  device=unknown',
        'Nov 18 08:14:34 LOGIN FAILED  user=it        src=198.51.100.77  device=unknown',
        'Nov 18 08:14:34 LOGIN FAILED  user=guest     src=198.51.100.77  device=unknown',
        'Nov 18 08:14:35 LOGIN FAILED  user=test      src=198.51.100.77  device=unknown',
        'Nov 18 08:20:12 LOGIN OK      user=rkhan     src=10.20.0.31     device=CLINIC-PC09'
      ] },
    { id: 'S3', title: 'Perimeter firewall log', type: 'log', cmd: 'firewall log, Nov 18',
      lines: [
        'Nov 18 08:02:11 [ALLOW] SRC=10.20.0.22    DST=10.20.0.15 PROTO=TCP DPT=443',
        'Nov 18 08:09:47 [ALLOW] SRC=10.20.0.40    DST=10.20.0.15 PROTO=TCP DPT=3306',
        'Nov 18 08:14:29 [ALLOW] SRC=198.51.100.77 DST=10.20.0.15 PROTO=TCP DPT=443',
        'Nov 18 08:16:05 [BLOCK] SRC=198.51.100.77 DST=10.20.0.15 PROTO=TCP DPT=23',
        'Nov 18 08:40:13 [BLOCK] SRC=10.20.0.31    DST=10.20.0.15 PROTO=TCP DPT=8443',
        'Nov 18 08:51:30 [ALLOW] SRC=10.20.0.22    DST=10.20.0.15 PROTO=TCP DPT=22'
      ] },
    { id: 'S4', title: 'Network intrusion detection system (NIDS) log', type: 'log', cmd: 'nids alerts, clinic LAN 10.20.0.0/24',
      lines: [
        'Nov 18 09:02:10 INFO  ARP reply: 10.20.0.1 (gateway) is-at 00:1a:2b:3c:4d:5e',
        'Nov 18 09:05:41 ALERT duplicate ARP: 10.20.0.1 is-at a4:5e:60:c1:77:09 (was 00:1a:2b:3c:4d:5e)',
        'Nov 18 09:05:42 ALERT unsolicited ARP reply from a4:5e:60:c1:77:09 to 10.20.0.0/24',
        'Nov 18 09:05:43 ALERT unsolicited ARP reply from a4:5e:60:c1:77:09 to 10.20.0.0/24',
        'Nov 18 09:05:44 WARN  traffic for 10.20.0.15 now sent to MAC a4:5e:60:c1:77:09 (switch port Gi0/17, lobby)',
        'Nov 18 09:06:10 INFO  DHCP lease 10.20.0.31 assigned to CLINIC-PC09'
      ] },
    { id: 'S5', title: 'Server room door badge log', type: 'table', cmd: 'badge reader export, Nov 18',
      head: ['Entry', 'Time', 'Door', 'Badge', 'Employee', 'Result', 'Door open (sec)'],
      rows: [
        ['1', '07:52:14', 'Server Room', '1042', 'T. Lee', 'Granted', '4'],
        ['2', '08:31:09', 'Server Room', '1187', 'R. Khan', 'Granted', '5'],
        ['3', '08:58:40', 'Server Room', '2207', 'J. Ortiz', 'Granted', '46'],
        ['4', '09:15:22', 'Server Room', '3310', '(not on file)', 'Denied', '0'],
        ['5', '10:02:51', 'Server Room', '1042', 'T. Lee', 'Granted', '3']
      ] },
    { id: 'S6', title: 'Clinic network security policy', type: 'log',
      lines: [
        'Router and switch logins must use the clinic authentication server; local accounts are not allowed.',
        'Unnecessary services such as Telnet must be disabled on routers.',
        'Remote staff must connect through the clinic VPN using multifactor authentication.',
        'The staff Wi-Fi network must use WPA2 encryption.',
        'Wireless access points broadcast beacon frames so staff can find the network.',
        'Switch ports in public areas, such as the lobby, should have port security enabled when possible.'
      ] }
  ],
  parts: [
    { id: 'A-i', group: 'A', label: 'A (i)', verb: 'Explain', pts: 1,
      text: 'Consider the policy in Source 6. Explain how one part of the policy helps protect the clinic network.',
      rule: 'Names one policy item AND explains how it protects the network (the "because / so that" link).',
      model: 'Item 3 requires remote staff to use the clinic VPN with MFA. This protects the network because a stolen password alone is not enough to get in, and VPN traffic is encrypted on its way to the clinic.',
      checks: [{ k: 'reason' }, { k: 'any', any: ['vpn', 'mfa', 'multifactor', 'telnet', 'authentication server', 'local account', 'item'], msg: 'Point to a specific policy item.' }],
      evidence: [['S6-1', 'S6-2', 'S6-3']],
      tiles: {
        claim: ['Item 3 requires the clinic VPN with multifactor authentication.', 'Item 5 makes beacon frames available so staff can connect.', 'Item 4 puts WPA2 on the Wi-Fi, so the policy is strong.'],
        reason: ['A stolen password alone cannot log in, and VPN traffic is encrypted.', 'Beacons help staff find the network fast, so nobody uses a rogue one.', 'Every item in a written policy protects the network the same amount.'],
        correct: [0, 0]
      } },
    { id: 'A-ii', group: 'A', label: 'A (ii)', verb: 'Explain', pts: 1,
      text: 'Explain how one rule in the current policy could be modified to make the network more secure. Include a specific example in your response.',
      rule: 'MODIFIES an existing item (not a brand-new rule) with a specific change and explains why it is more secure.',
      model: 'Item 4 could require WPA3 instead of WPA2. WPA3 is currently the strongest wireless encryption, so an adversary who captures wireless frames would have a much harder time reading them.',
      checks: [{ k: 'reason' }, { k: 'any', any: ['change', 'modif', 'instead', 'require', 'wpa3', 'disable', 'must'], msg: 'Say how the existing item changes.' }] },
    { id: 'B-i', group: 'B', label: 'B (i)', verb: 'Describe', pts: 1,
      text: 'Describe evidence of a password attack in the portal login log. Include specific entries from the log in your response.',
      rule: 'Points to many failed logins from the same IP in a short time, citing specific lines.',
      model: 'Lines 2–11 of Source 2 show ten failed logins from 198.51.100.77, each for a different username, within five seconds (08:14:30 to 08:14:35), all from an unknown device.',
      checks: [{ k: 'cite' }, { k: 'any', any: ['fail', 'failed'], msg: 'Mention the failed login attempts.' }],
      evidence: [['S2-2', 'S2-3', 'S2-4', 'S2-5', 'S2-6', 'S2-7', 'S2-8', 'S2-9', 'S2-10', 'S2-11']], need: 3,
      tiles: {
        claim: ['Someone ran an online password attack against the portal.', 'Someone logged in as rkhan, and that login shows the attack.', 'The clinic network was flooded with portal traffic that day.'],
        reason: ['Lines 2–11: ten failed logins from one IP in five seconds.', 'Line 12: rkhan logged in from 10.20.0.31 that morning.', 'Source 2 shows twelve portal logins in one morning.'],
        correct: [0, 0]
      } },
    { id: 'B-ii', group: 'B', label: 'B (ii)', verb: 'Identify', pts: 1,
      text: 'Identify the IP address of the adversary in the password attack.',
      rule: 'Exactly one IP: 198.51.100.77. Listing more than one IP, or only part of the address, earns nothing.',
      model: '198.51.100.77',
      checks: [{ k: 'has', any: ['198.51.100.77'], msg: 'Give the full attacking IP address.' }, { k: 'not', any: ['10.20.0.22', '10.20.0.31', '10.20.0.15', '10.20.0.40'], msg: 'Only one IP: extra IPs cost the point.' }],
      evidence: [['S2-2', 'S2-3', 'S2-4', 'S2-5', 'S2-6', 'S2-7', 'S2-8', 'S2-9', 'S2-10', 'S2-11']], need: 1,
      tiles: {
        claim: ['198.51.100.77', '10.20.0.31', '198.51.100.77 or 10.20.0.15'],
        reason: ['It is the source of every failed login on lines 2–11.', 'It is the source of the successful login on line 12.', 'It appears in Source 2 and again in Source 3.'],
        correct: [0, 0]
      } },
    { id: 'C-i', group: 'C', label: 'C (i)', verb: 'Explain', pts: 1,
      text: 'Explain how one entry in Source 5 indicates a possible tailgating attack. Include the entry number in your response.',
      rule: 'Cites the entry AND explains why it suggests tailgating: one badge swipe, but the door stayed open far longer than normal.',
      model: 'Entry 3 shows badge 2207 opening the server room door, but the door stayed open 46 seconds while every other granted entry lasted 3–5 seconds. A door held that long after one swipe suggests a second person followed J. Ortiz in without badging.',
      checks: [{ k: 'cite' }, { k: 'any', any: ['46', 'open', 'longer', 'held'], msg: 'Use the door-open time as evidence.' }, { k: 'reason' }],
      evidence: [['S5-3']], need: 1, max: 1,
      tiles: {
        claim: ['Entry 3 points to a possible tailgating attack.', 'Entry 4 points to a possible tailgating attack.', 'Entry 2 points to a possible tailgating attack.'],
        reason: ['One swipe, but the door stayed open 46 sec (others: 3–5).', 'A badge that is not on file was denied at the door at 09:15:22.', 'R. Khan entered the server room at 08:31, before the NIDS alerts.'],
        correct: [0, 0]
      } },
    { id: 'C-ii', group: 'C', label: 'C (ii)', verb: 'Identify', pts: 1,
      text: 'Identify one physical control that would prevent tailgating at the server room door.',
      rule: 'One preventive physical control: an access control vestibule, a turnstile, or a stationary security guard at the door.',
      model: 'An access control vestibule',
      checks: [{ k: 'any', any: ['vestibule', 'mantrap', 'man trap', 'turnstile', 'guard'], msg: 'Name a control that stops a second person from following.' }] },
    { id: 'D-i', group: 'D', label: 'D (i)', verb: 'Explain', pts: 1,
      text: 'Explain how one connection attempt was blocked by the perimeter firewall. Include evidence from a log file in your response.',
      rule: 'Cites a BLOCK line from the log AND the firewall rule that caused it, and explains why that rule applies.',
      model: 'Source 3 line 5 shows a blocked TCP connection from 10.20.0.31 to port 8443. No rule above allows port 8443, so the traffic falls through to rule 6, which denies all other inbound traffic.',
      checks: [{ k: 'cite' }, { k: 'any', any: ['rule 6', 'deny', 'no rule', 'not allowed', 'not permitted'], msg: 'Name the firewall rule that blocked it.' }, { k: 'reason' }],
      evidence: [['S3-4', 'S3-5'], ['S1-6']], need: 1,
      tiles: {
        claim: ['The firewall blocked 10.20.0.31 from reaching port 8443.', 'The firewall blocked 198.51.100.77 from the portal on 443.', 'The firewall blocked 10.20.0.22 from using SSH on 22.'],
        reason: ['No rule allows 8443, so rule 6 (deny all) applies.', 'Rule 1 matched first and dropped that connection.', 'Rule 2 only allows SSH from the internal network.'],
        correct: [0, 0]
      } },
    { id: 'D-ii', group: 'D', label: 'D (ii)', verb: 'Describe', pts: 1,
      text: 'Other than allowing all traffic for all services, describe a modification to one firewall rule that would allow the connection attempt identified in part D (i).',
      rule: 'Changes ONE existing rule so the specific blocked connection is allowed. Not a new deny rule, not "disable the firewall," not "allow all."',
      model: 'Change rule 3 so its port is 8443 instead of 80, which would allow 10.20.0.31 to reach the server on port 8443.',
      checks: [{ k: 'any', any: ['rule'], msg: 'Name the rule you are modifying.' }, { k: 'not', any: ['disable', 'turn off', 'allow all traffic', 'all ports'], msg: 'The prompt rules out allowing everything.' }] },
    { id: 'D-iii', group: 'D', label: 'D (iii)', verb: 'Write', pts: 1,
      text: 'Write the rule you described in part D (ii) using this format: ALLOW or DENY, inbound or outbound, protocol, port number, source. Example: DENY inbound TCP port 80 from 192.168.1.0/24',
      rule: 'Correct rule syntax that allows the connection from D (i). Scored on its own: it can earn the point even if D (ii) did not.',
      model: 'ALLOW inbound TCP port 8443 from 10.20.0.31',
      checks: [{ k: 'fwrule' }] },
    { id: 'D-iv', group: 'D', label: 'D (iv)', verb: 'Describe', pts: 1,
      text: 'Other than allowing the connection attempt identified in part D (i), describe one impact of your modification on incoming network traffic.',
      rule: 'A side effect of YOUR change on other traffic (e.g., the old port is now blocked, or new exposure). Repeating "it allows the connection" earns nothing.',
      model: 'Because rule 3 no longer allows port 80, regular HTTP traffic to the server would now fall to rule 6 and be blocked; only HTTPS on 443 would still work.',
      checks: [{ k: 'any', any: ['block', 'no longer', 'expose', 'stop', 'risk', 'would now', 'deny'], msg: 'Describe a side effect on other traffic.' }] },
    { id: 'E-i', group: 'E', label: 'E (i)', verb: 'Determine', pts: 1,
      text: 'Apart from the password attack identified in part B, there is evidence of another attack on the clinic network. Determine the type of attack evidenced in a log file.',
      rule: 'Names ONE attack: ARP poisoning (an on-path attack). Naming two attacks where one is wrong earns nothing.',
      model: 'ARP poisoning',
      checks: [{ k: 'has', any: ['arp poison', 'arp spoof', 'arp cache poison'], msg: 'Name the attack type.' }, { k: 'not', any: ['mac flood', 'smurf', 'dns poison', 'ddos', 'evil twin', 'jamming'], msg: 'One attack only: an extra wrong one costs the point.' }],
      evidence: [['S4-2', 'S4-3', 'S4-4', 'S4-5']], need: 1,
      tiles: {
        claim: ['ARP poisoning', 'MAC flooding', 'ARP poisoning and MAC flooding'],
        reason: ['A second MAC claims the gateway IP 10.20.0.1.', 'Many frames with different MACs hit the switch.', 'The NIDS raised more than one alert at 09:05.'],
        correct: [0, 0]
      } },
    { id: 'E-ii', group: 'E', label: 'E (ii)', verb: 'Describe', pts: 1,
      text: 'Describe specific information in the log file that indicates the attack named in part E (i).',
      rule: 'Points to the specific indicator in the log lines (the duplicate MAC for the gateway, unsolicited ARP replies), not "lots of alerts."',
      model: 'Source 4 line 2 shows the gateway IP 10.20.0.1 suddenly claimed by a new MAC, a4:5e:60:c1:77:09, instead of 00:1a:2b:3c:4d:5e. Lines 3–4 show that MAC sending unsolicited ARP replies, and line 5 shows traffic for the records server now going to it.',
      checks: [{ k: 'cite' }, { k: 'any', any: ['duplicate', 'a4:5e', 'mac', 'unsolicited', 'arp reply', 'arp replies'], msg: 'Point to the duplicate MAC or the unsolicited ARP replies.' }],
      evidence: [['S4-2', 'S4-3', 'S4-4', 'S4-5']], need: 1,
      tiles: {
        claim: ['Line 2: gateway 10.20.0.1 now maps to a4:5e:60:c1:77:09.', 'Line 1: gateway 10.20.0.1 maps to 00:1a:2b:3c:4d:5e.', 'Line 6: DHCP gave 10.20.0.31 to CLINIC-PC09.'],
        reason: ['A device faked the gateway MAC, so traffic reaches it first.', 'The gateway MAC is listed, so the NIDS is logging all traffic.', 'A new DHCP lease means an outsider just joined the clinic LAN.'],
        correct: [0, 0]
      } },
    { id: 'E-iii', group: 'E', label: 'E (iii)', verb: 'Describe', pts: 1,
      text: 'Describe one way an automated system could halt this type of attack in real time.',
      rule: 'An automated control (for example, a NIPS) that detects the attack pattern and takes action as it happens.',
      model: 'A network intrusion prevention system could detect the duplicate ARP replies and immediately block MAC a4:5e:60:c1:77:09 or shut down switch port Gi0/17.',
      checks: [{ k: 'any', any: ['nips', 'ips', 'intrusion prevention', 'automat', 'block', 'shut'], msg: 'Name the automated system and the action it takes.' }] },
    { id: 'E-iv', group: 'E', label: 'E (iv)', verb: 'Identify', pts: 1,
      text: 'This attack could be mitigated by an automated system such as a firewall, IDS, IPS, or AI. Identify a different countermeasure that could mitigate, prevent, or deter the attack.',
      rule: 'A countermeasure that is NOT one of the listed automated systems (e.g., port security or MAC filtering on the lobby switch port).',
      model: 'Enable port security on the lobby switch ports.',
      checks: [{ k: 'any', any: ['port security', 'mac filter', 'disable', 'unused port', 'segment', 'vlan'], msg: 'Name a countermeasure other than an automated system.' }, { k: 'not', any: ['ips', 'ids', 'firewall', ' ai'], msg: 'The prompt already listed those; name a different one.' }] }
  ]
},
{
  id: 'lakeshore',
  name: 'LAKESHORE HIGH',
  org: 'Lakeshore High School: public web server and school network',
  intro: 'The following sources come from Lakeshore High School and describe its public web server (172.16.5.10) and the network around it.',
  blocked: [{ src: '198.51.100.140', port: 3389, proto: 'TCP' }, { src: '172.16.5.25', port: 8080, proto: 'TCP' }],
  sources: [
    { id: 'S1', title: 'Perimeter firewall rules (evaluated top to bottom, first match wins)', type: 'table',
      head: ['Rule', 'Action', 'Source', 'Destination', 'Direction', 'Port', 'Protocol'],
      rows: [
        ['1', 'Allow', 'ALL', '172.16.5.10', 'Inbound', '443', 'HTTPS'],
        ['2', 'Allow', 'ALL', '172.16.5.10', 'Inbound', '80', 'HTTP'],
        ['3', 'Allow', 'ALL', '172.16.5.10', 'Inbound', '22', 'SSH'],
        ['4', 'Allow', '172.16.5.0/24', '172.16.5.10', 'Inbound', '445', 'SMB'],
        ['5', 'Allow', '172.16.5.25', '172.16.5.10', 'Inbound', '5432', 'PostgreSQL'],
        ['6', 'Deny', 'ALL', 'ALL', 'Inbound', 'ALL', 'ALL']
      ] },
    { id: 'S2', title: 'Staff web portal login log', type: 'log', cmd: 'staff portal login history, Nov 20',
      lines: [
        'Nov 20 06:45:10 LOGIN OK      user=msantos   src=172.16.5.21   device=LHS-STAFF-21',
        'Nov 20 06:52:44 LOGIN OK      user=dpark     src=172.16.5.33   device=LHS-STAFF-33',
        'Nov 20 07:12:03 LOGIN FAILED  user=admin     src=203.0.113.50  device=unknown',
        'Nov 20 07:12:03 LOGIN FAILED  user=principal src=203.0.113.50  device=unknown',
        'Nov 20 07:12:04 LOGIN FAILED  user=root      src=203.0.113.50  device=unknown',
        'Nov 20 07:12:04 LOGIN FAILED  user=teacher   src=203.0.113.50  device=unknown',
        'Nov 20 07:12:05 LOGIN FAILED  user=msantos   src=203.0.113.50  device=unknown',
        'Nov 20 07:12:05 LOGIN FAILED  user=student   src=203.0.113.50  device=unknown',
        'Nov 20 07:12:06 LOGIN FAILED  user=webmaster src=203.0.113.50  device=unknown',
        'Nov 20 07:12:07 LOGIN FAILED  user=office    src=203.0.113.50  device=unknown',
        'Nov 20 07:12:08 LOGIN FAILED  user=library   src=203.0.113.50  device=unknown',
        'Nov 20 07:40:19 LOGIN OK      user=kruiz     src=172.16.5.44   device=LHS-STAFF-44'
      ] },
    { id: 'S3', title: 'Perimeter firewall log', type: 'log', cmd: 'firewall log, Nov 20',
      lines: [
        'Nov 20 07:12:02 [ALLOW] SRC=203.0.113.50   DST=172.16.5.10 PROTO=TCP DPT=443',
        'Nov 20 07:20:44 [BLOCK] SRC=198.51.100.140 DST=172.16.5.10 PROTO=TCP DPT=3389',
        'Nov 20 07:25:31 [ALLOW] SRC=172.16.5.25    DST=172.16.5.10 PROTO=TCP DPT=5432',
        'Nov 20 07:31:09 [ALLOW] SRC=172.16.5.33    DST=172.16.5.10 PROTO=TCP DPT=445',
        'Nov 20 07:50:16 [BLOCK] SRC=172.16.5.25    DST=172.16.5.10 PROTO=TCP DPT=8080',
        'Nov 20 07:58:40 [ALLOW] SRC=172.16.5.60    DST=172.16.5.10 PROTO=TCP DPT=443'
      ] },
    { id: 'S4', title: 'Network traffic monitor', type: 'log', cmd: 'netmon, school LAN 172.16.5.0/24',
      lines: [
        'Nov 20 08:30:00 INFO  ICMP baseline: about 40 packets per minute',
        'Nov 20 08:41:02 WARN  ICMP echo-request src=172.16.5.10 dst=172.16.5.255 (broadcast), 1,200 per second',
        'Nov 20 08:41:02 WARN  ICMP echo-reply from 63 hosts (172.16.5.21-.83) to dst=172.16.5.10',
        'Nov 20 08:41:05 ALERT ICMP volume 18,400 packets per minute (baseline 40)',
        'Nov 20 08:41:30 WARN  web server 172.16.5.10 response time 9,800 ms (normal 120 ms)',
        'Nov 20 08:43:00 INFO  requests labeled src=172.16.5.10 come from MAC 3c:22:fb:90:1a:6e on port Gi0/31; server MAC is 00:50:56:aa:10:10'
      ] },
    { id: 'S5', title: 'Network closet door badge log', type: 'table', cmd: 'badge reader export, Nov 20',
      head: ['Entry', 'Time', 'Door', 'Badge', 'Employee', 'Result', 'Door open (sec)'],
      rows: [
        ['1', '06:55:31', 'Network Closet', '5521', 'M. Santos', 'Granted', '4'],
        ['2', '07:20:12', 'Network Closet', '6014', 'D. Park', 'Granted', '3'],
        ['3', '07:36:48', 'Network Closet', '7105', 'K. Ruiz', 'Granted', '38'],
        ['4', '07:58:05', 'Network Closet', '9001', '(not on file)', 'Denied', '0'],
        ['5', '08:10:27', 'Network Closet', '5521', 'M. Santos', 'Granted', '5']
      ] },
    { id: 'S6', title: 'District network security policy', type: 'log',
      lines: [
        'Staff passwords must be at least 8 characters long.',
        'Multifactor authentication is required for staff email.',
        'Wireless access point signal strength must be set so the signal does not extend past the school building.',
        'Switch logins must use the district authentication server.',
        'Staff using the VPN may use split tunneling to reach websites directly.',
        'Visitors must sign in at the front office and wear a visitor badge.'
      ] }
  ],
  parts: [
    { id: 'A-i', group: 'A', label: 'A (i)', verb: 'Explain', pts: 1,
      text: 'Consider the policy in Source 6. Explain how one part of the policy helps protect the school network.',
      rule: 'Names one policy item AND explains how it protects the network.',
      model: 'Item 3 limits the access point signal to the school building. An adversary in the parking lot could not pick up the signal, so they could not eavesdrop on the Wi-Fi or try to break its encryption.',
      checks: [{ k: 'reason' }, { k: 'any', any: ['signal', 'mfa', 'multifactor', 'authentication server', 'visitor', 'item'], msg: 'Point to a specific policy item.' }],
      evidence: [['S6-2', 'S6-3', 'S6-4', 'S6-6']],
      tiles: {
        claim: ['Item 3 keeps the Wi-Fi signal inside the school building.', 'Item 5 lets VPN users reach websites directly.', 'Item 1 sets an 8-character minimum, so passwords are safe.'],
        reason: ['People outside the building cannot pick up the signal to attack it.', 'Split tunneling sends web traffic around the VPN, which is faster for staff.', 'Any 8-character password that meets the policy is hard to guess.'],
        correct: [0, 0]
      } },
    { id: 'A-ii', group: 'A', label: 'A (ii)', verb: 'Explain', pts: 1,
      text: 'Explain how one rule in the current policy could be modified to make the network more secure. Include a specific example in your response.',
      rule: 'Modifies an existing item with a specific change and explains why it is more secure.',
      model: 'Item 5 could prohibit split tunneling. All VPN traffic would then pass through the district network and its firewall, so a staff laptop on home Wi-Fi could not become an unprotected bridge into the school network.',
      checks: [{ k: 'reason' }, { k: 'any', any: ['change', 'modif', 'instead', 'prohibit', 'require', 'increase', 'must'], msg: 'Say how the existing item changes.' }] },
    { id: 'B-i', group: 'B', label: 'B (i)', verb: 'Describe', pts: 1,
      text: 'Describe evidence of a password attack in the staff portal login log. Include specific entries from the log in your response.',
      rule: 'Points to many failed logins from one IP in a short time, citing specific lines.',
      model: 'Lines 3–11 of Source 2 show nine failed logins from 203.0.113.50 for different usernames (admin, principal, root, teacher...) within six seconds, from 07:12:03 to 07:12:08, all from an unknown device.',
      checks: [{ k: 'cite' }, { k: 'any', any: ['fail', 'failed'], msg: 'Mention the failed login attempts.' }],
      evidence: [['S2-3', 'S2-4', 'S2-5', 'S2-6', 'S2-7', 'S2-8', 'S2-9', 'S2-10', 'S2-11']], need: 3,
      tiles: {
        claim: ['Someone ran an online password attack on the staff portal.', 'Someone used msantos to log in from home before school.', 'Someone flooded the staff portal with ICMP traffic.'],
        reason: ['Lines 3–11: nine failed logins from one IP in six seconds.', 'Line 1: msantos logged in at 06:45 from staff PC LHS-STAFF-21.', 'Source 2 shows twelve portal logins in under one hour that day.'],
        correct: [0, 0]
      } },
    { id: 'B-ii', group: 'B', label: 'B (ii)', verb: 'Identify', pts: 1,
      text: 'Identify the IP address of the adversary in the password attack.',
      rule: 'Exactly one IP: 203.0.113.50.',
      model: '203.0.113.50',
      checks: [{ k: 'has', any: ['203.0.113.50'], msg: 'Give the full attacking IP address.' }, { k: 'not', any: ['172.16.5.21', '172.16.5.33', '172.16.5.44', '198.51.100.140', '172.16.5.10'], msg: 'Only one IP: extra IPs cost the point.' }],
      evidence: [['S2-3', 'S2-4', 'S2-5', 'S2-6', 'S2-7', 'S2-8', 'S2-9', 'S2-10', 'S2-11']], need: 1,
      tiles: {
        claim: ['203.0.113.50', '198.51.100.140', '203.0.113.50 and 172.16.5.21'],
        reason: ['It is the source of every failed login on lines 3–11.', 'The firewall blocked it on line 2 of Source 3 at 07:20.', 'Both addresses tried to sign in as msantos that morning.'],
        correct: [0, 0]
      } },
    { id: 'C-i', group: 'C', label: 'C (i)', verb: 'Explain', pts: 1,
      text: 'Explain how one entry in Source 5 indicates a possible tailgating attack. Include the entry number in your response.',
      rule: 'Cites the entry AND explains why it suggests tailgating.',
      model: 'Entry 3 shows one swipe from badge 7105, but the network closet door stayed open 38 seconds while the other granted entries lasted 3–5 seconds. A door held that long after a single swipe suggests a second person walked in behind K. Ruiz.',
      checks: [{ k: 'cite' }, { k: 'any', any: ['38', 'open', 'longer', 'held'], msg: 'Use the door-open time as evidence.' }, { k: 'reason' }],
      evidence: [['S5-3']], need: 1, max: 1,
      tiles: {
        claim: ['Entry 3 points to a possible tailgating attack.', 'Entry 4 points to a possible tailgating attack.', 'Entry 1 points to a possible tailgating attack.'],
        reason: ['One swipe, but the door stayed open 38 sec (others: 3–5).', 'A badge that is not on file was denied at the door at 07:58:05.', 'M. Santos was the first person into the closet, at 06:55:31.'],
        correct: [0, 0]
      } },
    { id: 'C-ii', group: 'C', label: 'C (ii)', verb: 'Identify', pts: 1,
      text: 'Identify one detective control that could confirm whether a second person entered the network closet during that entry.',
      rule: 'One detective control that records or observes who entered: a camera on the door, or a motion sensor paired with a camera.',
      model: 'A security camera recording the network closet door',
      checks: [{ k: 'any', any: ['camera', 'cctv', 'video', 'footage'], msg: 'Name a control that records who walked through.' }] },
    { id: 'D-i', group: 'D', label: 'D (i)', verb: 'Explain', pts: 1,
      text: 'Explain how one connection attempt was blocked by the perimeter firewall. Include evidence from a log file in your response.',
      rule: 'Cites a BLOCK line AND the rule responsible, and explains why it applies.',
      model: 'Source 3 line 5 shows 172.16.5.25 blocked on port 8080. No rule allows port 8080, so the traffic reaches rule 6, which denies all other inbound traffic.',
      checks: [{ k: 'cite' }, { k: 'any', any: ['rule 6', 'deny', 'no rule', 'not allowed', 'not permitted'], msg: 'Name the firewall rule that blocked it.' }, { k: 'reason' }],
      evidence: [['S3-2', 'S3-5'], ['S1-6']], need: 1,
      tiles: {
        claim: ['The firewall blocked 172.16.5.25 from reaching port 8080.', 'The firewall blocked 203.0.113.50 from the portal on 443.', 'The firewall blocked 172.16.5.33 from using SMB on 445.'],
        reason: ['No rule allows 8080, so rule 6 (deny all) applies.', 'Rule 1 matched first and dropped that connection.', 'Rule 4 only allows SMB from the school subnet.'],
        correct: [0, 0]
      } },
    { id: 'D-ii', group: 'D', label: 'D (ii)', verb: 'Describe', pts: 1,
      text: 'Other than allowing all traffic for all services, describe a modification to one firewall rule that would allow the connection attempt identified in part D (i).',
      rule: 'Changes ONE existing rule so the specific blocked connection is allowed.',
      model: 'Change rule 5 so its port is 8080 instead of 5432, which would allow 172.16.5.25 to reach the web server on port 8080.',
      checks: [{ k: 'any', any: ['rule'], msg: 'Name the rule you are modifying.' }, { k: 'not', any: ['disable', 'turn off', 'allow all traffic', 'all ports'], msg: 'The prompt rules out allowing everything.' }] },
    { id: 'D-iii', group: 'D', label: 'D (iii)', verb: 'Write', pts: 1,
      text: 'Write the rule you described in part D (ii) using this format: ALLOW or DENY, inbound or outbound, protocol, port number, source. Example: DENY inbound TCP port 80 from 192.168.1.0/24',
      rule: 'Correct rule syntax that allows the connection from D (i). Scored on its own.',
      model: 'ALLOW inbound TCP port 8080 from 172.16.5.25',
      checks: [{ k: 'fwrule' }] },
    { id: 'D-iv', group: 'D', label: 'D (iv)', verb: 'Describe', pts: 1,
      text: 'Other than allowing the connection attempt identified in part D (i), describe one impact of your modification on incoming network traffic.',
      rule: 'A side effect of your change on other traffic.',
      model: 'Rule 5 would no longer allow port 5432, so the PostgreSQL traffic from 172.16.5.25 seen in Source 3 line 3 would now be blocked by rule 6.',
      checks: [{ k: 'any', any: ['block', 'no longer', 'expose', 'stop', 'risk', 'would now', 'deny'], msg: 'Describe a side effect on other traffic.' }] },
    { id: 'E-i', group: 'E', label: 'E (i)', verb: 'Determine', pts: 1,
      text: 'Apart from the password attack identified in part B, there is evidence of another attack on the school network. Determine the type of attack evidenced in a log file.',
      rule: 'Names ONE attack: a smurf attack (a type of DoS). Naming two attacks where one is wrong earns nothing.',
      model: 'Smurf attack',
      checks: [{ k: 'has', any: ['smurf'], msg: 'Name the specific attack type.' }, { k: 'not', any: ['arp', 'mac flood', 'dns poison', 'evil twin', 'jamming'], msg: 'One attack only: an extra wrong one costs the point.' }],
      evidence: [['S4-2', 'S4-3', 'S4-4', 'S4-6']], need: 1,
      tiles: {
        claim: ['Smurf attack', 'MAC flooding', 'Smurf attack and ARP poisoning'],
        reason: ['Spoofed ICMP requests to the broadcast address flood the server.', 'Frames with many different MACs fill up the switch MAC table.', 'The server slowed down badly, so more than one attack hit it.'],
        correct: [0, 0]
      } },
    { id: 'E-ii', group: 'E', label: 'E (ii)', verb: 'Describe', pts: 1,
      text: 'Describe specific information in the log file that indicates the attack named in part E (i).',
      rule: 'Points to the specific indicators: ICMP echo requests sent to the broadcast address with the victim as the source, and the surge of replies.',
      model: 'Source 4 line 2 shows ICMP echo requests sent to the broadcast address 172.16.5.255 with the web server 172.16.5.10 as the source. Line 3 shows 63 hosts replying to the server, and line 4 shows ICMP jumping from 40 to 18,400 packets per minute.',
      checks: [{ k: 'cite' }, { k: 'any', any: ['broadcast', '172.16.5.255', 'icmp', 'echo', '18,400', '18400'], msg: 'Point to the ICMP requests sent to the broadcast address.' }],
      evidence: [['S4-2', 'S4-3', 'S4-4', 'S4-6']], need: 1,
      tiles: {
        claim: ['Line 2: ICMP requests to 172.16.5.255 list the server as source.', 'Line 1: the normal ICMP baseline is about 40 packets per minute.', 'Line 5: the web server took 9,800 ms to answer each request.'],
        reason: ['Every host replies to the server, so the replies bury it.', 'A baseline proves an attacker is already on the network.', 'Slow pages always mean the server has been hacked.'],
        correct: [0, 0]
      } },
    { id: 'E-iii', group: 'E', label: 'E (iii)', verb: 'Describe', pts: 1,
      text: 'Describe one way an automated system could halt this type of attack in real time.',
      rule: 'An automated control that detects the pattern and acts as it happens.',
      model: 'A network intrusion prevention system could detect the surge of ICMP requests to the broadcast address and immediately block that traffic or shut down switch port Gi0/31.',
      checks: [{ k: 'any', any: ['nips', 'ips', 'intrusion prevention', 'automat', 'block', 'shut'], msg: 'Name the automated system and the action it takes.' }] },
    { id: 'E-iv', group: 'E', label: 'E (iv)', verb: 'Identify', pts: 1,
      text: 'This attack could be mitigated by an automated system such as a firewall, IDS, IPS, or AI. Identify a different countermeasure that could mitigate, prevent, or deter the attack.',
      rule: 'A countermeasure other than the listed automated systems (e.g., segment the network into smaller subnets or VLANs, or disable directed broadcasts on the router).',
      model: 'Segment the school LAN into smaller VLANs so a broadcast reaches fewer hosts.',
      checks: [{ k: 'any', any: ['segment', 'vlan', 'subnet', 'broadcast', 'port security'], msg: 'Name a countermeasure other than an automated system.' }, { k: 'not', any: ['ips', 'ids', 'firewall', ' ai'], msg: 'The prompt already listed those; name a different one.' }] }
  ]
}
];
