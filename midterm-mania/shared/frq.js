/* Midterm Mania — shared content for the Unit 3 practice FRQ "Firewall Rule Analysis"
   (Juniper Lane Books). Topic 3.4 Protecting Networks: Firewalls. LO 3.4.B, 3.4.D.
   Every mode in Midterm Mania uses ONLY this question and its answer key.
   The point checker (MM.scoreA / MM.scoreB) gives hints, not official scores.
*/
window.MM = (function () {
  const MM = {};

  MM.title = 'Unit 3 Practice FRQ: Firewall Rule Analysis';
  MM.directions = 'Read Source 1 carefully, then answer both parts of the question. Cite specific evidence from the source, such as rule numbers, IP addresses, and ports. Suggested time: 20 minutes. Total: 5 points.';
  MM.scenario = [
    'Juniper Lane Books is a small online bookstore. Its public web server sits in a screened subnet (DMZ) at IP address 203.0.113.10. The company\'s network security policy lists these requirements for the web server:'
  ];
  MM.policy = [
    'Customers on the internet must be able to reach the website using HTTPS only.',
    'Only the IT administrator\'s workstation (10.0.5.20) may manage the server using SSH.',
    'All other inbound traffic to the server must be denied.'
  ];
  MM.threat = 'Last week, a threat-intelligence report warned that the IP address 198.51.100.77 is attempting brute-force SSH logins against online retailers. A technician added Rule 4 in response. The firewall now uses the access control list (ACL) below.';
  MM.rules = [
    { n: 1, action: 'Allow', src: 'ALL', dst: '203.0.113.10', dir: 'Inbound', port: '443', proto: 'HTTPS' },
    { n: 2, action: 'Allow', src: 'ALL', dst: '203.0.113.10', dir: 'Inbound', port: '22', proto: 'SSH' },
    { n: 3, action: 'Allow', src: '10.0.5.20', dst: '203.0.113.10', dir: 'Inbound', port: '22', proto: 'SSH' },
    { n: 4, action: 'Deny', src: '198.51.100.77', dst: '203.0.113.10', dir: 'Inbound', port: 'ALL', proto: 'ALL' },
    { n: 5, action: 'Allow', src: 'ALL', dst: '203.0.113.10', dir: 'Inbound', port: '80', proto: 'HTTP' },
    { n: 6, action: 'Allow', src: 'ALL', dst: '203.0.113.10', dir: 'Inbound', port: '21', proto: 'FTP' },
    { n: 7, action: 'Deny', src: 'ALL', dst: '203.0.113.10', dir: 'Inbound', port: '23', proto: 'Telnet' },
    { n: 8, action: 'Deny', src: 'ALL', dst: 'ALL', dir: 'Inbound', port: 'ALL', proto: 'ALL' }
  ];
  MM.note = 'Rules are processed in order from Rule 1 to Rule 8.';
  MM.parts = {
    a: { label: '(a)', verb: 'Identify', dok: 2, pts: 2,
      text: 'Identify the rule in Source 1 that creates the greatest risk to the web server. Cite the rule number and use evidence from Source 1 to support your answer.' },
    b: { label: '(b)', verb: 'Explain', dok: 3, pts: 3,
      text: 'The security team reports that Rule 4 is not stopping the SSH login attempts from 198.51.100.77. Explain why Rule 4 fails to block this traffic. Then explain how changing the rule set would stop the attack while still meeting the company\'s requirements.' }
  };

  /* ---------- answer key (from the teacher key) ---------- */
  MM.key = {
    a: [
      { id: 'a1', short: 'Names Rule 2', earned: 'Identifies Rule 2 as the rule creating the greatest risk.' },
      { id: 'a2', short: 'Evidence from Source 1', earned: 'Cites evidence from Source 1: Rule 2 allows SSH (port 22) from ALL sources, but policy says only 10.0.5.20 may use SSH. Credit also for linking Rule 2 to the brute-force threat from 198.51.100.77.' }
    ],
    b: [
      { id: 'b1', short: 'First-match order', earned: 'Explains first-match processing: the firewall reads rules in order, and the attacker\'s SSH traffic matches Rule 2 (Allow ALL, port 22) before it reaches Rule 4, so Rule 4 is never applied.' },
      { id: 'b2', short: 'A valid change', earned: 'Describes a valid change. Any of: delete Rule 2; change Rule 2\'s source to 10.0.5.20; move Rule 4 above Rules 1 and 2.' },
      { id: 'b3', short: 'Resulting traffic', earned: 'Explains the resulting traffic flow: 198.51.100.77\'s SSH is now denied (by Rule 4 or by Rule 8), the admin at 10.0.5.20 can still use SSH (Rule 3), and customers can still reach HTTPS (Rule 1).' }
    ],
    sampleA: 'Rule 2 creates the greatest risk. It allows inbound SSH on port 22 from ALL source addresses, but the policy says only the admin workstation at 10.0.5.20 may use SSH. This exposes the server\'s remote management login to anyone on the internet, including the attacker at 198.51.100.77 who is attempting brute-force SSH logins.',
    sampleB: 'The firewall checks rules from top to bottom and acts on the first rule that matches. When 198.51.100.77 sends SSH traffic on port 22, it matches Rule 2 (Allow, source ALL, port 22) first, so the traffic is allowed and the firewall never reaches the Deny in Rule 4. To fix this, the administrator should delete Rule 2 and move Rule 4 to the top of the list. Now the attacker\'s traffic matches Rule 4 first and is denied. Any other outside SSH attempt falls through to Rule 8 and is denied. The admin workstation 10.0.5.20 still matches Rule 3, so remote management keeps working, and customers still reach the website through Rule 1 (HTTPS).',
    notesA: [
      'Rule 5 (HTTP) or Rule 6 (FTP) with accurate evidence earns the evidence point only (1/2). Both violate policy, but neither exposes admin access to a known, active brute-force attacker.',
      'Rule 4 earns 0 points for the identification. Its placement is a flaw, but it is a Deny rule and does not itself create exposure.',
      'Evidence must come from the source. "SSH is dangerous" with no reference to ALL, port 22, or the 10.0.5.20 requirement earns no evidence point.'
    ],
    notesB: [
      'Point 1 requires the idea of order or first match. "Rule 4 is wrong" or "the firewall is broken" earns nothing.',
      'Credit the change for moving Rule 4 alone. Moving Rule 4 stops 198.51.100.77, but SSH stays open to every other IP. Point 3 still requires an accurate description of what traffic is allowed and denied after the change.',
      'Deleting Rule 3 or adding a rule that blocks all SSH loses point 3, because the admin can no longer manage the server.',
      'Strong responses also mention removing Rules 5 and 6 to meet the HTTPS-only policy. Praise it, but it is not required for credit.'
    ],
    misconceptions: [
      'Deny rules always win. They don\'t. The first matching rule wins, whether it allows or denies (EK 3.4.B.2).',
      'Rule 3 protects SSH. It is shadowed by Rule 2, so it has no effect until Rule 2 is removed or narrowed.',
      'More rules means more security. Rules 5, 6, and 7 add complexity, and two of them add risk.'
    ]
  };

  /* ---------- sample student responses, scored with the key (Jury Room) ---------- */
  MM.samples = [
    { part: 'a', text: 'Rule 2 creates the greatest risk. It allows SSH on port 22 from ALL sources, but the policy says only the admin workstation at 10.0.5.20 may use SSH, so the attacker at 198.51.100.77 can keep guessing passwords.', pts: [1, 1],
      why: ['Names Rule 2.', 'Cites ALL, port 22 and the 10.0.5.20 requirement, and links it to the attacker.'] },
    { part: 'a', text: 'Rule 6 is the biggest risk. It allows FTP on port 21 from ALL sources, and the policy says customers should reach the server using HTTPS only, so FTP should not be open at all.', pts: [0, 1],
      why: ['Rule 6 is not the greatest risk: it does not expose admin access to the active attacker.', 'The evidence about Rule 6 is accurate and from the source, so it earns the evidence point (key: 1/2 for Rule 5 or 6).'] },
    { part: 'a', text: 'Rule 2, because SSH is dangerous.', pts: [1, 0],
      why: ['Names Rule 2.', 'No evidence from Source 1: nothing about ALL, port 22, or the 10.0.5.20 requirement.'] },
    { part: 'a', text: 'Rule 4 creates the greatest risk because it sits below Rules 1 through 3, so it never gets a chance to block the attacker at 198.51.100.77 before the Allow rules match.', pts: [0, 0],
      why: ['Rule 4 earns 0 for the identification. It is a Deny rule and does not itself create exposure.', 'This student is describing part (b), not the riskiest rule, so no evidence point.'] },
    { part: 'a', text: 'Rule 2. It lets anyone on the internet open SSH on port 22, even though only 10.0.5.20 is supposed to.', pts: [1, 1],
      why: ['Names Rule 2.', 'Short, but it cites "anyone" (ALL), port 22, and the 10.0.5.20 policy. Length does not decide the score.'] },
    { part: 'b', text: 'Rule 4 is wrong because the technician typed it incorrectly, so the firewall ignores it. The administrator should delete Rule 2.', pts: [0, 1, 0],
      why: ['"Rule 4 is wrong" earns nothing. There is no idea of order or first match.', 'Deleting Rule 2 is one of the valid changes.', 'No description of the traffic after the change.'] },
    { part: 'b', text: 'The firewall reads rules from top to bottom and stops at the first match. The attacker\'s SSH matches Rule 2 first, so Rule 4 never runs. Move Rule 4 to the top. Now 198.51.100.77 is denied, customers still reach HTTPS through Rule 1, and the admin still uses SSH through Rule 3.', pts: [1, 1, 1],
      why: ['Explains first-match order with Rule 2.', 'Moving Rule 4 alone is credited.', 'Accurately describes the attacker, customers and admin after the change.'] },
    { part: 'b', text: 'Deny rules always override allow rules, so Rule 4 should have worked and the firewall must be broken. To fix it, delete Rule 3 so nobody can use SSH anymore, which completely stops the brute-force attack from 198.51.100.77 and makes the server much safer.', pts: [0, 0, 0],
      why: ['"Deny rules always win" is the classic misconception, and "the firewall is broken" earns nothing.', 'Deleting Rule 3 does not stop the attack: Rule 2 still allows all SSH.', 'Blocking all SSH would also lock out the admin, which fails the requirement.'] },
    { part: 'b', text: 'Because rules are checked in order, the attacker\'s traffic hits Rule 2 (Allow ALL, port 22) before Rule 4. Change Rule 2\'s source from ALL to 10.0.5.20. Then the attacker\'s SSH falls through to Rule 4 and is denied.', pts: [1, 1, 0],
      why: ['Explains order and that Rule 2 matches first.', 'Narrowing Rule 2\'s source to 10.0.5.20 is a valid change.', 'Only covers the attacker. Point 3 also needs the admin (still allowed) and customers (still reach HTTPS).'] },
    { part: 'b', text: 'The firewall processes the rules top-down, so the attacker\'s SSH matches Rule 2 first and is allowed. To fix it, add a new Rule 9 at the bottom that denies all SSH traffic. After that, the attacker can\'t log in and the server is protected.', pts: [1, 0, 0],
      why: ['Explains top-down order with Rule 2.', 'A Rule 9 after Rule 8 would never be reached, and it is not one of the valid changes.', 'The description is inaccurate: nothing changes for the attacker, and blocking all SSH would lock out the admin anyway.'] },
    { part: 'b', text: 'Rule 2 comes first and allows SSH from everyone, so the attacker\'s traffic is allowed before it reaches Rule 4. Delete Rule 2. The attacker\'s SSH then reaches Rule 4 and is denied, the admin at 10.0.5.20 still matches Rule 3, and customers still get HTTPS through Rule 1.', pts: [1, 1, 1],
      why: ['"Comes first ... before it reaches Rule 4" is the first-match idea.', 'Deleting Rule 2 is a valid change.', 'Describes all three groups accurately.'] }
  ];

  /* ---------- scaffolds (Five Locks) ---------- */
  MM.hints = {
    a1: 'Which rule lets the most dangerous traffic in? Look for a management service open to ALL sources.',
    a2: 'Quote the rule\'s source and port, then the policy line it breaks.',
    b1: 'How does a firewall read the list? Which rule does the attacker\'s SSH packet hit first?',
    b2: 'Name ONE change: delete a rule, narrow a rule\'s source, or move a rule.',
    b3: 'After your change, say what happens to three groups: the attacker, the admin, and customers.'
  };
  MM.starters = {
    a: ['Rule ___ creates the greatest risk. ', 'It allows ___ on port ___ from ___ sources, ', 'but the policy says ___.'],
    b: ['The firewall checks rules ___ and acts on the ___ rule that matches. ', 'The attacker\'s SSH traffic matches Rule ___ first, so ___. ', 'To fix this, the administrator should ___. ', 'After the change, 198.51.100.77 ___, the admin at 10.0.5.20 ___, and customers ___.']
  };

  /* ---------- sentence choices (Answer Workshop). ok:true marks the credited choice. Keep lengths close. ---------- */
  MM.steps = [
    { part: 'a', point: 'a1', q: 'Part (a), point 1: which rule do you name?',
      opts: [
        { t: 'Rule 2 creates the greatest risk to the web server.', ok: true },
        { t: 'Rule 4 creates the greatest risk to the web server.', why: 'Rule 4 is a Deny rule. Its placement is a flaw, but it creates no exposure, so it earns 0 for the identification.' },
        { t: 'Rule 6 creates the greatest risk to the web server.', why: 'FTP breaks the HTTPS-only policy, but it does not expose admin access to the attacker. The key gives Rule 5 or 6 the evidence point only.' }] },
    { part: 'a', point: 'a2', q: 'Part (a), point 2: which evidence supports it?',
      opts: [
        { t: 'It allows SSH on port 22 from ALL sources, but the policy says only 10.0.5.20 may use SSH.', ok: true },
        { t: 'It allows HTTP on port 80 from ALL sources, which breaks the HTTPS-only rule in the policy.', why: 'That is accurate evidence, but for Rule 5. It does not support Rule 2.' },
        { t: 'SSH is a dangerous protocol that attackers love to use when they break into web servers.', why: 'No evidence from Source 1. The key says "SSH is dangerous" with no reference to ALL, port 22 or 10.0.5.20 earns nothing.' }] },
    { part: 'b', point: 'b1', q: 'Part (b), point 1: why does Rule 4 fail?',
      opts: [
        { t: 'Firewalls use the first rule that matches, and the attacker\'s SSH matches Rule 2 (Allow ALL, port 22) before Rule 4.', ok: true },
        { t: 'Deny rules always beat allow rules, so Rule 4 should have stopped the attacker unless the firewall itself is broken.', why: 'The first matching rule wins, allow or deny. "The firewall is broken" earns nothing.' },
        { t: 'Rule 4 fails because the technician typed it wrong, and the firewall cannot read a Deny rule written that way.', why: '"Rule 4 is wrong" earns nothing. Point 1 needs the idea of order or first match.' }] },
    { part: 'b', point: 'b2', q: 'Part (b), point 2: what change fixes it?',
      opts: [
        { t: 'Change Rule 2\'s source from ALL to 10.0.5.20.', ok: true },
        { t: 'Delete Rule 4.', why: 'Rule 4 is the only rule aimed at the attacker, and Rule 2 would still let its SSH traffic in.' },
        { t: 'Delete Rule 3, since Rule 2 already gives the admin SSH access.', why: 'Rule 2 would still allow the attacker. And deleting Rule 3 loses point 3 in the key.' }] },
    { part: 'b', point: 'b3', q: 'Part (b), point 3: what does traffic look like after the change?',
      opts: [
        { t: 'Now 198.51.100.77\'s SSH reaches Rule 4 and is denied, the admin still matches Rule 2, and customers still reach HTTPS through Rule 1.', ok: true },
        { t: 'Now every SSH connection to the server is blocked, including the admin\'s, which stops the attacker and makes the server as safe as possible.', why: 'Locking out the admin fails the company\'s requirement, so this loses point 3.' },
        { t: 'Now the attacker\'s traffic matches Rule 2 first and is denied, while the admin and the customers both connect through Rule 8 at the bottom.', why: 'Rule 2 is an Allow rule and Rule 8 denies everything. This misdescribes the traffic flow.' }] }
  ];

  /* ---------- Myth or Fact Dunk Tank. r[0] is the correct reason; the game shuffles. Keep reason lengths close. ---------- */
  MM.myths = [
    { s: 'Rule 4 blocks the attacker\'s SSH traffic from 198.51.100.77.', fact: false,
      r: ['Rule 2 (Allow ALL, port 22) matches the attacker first, so Rule 4 never runs.', 'Rule 4 only covers HTTPS, so SSH on port 22 is outside what it blocks.', 'Rule 8 overrides Rule 4, because the last rule in a list always wins.'] },
    { s: 'Deny rules always win over allow rules.', fact: false,
      r: ['The first matching rule wins, whether it allows or denies (EK 3.4.B.2).', 'Deny rules win only when they come from a threat report, like Rule 4.', 'Allow rules always win, which is exactly why Rule 2 lets the attacker in.'] },
    { s: 'Rule 3 currently has no effect on any traffic.', fact: true,
      r: ['Rule 2 already allows all SSH, so traffic from 10.0.5.20 matches Rule 2 first.', 'Rule 3 is switched off by the firewall because its source is a private 10.x address.', 'Rule 3 only starts working after Rule 4 has blocked the attacker\'s traffic.'] },
    { s: 'Deleting Rule 3 would stop the brute-force attack.', fact: false,
      r: ['Rule 2 would still allow SSH from ALL sources, including 198.51.100.77.', 'Rule 3 is the rule letting the attacker in, so deleting it closes the hole.', 'It would stop the attack, and the admin could keep using Rule 4 instead.'] },
    { s: 'Moving Rule 4 above Rule 2 would stop the attacker\'s SSH.', fact: true,
      r: ['The attacker\'s traffic would match Rule 4 first and be denied.', 'Rule 4 would then beat Rule 2 because deny rules always win.', 'Rule 2 would stop matching SSH once it sits below Rule 4.'] },
    { s: 'Changing Rule 2\'s source from ALL to 10.0.5.20 still lets the admin manage the server.', fact: true,
      r: ['Admin SSH from 10.0.5.20 would match the narrowed Rule 2 (or Rule 3).', 'The admin would be blocked by Rule 2, but Rule 8 lets admin traffic in later.', 'Rule 4 lets the admin through, because it only denies one IP address.'] },
    { s: 'Rule 5 meets the company\'s policy.', fact: false,
      r: ['Rule 5 allows HTTP on port 80, and the policy says HTTPS only.', 'Rule 5 is fine, because HTTP and HTTPS both use port 443.', 'Rule 5 breaks policy because it allows SSH from ALL sources.'] },
    { s: 'Rule 7 (Deny Telnet) makes the server safer than it would be without it.', fact: false,
      r: ['Telnet would already be denied by Rule 8, so Rule 7 changes nothing.', 'Telnet is encrypted, so blocking it lowers security instead of raising it.', 'Rule 7 also blocks SSH, so it would lock the admin out of the server.'] },
    { s: 'Customers can reach the website over HTTPS right now.', fact: true,
      r: ['Rule 1 allows port 443 from ALL, and it is the first rule checked.', 'Rule 8 allows all inbound traffic that makes it to the bottom.', 'Customers match Rule 5, which allows web traffic on port 443.'] },
    { s: 'Adding a Rule 9 that denies 198.51.100.77 would stop the attack.', fact: false,
      r: ['Rule 9 would sit after Rule 2 and Rule 8, so SSH would never reach it.', 'Rule 9 would work, because the newest rules are checked before old ones.', 'Rule 9 would stop it, but only for HTTPS traffic arriving on port 443.'] },
    { s: 'Rule 2 is the rule that creates the greatest risk to the web server.', fact: true,
      r: ['It opens SSH to ALL sources, but the policy says only 10.0.5.20 may use SSH.', 'It is the second rule, and rules near the top always carry the most risk.', 'It allows FTP on port 21 from ALL, which the policy says is not needed.'] },
    { s: 'The attacker at 198.51.100.77 can reach the website on port 443 right now.', fact: true,
      r: ['Rule 1 allows port 443 from ALL, and it matches before Rule 4.', 'Rule 4 lets the attacker use HTTPS but blocks only SSH traffic.', 'Rule 8 lets through any traffic that Rules 1 to 7 did not match.'] },
    { s: 'More firewall rules always means more security.', fact: false,
      r: ['Rules 5 and 6 add exposure, and Rule 7 adds clutter without any effect.', 'More rules is always safer, as long as the deny-all stays at the bottom.', 'Fewer rules is always safer, so this firewall should keep only Rule 8.'] },
    { s: 'FTP traffic on port 21 is allowed to the server right now.', fact: true,
      r: ['Rule 6 allows port 21 from ALL before the deny-all in Rule 8.', 'Rule 7 allows FTP, because it only denies Telnet on port 23.', 'Rule 1 allows FTP, because it covers every kind of web service.'] },
    { s: 'Moving Rule 4 to the top also keeps SSH closed to every other outside IP.', fact: false,
      r: ['Rule 2 still allows SSH from ALL, so only 198.51.100.77 is blocked.', 'Rule 4 denies every source once it sits at the very top of the list.', 'Rule 8 moves up along with Rule 4 and blocks all the other SSH.'] },
    { s: 'Rule 8 denies any inbound traffic that no earlier rule matched.', fact: true,
      r: ['It denies ALL inbound traffic and sits last, so it catches the leftovers.', 'It only denies Telnet, which is why Rule 7 sits right above it.', 'It allows anything that reaches it, unless Rule 4 blocked it first.'] }
  ];

  /* ---------- Red Pen Editor. earns = points the draft already earns (checked against MM.scoreA/B). ---------- */
  MM.redpen = [
    { part: 'a', draft: 'Rule 2, because SSH is risky.', earns: [1, 0],
      note: 'Names the right rule, but "SSH is risky" is not evidence from Source 1.' },
    { part: 'a', draft: 'Rule 6 creates the greatest risk because it allows FTP on port 21 from ALL sources, and the policy does not need FTP.', earns: [0, 1],
      note: 'Accurate evidence, wrong rule. FTP breaks policy, but it does not expose admin access to the attacker.' },
    { part: 'b', draft: 'Rule 4 is wrong. To fix it, delete Rule 2. Then the attacker\'s SSH reaches Rule 4 and is denied, the admin at 10.0.5.20 still uses Rule 3, and customers still reach HTTPS through Rule 1.', earns: [0, 1, 1],
      note: '"Rule 4 is wrong" never explains first-match order. Everything after that is solid.' },
    { part: 'b', draft: 'The firewall checks rules from top to bottom and uses the first match, so the attacker\'s SSH matches Rule 2 before Rule 4. The administrator should fix the rules so the attacker is blocked.', earns: [1, 0, 0],
      note: 'Great first-match explanation, then "fix the rules" names no change and describes no traffic.' },
    { part: 'b', draft: 'Because rules are checked in order, the attacker\'s SSH hits Rule 2 first, so Rule 4 is never applied. To fix it, delete Rule 3 so nobody can use SSH. Now the attacker is denied.', earns: [1, 0, 0],
      note: 'Deleting Rule 3 does not stop the attack (Rule 2 still allows SSH) and would lock out the admin.' },
    { part: 'b', draft: 'Rules are processed top-down, and the attacker\'s traffic matches Rule 2 (Allow ALL, port 22) before Rule 4. Change Rule 2\'s source to 10.0.5.20. Now the attacker\'s SSH falls to Rule 4 and is denied.', earns: [1, 1, 0],
      note: 'Only the attacker is covered. Point 3 also needs the admin and the customers.' }
  ];

  /* ---------- point checker (hints only) ---------- */
  const has = (t, re) => re.test(t);
  MM.scoreA = function (text) {
    const t = (text || '').trim(); const low = t.toLowerCase();
    const m = low.match(/rule\s*#?\s*(\d|two|four|five|six)\b/);
    const word = { two: '2', four: '4', five: '5', six: '6' };
    const first = m ? (word[m[1]] || m[1]) : null;
    const a1 = first === '2';
    let a2 = false;
    if (first === '2' || !first) a2 = (has(low, /\b(all|any|anyone|everyone|every|internet|anybody)\b/) && has(low, /\b(22|ssh)\b/) && has(low, /(10\.0\.5\.20|admin|only)/)) || (has(low, /198\.51\.100\.77/) && has(low, /\b(ssh|22|brute)/));
    else if (first === '5' || first === '6') a2 = has(low, /\b(80|http|21|ftp)\b/) && has(low, /(policy|https only|https-only|not needed|unencrypted|all sources|\ball\b)/);
    const tips = [];
    if (!t) tips.push('Blank. A blank part can never earn a point.');
    else {
      if (first === '4') tips.push('Rule 4 is a Deny rule. It earns 0 for the identification.');
      if (first === '5' || first === '6') tips.push('Rule ' + first + ' breaks policy, but it does not expose admin access to the attacker. Expect the evidence point only.');
      if (!first) tips.push('Name a rule number.');
      if (!a2) tips.push('Evidence: quote the source (ALL), the port (22) and the policy line (only 10.0.5.20).');
    }
    return { pts: [a1 ? 1 : 0, a2 ? 1 : 0], tips: tips };
  };
  MM.scoreB = function (text) {
    const t = (text || '').trim(); const low = t.toLowerCase().replace(/’/g, "'");
    const b1 = has(low, /(order|first match|first rule|first matching|top to bottom|top-down|top down|in sequence|sequential|from rule 1|comes first|matches rule 2 first|rule 2 first|before (it )?(reaches|gets to|hits|ever reaches)|never (reaches|gets to|applied|runs))/);
    const b2 = has(low, /(delete|remove|get rid of|take out|eliminate|erase)\s+rule\s*#?\s*2\b/) ||
      (has(low, /(change|edit|modify|restrict|limit|update|narrow|set)\s+rule\s*#?\s*2\b/) && has(low, /10\.0\.5\.20/)) ||
      has(low, /(move|put|place|reorder|shift|raise)\s+rule\s*#?\s*4\s*(to|at|above|before|first|ahead|up)/) || has(low, /rule\s*4\s+(to|at)\s+the\s+top/);
    const atk = has(low, /(198\.51\.100\.77|attacker)/) && has(low, /(denied|deny|blocked|block|stopped|dropped|can't|cannot|no longer)/);
    const adm = has(low, /(10\.0\.5\.20|admin)/) && has(low, /(still|can |allowed|keeps|continues|rule 3|works)/);
    const cus = has(low, /(customer|https|rule 1|443|website)/) && has(low, /(still|can |allowed|reach|continue)/);
    const breaks = has(low, /(delete|remove)\s+rule\s*#?\s*3\b/) || has(low, /(block|deny)\s+(all|every)\s+ssh/) || has(low, /nobody can use ssh/);
    const b3 = atk && adm && cus && !breaks;
    const tips = [];
    if (!t) tips.push('Blank. A blank part can never earn a point.');
    else {
      if (!b1) tips.push('Point 1: say the firewall uses the FIRST matching rule, and the attacker\'s SSH matches Rule 2 before Rule 4.');
      if (!b2) tips.push('Point 2: name one change (delete Rule 2, change Rule 2\'s source to 10.0.5.20, or move Rule 4 to the top).');
      if (breaks) tips.push('Deleting Rule 3 or blocking all SSH locks out the admin, which loses point 3.');
      else if (!b3) tips.push('Point 3: describe all three groups after the change: ' + [atk ? null : 'the attacker (denied)', adm ? null : 'the admin at 10.0.5.20 (still allowed)', cus ? null : 'customers (still reach HTTPS)'].filter(Boolean).join(', ') + '.');
      if (has(low, /deny rules? (always )?(win|override|beat)/)) tips.push('Careful: deny rules do NOT always win. The first match wins.');
    }
    return { pts: [b1 ? 1 : 0, b2 ? 1 : 0, b3 ? 1 : 0], tips: tips };
  };

  /* ---------- render Source 1 (shared by every mode) ---------- */
  MM.sourceHTML = function () {
    const e = s => String(s).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
    return '<div class="mm-src"><div class="mm-src-h">Source 1: Perimeter Firewall Configuration</div>' +
      MM.scenario.map(p => '<p>' + e(p) + '</p>').join('') +
      '<ul>' + MM.policy.map(p => '<li>' + e(p) + '</li>').join('') + '</ul><p>' + e(MM.threat) + '</p>' +
      '<table class="mm-acl"><thead><tr><th>Rule</th><th>Action</th><th>Source</th><th>Destination</th><th>Direction</th><th>Port</th><th>Protocol</th></tr></thead><tbody>' +
      MM.rules.map(r => '<tr><td>' + r.n + '</td><td>' + r.action + '</td><td>' + r.src + '</td><td>' + r.dst + '</td><td>' + r.dir + '</td><td>' + r.port + '</td><td>' + r.proto + '</td></tr>').join('') +
      '</tbody></table><p class="mm-note"><b>Note:</b> ' + e(MM.note) + '</p></div>';
  };

  return MM;
})();
