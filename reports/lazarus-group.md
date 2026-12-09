# Lazarus Group — From Bank Heists to AI-Assisted Cyber Operations

**Research date:** 9 December 2026 | **Scope:** Open-source intelligence, SOC detection and incident response | **ATT&CK:** G0032

## Executive summary

Lazarus Group is a North Korean state-sponsored threat group associated with the Reconnaissance General Bureau (RGB), active since at least 2009. Its reported objectives span intelligence collection, financial theft and disruptive operations. The group presents a material risk to financial institutions, cryptocurrency businesses, technology companies and defense organizations. [1]

## 1. Threat actor profile

| Attribute | Assessment |
|---|---|
| Origin | Democratic People's Republic of Korea (DPRK) |
| Common labels | Lazarus Group, Diamond Sleet, ZINC, Labyrinth Chollima |
| Objectives | Financial theft, espionage, disruption |
| Target exposure | Banking, cryptocurrency, software development, defense and aerospace |
| Attribution | Vendor naming conventions overlap but are not interchangeable; APT38, TraderTraitor and other DPRK clusters should be tracked separately where sources distinguish them. |

## 2. The story: evolution of the threat

| Event period | Campaign or incident | Defender lesson |
|---|---|---|
| November 2014 | Sony Pictures intrusion and destructive impact | Protect critical systems, monitor data theft and maintain recoverable backups. |
| February 2016 | Bangladesh Bank theft of $81 million, according to US DOJ allegations | Correlate payment anomalies with endpoint and identity telemetry. |
| May 2017 | WannaCry global ransomware outbreak, attributed by US authorities to North Korea | Patch exposed systems and restrict lateral movement. |
| 2019–2020 | Operation Dream Job: recruitment-themed espionage | Verify recruiters independently and isolate untrusted documents. |
| February 2025 | Bybit theft, approximately $1.5 billion; FBI attributed it to DPRK TraderTraitor | Independently verify high-value transactions and protect signing workflows. |
| March 2025 onward | ESET reported renewed DreamJob targeting of European UAV-related organizations | Monitor suspicious software execution on engineering workstations. |
| August–October 2026 | Microsoft reported expanded Diamond Sleet targeting and increasing AI adoption | Assess identity deception and suspicious activity rather than relying on grammatical errors in phishing messages. |

Sources: [1–6]. These incidents involve related but not necessarily identical operational clusters.

## 3. Malware and tradecraft

| Family or tool | Defensive significance |
|---|---|
| AppleJeus | Trojanized cryptocurrency-related applications; review installation provenance and unexpected network activity. |
| BLINDINGCAN | Remote-access malware; investigate unexpected remote-control behavior. |
| HOPLIGHT | Backdoor associated with DPRK activity; correlate endpoint and network evidence. |
| WannaCry | Ransomware with worm-like propagation; monitor unusual SMB activity and mass file changes. |
| PowerShell, Rundll32, Regsvr32 | Legitimate Windows utilities that can be abused; evaluate process ancestry, signer, file provenance and network context. |

Refer to MITRE's software and technique mappings [1] for campaign-specific evidence. A legitimate binary name alone is not an IOC or attribution evidence.

## 4. Recruitment-themed threats: a SOC scenario

An engineer receives an apparently legitimate job opportunity and is asked to inspect a document or complete a coding exercise. The security team should consider the possibility of malicious software disguised as recruitment material. ESET documented a DreamJob campaign using a decoy job description and a modified PDF reader [5].

A separate, illustrative developer-workstation scenario involves a repository supplied by an unknown recruiter. Monitor package-manager activity, unexpected child processes, new executable files and outbound connections. This scenario is a hunting hypothesis, not a claim that every DreamJob infection uses npm.

## 5. AI-assisted operations: evidence versus speculation

Microsoft's 29 October 2026 report describes Diamond Sleet as accelerating its adoption of AI. It also documents broader DPRK actor use of AI for research, deceptive identities, content production and software development. Different clusters have different levels of adoption [6].

**Supported:** AI is being used to improve operator productivity and existing workflows. Microsoft describes these operations as human-directed.

**Not established by the cited evidence:** that AppleJeus, BLINDINGCAN or WannaCry contain an embedded LLM, autonomously choose targets, or possess AI-driven evasion at runtime. AI-assisted development is not the same as AI-powered malware.

## 6. MITRE ATT&CK mapping and detection opportunities

| Technique | ID | Defensive telemetry |
|---|---|---|
| Spearphishing via Service | T1566.003 | Email, user reports, messaging security telemetry where authorized |
| Malicious File | T1204.002 | EDR, file origin and execution |
| PowerShell | T1059.001 | Process creation, PowerShell operational logs |
| Rundll32 | T1218.011 | EDR, Sysmon process creation and image loads |
| Regsvr32 | T1218.010 | Process ancestry, DLL provenance and network telemetry |
| Scheduled Task | T1053.005 | Security event 4698, Task Scheduler logs |
| Web Protocols | T1071.001 | DNS, proxy, firewall and endpoint network events |
| Exfiltration Over C2 Channel | T1041 | Egress volume, process-to-network correlation |

Mapping references: [1,2]. The detection ideas below are proposed defensive analytics, not vendor-validated rules.

## 7. SOC detection engineering — Elastic

Use ECS-normalized endpoint data. Example KQL hunting filters:

**Unusual Windows proxy execution**
```kql
event.category:process and event.type:start and
process.name:(rundll32.exe or regsvr32.exe) and
process.parent.name:(powershell.exe or cmd.exe or wscript.exe)
```

**Encoded PowerShell invocation**
```kql
event.category:process and event.type:start and
process.name:(powershell.exe or pwsh.exe) and
process.args:("-enc" or "-EncodedCommand")
```

**Developer workstation investigation**
```kql
event.category:process and event.type:start and
process.parent.name:(node.exe or node or npm or npm.cmd) and
process.name:(powershell.exe or cmd.exe or bash or sh)
```

These filters are intentionally broad starting points. Validate field population, case normalization and operating-system coverage in your environment. Correlate with recent downloads, unusual destination domains, unsigned payloads, user reports and known-good development workflows before escalation. Encoded PowerShell and package-manager child processes can be legitimate. No single match establishes Lazarus attribution.

## 8. Investigation and response

1. Confirm the user, hostname, process tree, timestamps and file origin.
2. Preserve relevant endpoint, identity, DNS, proxy and package-management evidence.
3. Review recent recruiter communications and downloads with user consent and organizational authorization.
4. Scope related endpoints using verified file hashes and behavioral evidence.
5. Isolate affected hosts where compromise is suspected; coordinate credential and token revocation with incident response.
6. For financial systems, notify fraud and payment teams and review transaction integrity independently.
7. Rebuild or remediate affected systems, validate recovery and update detections.

## 9. IOC handling and limitations

This report does not invent hashes, domains or IP addresses. Obtain campaign-specific indicators from original advisories and record source, first/last seen, confidence and expiration. Treat indicators as time-sensitive and corroborate with behavior. No live malware was executed and the sample queries were not tested in a SIEM lab. This is an independent synthesis of public reporting, not original incident forensics.

## References

1. [MITRE ATT&CK — Lazarus Group G0032](https://attack.mitre.org/groups/G0032/)
2. [MITRE ATT&CK — Operation Dream Job C0022](https://attack.mitre.org/campaigns/C0022/)
3. [US DOJ — Sony, Bangladesh Bank and WannaCry case (2018)](https://www.justice.gov/archives/opa/pr/north-korean-regime-backed-programmer-charged-conspiracy-conduct-multiple-cyber-attacks-and)
4. [FBI IC3 — Bybit attribution, 26 February 2025](https://www.ic3.gov/PSA/2025/PSA250226)
5. [ESET — Lazarus targets the UAV sector (2025)](https://www.eset.com/blog/en/research/gotta-fly-lazarus-targets-uav-sector/)
6. [Microsoft Threat Intelligence — Tracking AI adoption in North Korean threat actor tradecraft, 29 October 2026](https://www.microsoft.com/en-us/security/blog/2026/10/29/tracking-ai-adoption-in-north-korean-threat-actor-tradecraft/)
7. [US DOJ — Expanded North Korean hacking case (2021)](https://www.justice.gov/usao-cdca/pr/3-north-korean-military-hackers-indicted-wide-ranging-scheme-commit-cyber-attacks-and)

---
*Independent cybersecurity research and SOC-focused learning.*
