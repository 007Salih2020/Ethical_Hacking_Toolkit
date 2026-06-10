# AegisAI Security Report

## Executive Summary

AegisAI completed a defensive assessment using discovery, assessment, threat interpretation, and control mapping. The current run identified material exposure that should be remediated before broader production rollout.

## Scope

- Target: `demo.internal`
- Generated At: `2026-04-19T16:01:29.330132+00:00`
- Assessment Mode: safe orchestration with deterministic mock fallback

## Methodology

Safe orchestration of discovery, assessment, threat enrichment, control mapping, and reporting using real tools when available and deterministic mock outputs otherwise.

## Key Findings

- `FND-0001` Exposed Remote Desktop Service on `10.10.20.20:3389` (high, score 100.0)
- `FND-0007` Security Group Allows RDP From Internet on `iac/main.tf` (critical, score 100.0)
- `FND-0002` Weak TLS Cipher Suite Support on `https://portal.demo.internal` (high, score 86.0)
- `FND-0006` Central Log Forwarding Not Configured on `linux-host-01` (high, score 85.0)
- `FND-0008` Load Balancer Access Logging Disabled on `iac/alb.tf` (high, score 85.0)
- `FND-0003` Outdated Apache HTTP Server Banner on `https://legacy.demo.internal` (medium, score 71.0)
- `FND-0004` Missing Content Security Policy Header on `https://portal.demo.internal` (medium, score 60.0)
- `FND-0005` Missing X-Frame-Options Header on `https://portal.demo.internal` (medium, score 60.0)

## Threat Context

The assessed environment presents a critical risk posture driven by externally reachable services, web application weaknesses, and control coverage gaps.

Business impact: An attacker could pivot from exposed services into credential theft, service disruption, or unauthorized access to regulated workloads if segmentation and monitoring are weak.

Likely attack path: Enumerate exposed services, Exploit weak TLS or outdated public-facing software, Use remote administration exposure for persistence or lateral movement

Remediation priorities: Restrict remote administration, Patch outdated internet-facing software, Strengthen logging and monitoring coverage

## Compliance Gaps

- `cis` CIS Control 12 Network Infrastructure Management: Partial - Management interfaces should be controlled and continuously reviewed.
- `cis` CIS Control 16 Application Software Security: Partial - The application stack is missing standard hardening measures.
- `cis` CIS Control 3 Data Protection: Partial - Sensitive network communications require stronger encryption controls.
- `cis` CIS Control 4 Secure Configuration of Enterprise Assets and Software: Fail - IaC baselines are not preventing insecure network exposure.
- `cis` CIS Control 7 Continuous Vulnerability Management: Fail - Exposure of outdated software indicates patch governance needs improvement.
- `cis` CIS Control 8 Audit Log Management: Fail - Log collection and retention do not meet expected defensive monitoring practices.
- `iso27001` A.12.4 Logging and monitoring (ISO/IEC 27001:2013): Fail - Security-relevant logs are not collected or forwarded with sufficient rigor for monitoring and investigation.
- `iso27001` A.8.20 Network security: Fail - Remote administration exposure increases attack surface and should be restricted to managed pathways.
- `iso27001` A.8.24 Use of cryptography: Fail - Weak cryptographic configuration reduces the effectiveness of data-in-transit protection.
- `iso27001` A.8.28 Secure coding: Partial - The web application is missing basic defensive hardening controls.
- `iso27001` A.8.8 Management of technical vulnerabilities: Fail - Version evidence suggests patching and technical vulnerability management are not current.
- `mitre` T1021.001 Remote Services: Remote Desktop Protocol: Not Assessed - Observed exposure aligns with a common attacker pathway for interactive remote access.
- `mitre` T1190 Exploit Public-Facing Application: Not Assessed - Weak transport controls increase the likelihood of interception or exploitation around public-facing assets.
- `mitre` T1562 Impair Defenses: Not Assessed - Weak monitoring increases the chance that attacker activity will proceed undetected.
- `nist80053` AC-17 Remote Access: Fail - Remote access controls are not sufficiently constrained for the observed exposure.
- `nist80053` AU-6 Audit Record Review, Analysis, and Reporting: Fail - Detection and review capability is weakened by missing or incomplete telemetry.
- `nist80053` SC-13 Cryptographic Protection: Fail - The service does not demonstrate adequate transport-layer cryptographic strength.
- `nist80053` SC-7 Boundary Protection: Fail - Boundary protection is weakened by overly broad network access in infrastructure code.
- `nist80053` SI-10 Information Input Validation: Partial - Observed hardening gaps indicate incomplete secure application protection controls.
- `nist80053` SI-2 Flaw Remediation: Fail - The observed version indicates delayed remediation of known security flaws.

## Recommended Actions

1. Restrict exposed remote administration paths and validate access control.
2. Patch or harden public-facing application services.
3. Centralize logs and prove monitoring coverage for high-risk assets.
4. Track remediation evidence and rerun validation scans.

## Appendix / Raw Findings

### FND-0001 - Exposed Remote Desktop Service
- Severity: high
- Asset: `10.10.20.20:3389`
- Description: Remote Desktop exposure increases the likelihood of credential attack and lateral movement if not strictly restricted.
- Recommendation: Restrict exposure, patch the affected service, validate configuration hardening, and confirm corrective action with rescanning.

### FND-0007 - Security Group Allows RDP From Internet
- Severity: critical
- Asset: `iac/main.tf`
- Description: Terraform security group permits 3389/tcp from 0.0.0.0/0.
- Recommendation: Restrict exposure, patch the affected service, validate configuration hardening, and confirm corrective action with rescanning.

### FND-0002 - Weak TLS Cipher Suite Support
- Severity: high
- Asset: `https://portal.demo.internal`
- Description: Server supports TLS 1.0 and weak ciphers that do not meet a hardened enterprise baseline.
- Recommendation: Restrict exposure, patch the affected service, validate configuration hardening, and confirm corrective action with rescanning.

### FND-0006 - Central Log Forwarding Not Configured
- Severity: high
- Asset: `linux-host-01`
- Description: System logs appear local only with no evidence of forwarding to a central monitoring platform.
- Recommendation: Restrict exposure, patch the affected service, validate configuration hardening, and confirm corrective action with rescanning.

### FND-0008 - Load Balancer Access Logging Disabled
- Severity: high
- Asset: `iac/alb.tf`
- Description: Application Load Balancer access logging is not enabled.
- Recommendation: Restrict exposure, patch the affected service, validate configuration hardening, and confirm corrective action with rescanning.

### FND-0003 - Outdated Apache HTTP Server Banner
- Severity: medium
- Asset: `https://legacy.demo.internal`
- Description: Banner suggests Apache 2.4.49, which is associated with known public vulnerabilities.
- Recommendation: Restrict exposure, patch the affected service, validate configuration hardening, and confirm corrective action with rescanning.

### FND-0004 - Missing Content Security Policy Header
- Severity: medium
- Asset: `https://portal.demo.internal`
- Description: The site does not set a Content-Security-Policy header.
- Recommendation: Restrict exposure, patch the affected service, validate configuration hardening, and confirm corrective action with rescanning.

### FND-0005 - Missing X-Frame-Options Header
- Severity: medium
- Asset: `https://portal.demo.internal`
- Description: The site does not set an X-Frame-Options header.
- Recommendation: Restrict exposure, patch the affected service, validate configuration hardening, and confirm corrective action with rescanning.


## Disclaimer

Authorized use only. Defensive security and compliance purposes only.
