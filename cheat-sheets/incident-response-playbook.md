# 🚨 Incident Response Playbook

> Standard operating procedures for common security incidents.

---

## Ransomware Incident

### Immediate Actions (First 15 minutes)
1. **ISOLATE** - Disconnect infected systems from network
2. **IDENTIFY** - Determine scope: which systems, what variant
3. **NOTIFY** - Alert IR team, management, legal
4. **PRESERVE** - Do NOT power off (memory analysis), take photos

### Short-term Actions (1-4 hours)
- [ ] Block command & control IPs at firewall
- [ ] Disable compromised user accounts
- [ ] Check backup integrity and isolation
- [ ] Document timeline of events

### Recovery
- [ ] Rebuild from known-good backups
- [ ] Patch vulnerabilities before reconnection
- [ ] Restore from offline/clean backups only
- [ ] **DO NOT PAY THE RANSOM** (no guarantee, funds criminal activity)

---

## Data Breach Response

### Steps
1. **Contain**: Stop ongoing exfiltration
2. **Assess**: What data, how many records, whose data
3. **Notify**: Legal team first
4. **Report**: Regulatory requirements (72h for GDPR)
5. **Communicate**: Affected parties, public if required
6. **Remediate**: Fix root cause
7. **Document**: Lessons learned

---

## Phishing Investigation

### Analysis Steps
1. Check email headers for true source
2. Analyze attachments in sandbox
3. Check links (without clicking) - URL expanders
4. Search IOCs: sender, URLs, file hashes
5. Check if anyone clicked/entered credentials
6. Reset compromised accounts

---

## Insider Threat

### Indicators
- Accessing data outside normal role
- Working unusual hours
- Copying large amounts of data
- Attempting to bypass controls
- Disgruntled behavior

### Response
1. **Discreet investigation** - Don't tip off suspect
2. **Preserve evidence** - Logs, emails, file access records
3. **HR & Legal involvement**
4. **Revoke access** only when directed
5. **Forensic analysis** of their systems

---

*Playbook version: 1.0 | Classification: Internal Use*
