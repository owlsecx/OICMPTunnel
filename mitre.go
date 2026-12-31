package main

import (
	"strings"
)

// ---------------------------------------------------------------------------
// MITRE ATT&CK technique descriptions (curated subset used by OWL tools).
// ---------------------------------------------------------------------------
var attckDB = map[string]string{
	"T1016":     "System Network Configuration Discovery",
	"T1040":     "Network Sniffing",
	"T1046":     "Network Service Discovery",
	"T1049":     "System Network Connections Discovery",
	"T1071":     "Application Layer Protocol",
	"T1071.004": "Application Layer Protocol: DNS",
	"T1090":     "Proxy",
	"T1095":     "Non-Application Layer Protocol",
	"T1098":     "Account Manipulation",
	"T1133":     "External Remote Services",
	"T1190":     "Exploit Public-Facing Application",
	"T1205":     "Traffic Signaling",
	"T1205.001": "Traffic Signaling: Port Knocking",
	"T1498":     "Network Denial of Service",
	"T1498.002": "Reflection Amplification",
	"T1499":     "Endpoint Denial of Service",
	"T1552":     "Unsecured Credentials",
	"T1557":     "Adversary-in-the-Middle",
	"T1557.002": "AiTM: ARP Cache Poisoning",
	"T1562":     "Impair Defenses",
	"T1571":     "Non-Standard Port",
	"T1572":     "Protocol Tunneling",
	"T1573":     "Encrypted Channel",
	"T1590":     "Gather Victim Network Information",
	"T1590.002": "Gather Victim Network Information: DNS",
	"T1595":     "Active Scanning",
	"T1595.001": "Active Scanning: Scanning IP Blocks",
	"T1599":     "Network Boundary Bridging",
	"T1600":     "Weaken Encryption",
}

func attckName(id string) string {
	if n, ok := attckDB[id]; ok {
		return n
	}
	return id
}

func attckTag(ids []string) string {
	if len(ids) == 0 {
		return ""
	}
	var parts []string
	for _, id := range ids {
		parts = append(parts, id+" ("+attckName(id)+")")
	}
	return strings.Join(parts, ", ")
}

// --- expanded ATT&CK map (merged into attckDB at init) ----------------------

var attckDB2 = map[string]string{
	"T1011":     "Exfiltration Over Other Network Medium",
	"T1020":     "Automated Exfiltration",
	"T1041":     "Exfiltration Over C2 Channel",
	"T1048":     "Exfiltration Over Alternative Protocol",
	"T1048.003": "Exfiltration Over Unencrypted Non-C2 Protocol",
	"T1070":     "Indicator Removal",
	"T1105":     "Ingress Tool Transfer",
	"T1176":     "Browser Extensions",
	"T1203":     "Exploitation for Client Execution",
	"T1210":     "Exploitation of Remote Services",
	"T1211":     "Exploitation for Defense Evasion",
	"T1485":     "Data Destruction",
	"T1489":     "Service Stop",
	"T1529":     "System Shutdown/Reboot",
	"T1542":     "Pre-OS Boot",
	"T1556":     "Modify Authentication Process",
	"T1563":     "Remote Service Session Hijacking",
	"T1565":     "Data Manipulation",
	"T1570":     "Lateral Tool Transfer",
	"T1574":     "Hijack Execution Flow",
	"T1583":     "Acquire Infrastructure",
	"T1584":     "Compromise Infrastructure",
	"T1587":     "Develop Capabilities",
	"T1588":     "Obtain Capabilities",
	"T1598":     "Phishing for Information",
	"T1659":     "Content Injection",
}

func init() {
	for k, v := range attckDB2 {
		attckDB[k] = v
	}
}
