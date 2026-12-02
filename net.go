package main

import (
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"net"
	"sort"
	"strconv"
	"strings"
)

// ============================================================================
// OWL NET CORE — shared networking primitives used by OWL v2 network tools:
// IANA service table, IP protocol numbers, ICMP/DNS tables, CIDR/subnet math,
// Internet checksum, TCP flag helpers, port-range parsing. Stdlib only.
// ============================================================================

// ianaPorts maps well-known/registered TCP-UDP ports to service names.
var ianaPorts = map[int]string{
	1: "tcpmux", 7: "echo", 9: "discard", 13: "daytime", 17: "qotd", 19: "chargen",
	20: "ftp-data", 21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 37: "time",
	42: "nameserver", 43: "whois", 49: "tacacs", 53: "domain", 67: "bootps", 68: "bootpc",
	69: "tftp", 70: "gopher", 79: "finger", 80: "http", 88: "kerberos", 102: "iso-tsap",
	110: "pop3", 111: "sunrpc", 113: "ident", 119: "nntp", 123: "ntp", 135: "msrpc",
	137: "netbios-ns", 138: "netbios-dgm", 139: "netbios-ssn", 143: "imap", 161: "snmp",
	162: "snmptrap", 179: "bgp", 194: "irc", 201: "at-rtmp", 264: "bgmp", 318: "tsp",
	381: "hp-collector", 383: "hp-managed-node", 389: "ldap", 411: "direct-connect",
	427: "svrloc", 443: "https", 445: "microsoft-ds", 464: "kpasswd", 465: "smtps",
	497: "retrospect", 500: "isakmp", 512: "exec", 513: "login", 514: "syslog",
	515: "printer", 520: "rip", 521: "ripng", 540: "uucp", 548: "afp", 554: "rtsp",
	563: "nntps", 587: "submission", 591: "filemaker", 593: "msrpc-http", 631: "ipp",
	636: "ldaps", 639: "msdp", 646: "ldp", 691: "msexch-routing", 860: "iscsi",
	873: "rsync", 902: "vmware-auth", 989: "ftps-data", 990: "ftps", 993: "imaps",
	995: "pop3s", 1025: "blackjack", 1080: "socks", 1194: "openvpn", 1234: "vlc",
	1241: "nessus", 1270: "scom", 1293: "ipsec", 1311: "dell-openmanage", 1337: "waste",
	1433: "ms-sql-s", 1434: "ms-sql-m", 1494: "citrix-ica", 1521: "oracle", 1604: "citrix",
	1701: "l2tp", 1720: "h323", 1723: "pptp", 1725: "steam", 1741: "cisco-net-mgmt",
	1755: "ms-streaming", 1812: "radius", 1813: "radius-acct", 1883: "mqtt", 1900: "ssdp",
	2000: "cisco-sccp", 2002: "cisco-globalview", 2049: "nfs", 2082: "cpanel", 2083: "cpanel-ssl",
	2086: "whm", 2087: "whm-ssl", 2095: "webmail", 2096: "webmail-ssl", 2181: "zookeeper",
	2222: "directadmin", 2375: "docker", 2376: "docker-ssl", 2379: "etcd", 2380: "etcd-peer",
	2483: "oracle-insecure", 2484: "oracle-ssl", 2638: "sybase", 3000: "grafana",
	3128: "squid", 3260: "iscsi-target", 3268: "globalcat", 3269: "globalcat-ssl",
	3306: "mysql", 3333: "dec-notes", 3389: "ms-wbt-server", 3478: "stun", 3632: "distcc",
	3690: "svn", 3724: "wow", 4000: "icq", 4040: "yo-main", 4369: "epmd", 4444: "metasploit",
	4500: "ipsec-nat-t", 4505: "salt-publish", 4506: "salt-request", 4567: "tram",
	4789: "vxlan", 4848: "glassfish", 5000: "upnp", 5001: "iperf", 5060: "sip",
	5061: "sip-tls", 5222: "xmpp-client", 5269: "xmpp-server", 5353: "mdns", 5355: "llmnr",
	5432: "postgresql", 5555: "freeciv", 5601: "kibana", 5666: "nrpe", 5672: "amqp",
	5683: "coap", 5800: "vnc-http", 5900: "vnc", 5938: "teamviewer", 5984: "couchdb",
	6000: "x11", 6379: "redis", 6443: "kube-apiserver", 6514: "syslog-tls",
	6660: "irc", 6667: "irc", 6697: "irc-ssl", 6881: "bittorrent", 7000: "cassandra-tls",
	7001: "weblogic", 7077: "spark", 7199: "cassandra-jmx", 7474: "neo4j", 7687: "bolt",
	8000: "http-alt", 8008: "http-alt", 8009: "ajp13", 8080: "http-proxy", 8081: "http-alt",
	8086: "influxdb", 8088: "radan-http", 8089: "splunk", 8140: "puppet", 8161: "activemq",
	8200: "vault", 8333: "bitcoin", 8443: "https-alt", 8500: "consul", 8530: "wsus",
	8600: "consul-dns", 8686: "jmx", 8888: "jupyter", 9000: "cslistener", 9042: "cassandra",
	9090: "prometheus", 9092: "kafka", 9093: "alertmanager", 9100: "node-exporter",
	9200: "elasticsearch", 9300: "elastic-transport", 9418: "git", 9443: "tungsten-https",
	9999: "abyss", 10000: "webmin", 10050: "zabbix-agent", 10051: "zabbix-server",
	11211: "memcached", 11371: "pgpkeyserver", 15672: "rabbitmq-mgmt", 16379: "redis-cluster",
	17500: "dropbox-lansync", 18080: "monero", 25565: "minecraft", 27017: "mongodb",
	27018: "mongodb-shard", 28015: "rethinkdb", 32768: "filenet", 49152: "dyn-start",
	50000: "db2", 50070: "hadoop-namenode", 61616: "activemq-openwire", 62078: "iphone-sync",
}

func serviceName(port int) string {
	if n, ok := ianaPorts[port]; ok {
		return n
	}
	return "unknown"
}

// ipProtoNumbers maps IANA IP protocol numbers to names.
var ipProtoNumbers = map[int]string{
	0: "HOPOPT", 1: "ICMP", 2: "IGMP", 3: "GGP", 4: "IPv4", 6: "TCP", 8: "EGP",
	9: "IGP", 17: "UDP", 27: "RDP", 33: "DCCP", 41: "IPv6", 43: "IPv6-Route",
	44: "IPv6-Frag", 46: "RSVP", 47: "GRE", 50: "ESP", 51: "AH", 58: "IPv6-ICMP",
	88: "EIGRP", 89: "OSPFIGP", 103: "PIM", 112: "VRRP", 115: "L2TP", 132: "SCTP",
	136: "UDPLite", 137: "MPLS-in-IP", 139: "HIP", 143: "Ethernet",
}

func ipProtoName(n int) string {
	if s, ok := ipProtoNumbers[n]; ok {
		return s
	}
	return fmt.Sprintf("proto-%d", n)
}

// icmpTypes maps ICMPv4 type numbers to names.
var icmpTypes = map[int]string{
	0: "echo-reply", 3: "dest-unreachable", 4: "source-quench", 5: "redirect",
	8: "echo-request", 9: "router-advert", 10: "router-solicit", 11: "time-exceeded",
	12: "param-problem", 13: "timestamp", 14: "timestamp-reply", 15: "info-request",
	16: "info-reply", 17: "address-mask-request", 18: "address-mask-reply",
	30: "traceroute", 37: "domain-name-request", 38: "domain-name-reply",
}

func icmpTypeName(t int) string {
	if s, ok := icmpTypes[t]; ok {
		return s
	}
	return fmt.Sprintf("type-%d", t)
}

// dnsQTypes maps DNS record type numbers to mnemonics.
var dnsQTypes = map[int]string{
	1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 12: "PTR", 13: "HINFO", 15: "MX",
	16: "TXT", 17: "RP", 18: "AFSDB", 24: "SIG", 25: "KEY", 28: "AAAA", 29: "LOC",
	33: "SRV", 35: "NAPTR", 36: "KX", 37: "CERT", 39: "DNAME", 41: "OPT", 42: "APL",
	43: "DS", 44: "SSHFP", 45: "IPSECKEY", 46: "RRSIG", 47: "NSEC", 48: "DNSKEY",
	49: "DHCID", 50: "NSEC3", 51: "NSEC3PARAM", 52: "TLSA", 53: "SMIMEA", 55: "HIP",
	59: "CDS", 60: "CDNSKEY", 61: "OPENPGPKEY", 62: "CSYNC", 63: "ZONEMD",
	64: "SVCB", 65: "HTTPS", 99: "SPF", 108: "EUI48", 109: "EUI64", 249: "TKEY",
	250: "TSIG", 251: "IXFR", 252: "AXFR", 255: "ANY", 256: "URI", 257: "CAA",
}

func dnsQTypeName(t int) string {
	if s, ok := dnsQTypes[t]; ok {
		return s
	}
	return fmt.Sprintf("TYPE%d", t)
}

func dnsQTypeNum(name string) int {
	name = strings.ToUpper(strings.TrimSpace(name))
	for n, s := range dnsQTypes {
		if s == name {
			return n
		}
	}
	return 0
}

// --- IPv4 / CIDR math -------------------------------------------------------

func ip4ToU32(ip net.IP) (uint32, bool) {
	v4 := ip.To4()
	if v4 == nil {
		return 0, false
	}
	return binary.BigEndian.Uint32(v4), true
}

func u32ToIP4(u uint32) net.IP {
	b := make([]byte, 4)
	binary.BigEndian.PutUint32(b, u)
	return net.IP(b)
}

func maskBits(m net.IPMask) int {
	ones, _ := m.Size()
	return ones
}

func cidrHostCount(prefix int, v6 bool) float64 {
	total := 32
	if v6 {
		total = 128
	}
	hostBits := total - prefix
	if hostBits < 0 {
		return 0
	}
	return math.Pow(2, float64(hostBits))
}

func u32ToDotted(u uint32) string {
	return fmt.Sprintf("%d.%d.%d.%d", byte(u>>24), byte(u>>16), byte(u>>8), byte(u))
}

func wildcardFromMask(m net.IPMask) string {
	if len(m) != 4 {
		return ""
	}
	return fmt.Sprintf("%d.%d.%d.%d", 255-m[0], 255-m[1], 255-m[2], 255-m[3])
}

func isPrivateV4(u uint32) bool {
	return (u>>24 == 10) ||
		(u>>20 == 0xAC1) ||
		(u>>16 == 0xC0A8) ||
		(u>>24 == 127) ||
		(u>>16 == 0xA9FE)
}

func ipClassV4(u uint32) string {
	first := byte(u >> 24)
	switch {
	case first < 128:
		return "A"
	case first < 192:
		return "B"
	case first < 224:
		return "C"
	case first < 240:
		return "D (multicast)"
	default:
		return "E (reserved)"
	}
}

// --- Internet checksum (RFC 1071) ------------------------------------------

func internetChecksum(data []byte) uint16 {
	var sum uint32
	for i := 0; i+1 < len(data); i += 2 {
		sum += uint32(data[i])<<8 | uint32(data[i+1])
	}
	if len(data)%2 == 1 {
		sum += uint32(data[len(data)-1]) << 8
	}
	for sum>>16 != 0 {
		sum = (sum & 0xFFFF) + (sum >> 16)
	}
	return ^uint16(sum)
}

// --- TCP flags --------------------------------------------------------------

const (
	tcpFIN = 1 << 0
	tcpSYN = 1 << 1
	tcpRST = 1 << 2
	tcpPSH = 1 << 3
	tcpACK = 1 << 4
	tcpURG = 1 << 5
	tcpECE = 1 << 6
	tcpCWR = 1 << 7
)

func tcpFlagString(f int) string {
	var p []string
	if f&tcpCWR != 0 {
		p = append(p, "CWR")
	}
	if f&tcpECE != 0 {
		p = append(p, "ECE")
	}
	if f&tcpURG != 0 {
		p = append(p, "URG")
	}
	if f&tcpACK != 0 {
		p = append(p, "ACK")
	}
	if f&tcpPSH != 0 {
		p = append(p, "PSH")
	}
	if f&tcpRST != 0 {
		p = append(p, "RST")
	}
	if f&tcpSYN != 0 {
		p = append(p, "SYN")
	}
	if f&tcpFIN != 0 {
		p = append(p, "FIN")
	}
	if len(p) == 0 {
		return "none"
	}
	return strings.Join(p, ",")
}

// --- Port range parsing -----------------------------------------------------

// parsePortSpec expands "22,80,1000-1005,443" into a sorted unique port list.
func parsePortSpec(spec string) []int {
	seen := map[int]bool{}
	var out []int
	for _, part := range strings.Split(spec, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if strings.Contains(part, "-") {
			bits := strings.SplitN(part, "-", 2)
			lo := atoiSafe(bits[0])
			hi := atoiSafe(bits[1])
			if lo > hi {
				lo, hi = hi, lo
			}
			for p := lo; p <= hi; p++ {
				if p >= 0 && p <= 65535 && !seen[p] {
					seen[p] = true
					out = append(out, p)
				}
			}
		} else {
			p := atoiSafe(part)
			if p >= 0 && p <= 65535 && !seen[p] {
				seen[p] = true
				out = append(out, p)
			}
		}
	}
	sort.Ints(out)
	return out
}

func validPort(p int) bool { return p > 0 && p <= 65535 }

// --- IPv6 / CIDR math -------------------------------------------------------

func expandIPv6(ip net.IP) string {
	v6 := ip.To16()
	if v6 == nil || ip.To4() != nil {
		return ip.String()
	}
	var groups []string
	for i := 0; i < 16; i += 2 {
		groups = append(groups, fmt.Sprintf("%02x%02x", v6[i], v6[i+1]))
	}
	return strings.Join(groups, ":")
}

func ipv6Type(ip net.IP) string {
	if ip.To4() != nil {
		return "ipv4-mapped"
	}
	switch {
	case ip.IsLoopback():
		return "loopback (::1)"
	case ip.IsLinkLocalUnicast():
		return "link-local (fe80::/10)"
	case ip.IsLinkLocalMulticast():
		return "link-local-multicast"
	case ip.IsMulticast():
		return "multicast (ff00::/8)"
	case ip.IsGlobalUnicast():
		if len(ip) == 16 && ip[0]&0xfe == 0xfc {
			return "unique-local (fc00::/7)"
		}
		return "global-unicast"
	case ip.IsUnspecified():
		return "unspecified (::)"
	}
	return "unknown"
}

func eui64FromMAC(mac net.HardwareAddr) string {
	if len(mac) != 6 {
		return ""
	}
	b := []byte{mac[0] ^ 0x02, mac[1], mac[2], 0xff, 0xfe, mac[3], mac[4], mac[5]}
	return fmt.Sprintf("%02x%02x:%02x%02x:%02x%02x:%02x%02x", b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7])
}

func cidrContains(cidr string, ip string) (bool, error) {
	_, n, err := net.ParseCIDR(cidr)
	if err != nil {
		return false, err
	}
	p := net.ParseIP(ip)
	if p == nil {
		return false, errors.New("bad ip")
	}
	return n.Contains(p), nil
}

func cidrOverlap(a, b string) (bool, error) {
	_, na, err := net.ParseCIDR(a)
	if err != nil {
		return false, err
	}
	_, nb, err := net.ParseCIDR(b)
	if err != nil {
		return false, err
	}
	return na.Contains(nb.IP) || nb.Contains(na.IP), nil
}

// rangeToCIDRs converts an inclusive IPv4 range to a minimal CIDR set.
func rangeToCIDRs(start, end uint32) []string {
	var out []string
	for start <= end {
		maxSize := 32
		for maxSize > 0 {
			mask := uint32(0xFFFFFFFF) << uint(32-(maxSize-1))
			if start&mask != start {
				break
			}
			maxSize--
		}
		x := 32 - int(math.Floor(math.Log2(float64(end-start+1))))
		if maxSize < x {
			maxSize = x
		}
		out = append(out, fmt.Sprintf("%s/%d", u32ToDotted(start), maxSize))
		add := uint32(1) << uint(32-maxSize)
		if start+add-1 < start {
			break
		}
		start += add
	}
	return out
}

// --- OUI vendor lookup ------------------------------------------------------

var ouiVendors = map[string]string{
	"00:00:0C": "Cisco", "00:1A:A0": "Dell", "00:50:56": "VMware", "00:0C:29": "VMware",
	"00:05:69": "VMware", "08:00:27": "VirtualBox", "52:54:00": "QEMU/KVM",
	"00:16:3E": "Xen", "00:1C:42": "Parallels", "00:03:93": "Apple", "00:0A:27": "Apple",
	"00:1B:63": "Apple", "A4:5E:60": "Apple", "DC:A6:32": "RaspberryPi", "B8:27:EB": "RaspberryPi",
	"E4:5F:01": "RaspberryPi", "00:15:5D": "Microsoft-HyperV", "00:1D:D8": "Microsoft",
	"F0:9F:C2": "Ubiquiti", "24:A4:3C": "Ubiquiti", "00:25:9C": "Cisco-Linksys",
	"00:1E:C2": "Apple", "3C:5A:B4": "Google", "00:1A:11": "Google", "F4:F5:E8": "Google",
	"00:17:88": "Philips-Hue", "00:24:E4": "Withings", "D0:52:A8": "Nest", "18:B4:30": "Nest",
	"00:04:F2": "Polycom", "00:0B:82": "Grandstream", "00:90:4C": "Epigram", "00:1D:0F": "TP-Link",
	"50:C7:BF": "TP-Link", "EC:08:6B": "TP-Link", "00:14:BF": "Cisco-Linksys", "C0:56:27": "Belkin",
	"00:26:BB": "Apple", "00:23:DF": "Apple", "00:1F:5B": "Apple", "00:1E:52": "Apple",
}

func macVendor(mac string) string {
	mac = strings.ToUpper(strings.ReplaceAll(mac, "-", ":"))
	if len(mac) >= 8 {
		if v, ok := ouiVendors[mac[:8]]; ok {
			return v
		}
	}
	// locally administered / multicast heuristics
	parts := strings.Split(mac, ":")
	if len(parts) >= 1 && len(parts[0]) == 2 {
		if b, err := strconv.ParseUint(parts[0], 16, 8); err == nil {
			if b&0x01 == 1 {
				return "multicast/broadcast"
			}
			if b&0x02 == 2 {
				return "locally-administered"
			}
		}
	}
	return "unknown"
}
