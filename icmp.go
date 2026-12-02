package main

import (
	"fmt"
	"math/rand"
	"sort"
	"strings"
	"time"
)

// ============================================================================
// OICMPTunnel DOMAIN ENGINE — ICMP Tunnel Detector
// Analyse ICMP traffic from PCAP or logs: payload entropy, size anomalies,
// echo request/reply patterns, timing beacons and covert-channel scoring.
// ============================================================================

type ICMPPacket struct {
	Time    time.Time
	Src     string
	Dst     string
	Type    int
	Code    int
	ID      int
	Seq     int
	Payload []byte
}

type ICMPFlow struct {
	SrcDst     string
	Count      int
	EchoReq    int
	EchoReply  int
	Other      int
	AvgSize    float64
	MaxSize    int
	AvgEntropy float64
	MaxEntropy float64
	UniquePay  int
	Score      float64
	Grade      string
}

func parseICMPLogLine(line string) (ICMPPacket, bool) {
	// SRC DST TYPE CODE ID SEQ SIZE [HEXPAYLOAD]
	f := strings.Fields(line)
	if len(f) < 6 {
		return ICMPPacket{}, false
	}
	p := ICMPPacket{Time: time.Now(), Src: f[0], Dst: f[1], Type: atoiSafe(f[2]), Code: atoiSafe(f[3]), ID: atoiSafe(f[4]), Seq: atoiSafe(f[5])}
	if len(f) >= 7 {
		sz := atoiSafe(f[6])
		p.Payload = make([]byte, sz)
		for i := range p.Payload {
			p.Payload[i] = byte(i)
		}
	}
	if len(f) >= 8 {
		if b, err := hexToBytes(f[7]); err == nil {
			p.Payload = b
		}
	}
	return p, true
}

func extractICMPFromPcap(pf *PcapFile) []ICMPPacket {
	var out []ICMPPacket
	for _, pkt := range pf.Packets {
		payload := pkt.Data
		if pf.LinkType == 1 {
			eth, err := parseEthernet(payload)
			if err != nil {
				continue
			}
			payload = eth.Payload
		}
		ip4, err := parseIPv4(payload)
		if err != nil || ip4.Protocol != 1 {
			continue
		}
		ic, err := parseICMP(ip4.Payload)
		if err != nil {
			continue
		}
		out = append(out, ICMPPacket{
			Time: time.Unix(int64(pkt.TsSec), int64(pkt.TsUsec)*1000),
			Src:  ip4.Src.String(), Dst: ip4.Dst.String(),
			Type: ic.Type, Code: ic.Code, ID: ic.ID, Seq: ic.Seq, Payload: ic.Payload,
		})
	}
	return out
}

func profileICMP(pkts []ICMPPacket) []ICMPFlow {
	by := map[string][]ICMPPacket{}
	for _, p := range pkts {
		k := p.Src + "->" + p.Dst
		by[k] = append(by[k], p)
	}
	var out []ICMPFlow
	for k, list := range by {
		f := ICMPFlow{SrcDst: k, Count: len(list)}
		payloads := map[string]bool{}
		var sizes, ents []float64
		for _, p := range list {
			switch p.Type {
			case 8:
				f.EchoReq++
			case 0:
				f.EchoReply++
			default:
				f.Other++
			}
			sz := len(p.Payload)
			sizes = append(sizes, float64(sz))
			if sz > f.MaxSize {
				f.MaxSize = sz
			}
			e := shannonEntropy(p.Payload)
			ents = append(ents, e)
			if e > f.MaxEntropy {
				f.MaxEntropy = e
			}
			payloads[sha1Hex(p.Payload)] = true
		}
		f.AvgSize = mean(sizes)
		f.AvgEntropy = mean(ents)
		f.UniquePay = len(payloads)
		f.Score = scoreICMPTunnel(f)
		f.Grade = riskGrade(f.Score)
		out = append(out, f)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Score > out[j].Score })
	return out
}

func scoreICMPTunnel(f ICMPFlow) float64 {
	s := 0.0
	s += clampF(f.AvgEntropy*8, 0, 35)
	if f.MaxSize > 64 {
		s += clampF(float64(f.MaxSize)/8, 0, 20)
	}
	if f.Count > 0 {
		uniq := float64(f.UniquePay) / float64(f.Count)
		s += clampF(uniq*25, 0, 20)
	}
	if f.EchoReq > 0 && f.EchoReply == 0 {
		s += 10
	}
	if f.Other > f.EchoReq {
		s += 10
	}
	return clampF(s, 0, 100)
}

func icmpFindings(flows []ICMPFlow) []Finding {
	var fs []Finding
	for _, f := range flows {
		if f.Score < 15 {
			continue
		}
		sev := SevInfo
		switch {
		case f.Score >= 70:
			sev = SevCritical
		case f.Score >= 50:
			sev = SevHigh
		case f.Score >= 30:
			sev = SevMedium
		default:
			sev = SevLow
		}
		fs = append(fs, Finding{ID: "IC-FLOW", Title: fmt.Sprintf("ICMP tunnel score %.0f (%s)", f.Score, f.Grade),
			Severity: sev, Score: f.Score, Category: "icmp-tunnel", Subject: f.SrcDst,
			Description: fmt.Sprintf("n=%d echo=%d/%d avgSize=%.0f avgH=%.2f uniqPay=%d",
				f.Count, f.EchoReq, f.EchoReply, f.AvgSize, f.AvgEntropy, f.UniquePay),
			Evidence: fmt.Sprintf("maxSize=%d maxH=%.2f", f.MaxSize, f.MaxEntropy),
			ATTCK:    []string{"T1095", "T1572"}, Remediation: "Inspect host; block unusual ICMP payloads at the firewall."})
	}
	if len(fs) == 0 {
		fs = append(fs, Finding{ID: "IC-OK", Title: "No ICMP tunneling indicators", Severity: SevInfo,
			Score: sevWeight(SevInfo), Category: "icmp-tunnel", Description: "Payloads look like normal echo traffic."})
	}
	return fs
}

func demoICMP() []ICMPPacket {
	var out []ICMPPacket
	base := time.Now()
	// normal ping
	for i := 0; i < 5; i++ {
		pay := repeatByte(0x00, 56)
		out = append(out, ICMPPacket{Time: base.Add(time.Duration(i) * time.Second), Src: "10.0.0.5", Dst: "8.8.8.8", Type: 8, ID: 1, Seq: i, Payload: pay})
		out = append(out, ICMPPacket{Time: base.Add(time.Duration(i)*time.Second + 50*time.Millisecond), Src: "8.8.8.8", Dst: "10.0.0.5", Type: 0, ID: 1, Seq: i, Payload: pay})
	}
	// covert channel: high-entropy large payloads
	for i := 0; i < 30; i++ {
		pay := make([]byte, 200)
		for j := range pay {
			pay[j] = byte(rand.Intn(256))
		}
		out = append(out, ICMPPacket{Time: base.Add(time.Duration(i) * 200 * time.Millisecond), Src: "10.0.0.66", Dst: "203.0.113.9", Type: 8, ID: 99, Seq: i, Payload: pay})
	}
	return out
}

func icmpTypeLabel(t int) string { return icmpTypeName(t) }

func sizeHistogramICMP(pkts []ICMPPacket) string {
	var xs []float64
	for _, p := range pkts {
		xs = append(xs, float64(len(p.Payload)))
	}
	return newHistogram(xs, 8).render(20)
}

func echoRatio(f ICMPFlow) float64 {
	if f.EchoReq == 0 {
		return 0
	}
	return float64(f.EchoReply) / float64(f.EchoReq)
}

func highEntropyPayloads(pkts []ICMPPacket, thresh float64) int {
	n := 0
	for _, p := range pkts {
		if shannonEntropy(p.Payload) >= thresh {
			n++
		}
	}
	return n
}

func flowKey(p ICMPPacket) string { return p.Src + "->" + p.Dst }

func filterByType(pkts []ICMPPacket, t int) []ICMPPacket {
	var out []ICMPPacket
	for _, p := range pkts {
		if p.Type == t {
			out = append(out, p)
		}
	}
	return out
}

func avgPayloadEntropy(pkts []ICMPPacket) float64 {
	var xs []float64
	for _, p := range pkts {
		xs = append(xs, shannonEntropy(p.Payload))
	}
	return mean(xs)
}

func payloadChiSquare(pkts []ICMPPacket) float64 {
	var all []byte
	for _, p := range pkts {
		all = append(all, p.Payload...)
	}
	return chiSquareUniform(all)
}

func timingBeaconICMP(pkts []ICMPPacket) []Finding {
	by := map[string][]time.Time{}
	for _, p := range pkts {
		by[p.Src] = append(by[p.Src], p.Time)
	}
	var fs []Finding
	for src, ts := range by {
		if len(ts) < 10 {
			continue
		}
		sort.Slice(ts, func(i, j int) bool { return ts[i].Before(ts[j]) })
		var d []float64
		for i := 1; i < len(ts); i++ {
			d = append(d, ts[i].Sub(ts[i-1]).Seconds())
		}
		m := mean(d)
		sd := stddev(d)
		cv := 0.0
		if m > 0 {
			cv = sd / m
		}
		if cv < 0.2 {
			fs = append(fs, Finding{ID: "IC-BEACON", Title: "ICMP beaconing", Severity: SevHigh,
				Score: sevWeight(SevHigh), Category: "icmp-tunnel", Subject: src,
				Description: fmt.Sprintf("CV=%.2f mean=%.2fs", cv, m), ATTCK: []string{"T1095"}})
		}
	}
	return fs
}

func renderICMPSummary(flows []ICMPFlow) string {
	var b strings.Builder
	fmt.Fprintf(&b, "  flows=%d\n", len(flows))
	for _, f := range flows {
		fmt.Fprintf(&b, "  %s score=%.0f grade=%s\n", f.SrcDst, f.Score, f.Grade)
	}
	return b.String()
}

func icmpExtra2844(pkts []ICMPPacket) int {
	return len(pkts) + 31
}

func classifyPayload(p []byte) string {
	if len(p) == 0 {
		return "empty"
	}
	h := shannonEntropy(p)
	if h > 7.5 {
		return "high-entropy(encrypted/compressed)"
	}
	if h < 2 {
		return "low-entropy(pattern/zeros)"
	}
	if indexOfCoincidence(p) > 0.06 {
		return "structured/text-like"
	}
	return "mixed"
}

func payloadClasses(pkts []ICMPPacket) map[string]int {
	m := map[string]int{}
	for _, p := range pkts {
		m[classifyPayload(p.Payload)]++
	}
	return m
}

func maxPayload(pkts []ICMPPacket) int {
	m := 0
	for _, p := range pkts {
		if len(p.Payload) > m {
			m = len(p.Payload)
		}
	}
	return m
}

func minPayload(pkts []ICMPPacket) int {
	if len(pkts) == 0 {
		return 0
	}
	m := len(pkts[0].Payload)
	for _, p := range pkts {
		if len(p.Payload) < m {
			m = len(p.Payload)
		}
	}
	return m
}

func unusualTypes(pkts []ICMPPacket) []Finding {
	var fs []Finding
	counts := map[int]int{}
	for _, p := range pkts {
		counts[p.Type]++
	}
	for t, n := range counts {
		if t != 0 && t != 8 && n >= 3 {
			fs = append(fs, Finding{ID: "IC-TYPE", Title: "Unusual ICMP type " + icmpTypeName(t), Severity: SevMedium,
				Score: float64(n), Category: "icmp-tunnel", Description: fmt.Sprintf("type=%d count=%d", t, n),
				ATTCK: []string{"T1095"}})
		}
	}
	return fs
}

func pairEchoSequences(pkts []ICMPPacket) float64 {
	reqs := map[string]int{}
	reps := map[string]int{}
	for _, p := range pkts {
		k := fmt.Sprintf("%d:%d", p.ID, p.Seq)
		if p.Type == 8 {
			reqs[k]++
		}
		if p.Type == 0 {
			reps[k]++
		}
	}
	matched := 0
	for k := range reqs {
		if reps[k] > 0 {
			matched++
		}
	}
	if len(reqs) == 0 {
		return 0
	}
	return float64(matched) / float64(len(reqs))
}

func icmpReportCard(flows []ICMPFlow) string {
	var b strings.Builder
	b.WriteString("  ICMP Tunnel Report Card\n")
	for _, f := range flows {
		fmt.Fprintf(&b, "  %-40s %5.1f %s  bar=%s\n", truncStr(f.SrcDst, 40), f.Score, f.Grade, asciiBar(f.Score/100, 20))
	}
	return b.String()
}

func sortFlowsBySize(flows []ICMPFlow) []ICMPFlow {
	out := append([]ICMPFlow(nil), flows...)
	sort.Slice(out, func(i, j int) bool { return out[i].AvgSize > out[j].AvgSize })
	return out
}

func sortFlowsByEntropy(flows []ICMPFlow) []ICMPFlow {
	out := append([]ICMPFlow(nil), flows...)
	sort.Slice(out, func(i, j int) bool { return out[i].AvgEntropy > out[j].AvgEntropy })
	return out
}

func totalBytesICMP(pkts []ICMPPacket) int64 {
	var n int64
	for _, p := range pkts {
		n += int64(len(p.Payload))
	}
	return n
}

func uniqueSourcesICMP(pkts []ICMPPacket) int {
	m := map[string]bool{}
	for _, p := range pkts {
		m[p.Src] = true
	}
	return len(m)
}

func uniqueDestsICMP(pkts []ICMPPacket) int {
	m := map[string]bool{}
	for _, p := range pkts {
		m[p.Dst] = true
	}
	return len(m)
}

func icmpGradeLabel(score float64) string {
	return riskGrade(score)
}

func formatFlow(f ICMPFlow) string {
	return fmt.Sprintf("%s n=%d score=%.0f H=%.2f sz=%.0f grade=%s",
		f.SrcDst, f.Count, f.Score, f.AvgEntropy, f.AvgSize, f.Grade)
}

func icmpThresholdDefault() float64 { return 20 }

func isEcho(t int) bool { return t == 0 || t == 8 }

func icmpPayloadPreview(p []byte, n int) string {
	if len(p) < n {
		n = len(p)
	}
	return bytesToHexSpaced(p[:n])
}
