package main

import (
	"encoding/binary"
	"fmt"
	"math/rand"
	"sort"
	"strconv"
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
	Size    int // of the payload; a log may hold only this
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
	Plain      int  // packets with the usual filling of a ping, or a quoted packet
	Answered   bool // the other side sends echo replies
	oddEntropy float64
	oddSize    int
	times      []time.Time
	Score      float64
	Grade      string
}

func parseICMPLogLine(line string) (ICMPPacket, bool) {
	// SRC DST TYPE CODE ID SEQ SIZE [HEXPAYLOAD]
	f := strings.Fields(line)
	if len(f) < 6 || strings.HasPrefix(f[0], "#") {
		return ICMPPacket{}, false
	}
	for _, x := range f[2:6] { // a line of something else is no packet
		if _, err := strconv.Atoi(x); err != nil {
			return ICMPPacket{}, false
		}
	}
	p := ICMPPacket{Src: f[0], Dst: f[1], Type: atoiSafe(f[2]), Code: atoiSafe(f[3]), ID: atoiSafe(f[4]), Seq: atoiSafe(f[5])}
	if len(f) >= 7 {
		p.Size = atoiSafe(f[6])
	}
	if len(f) >= 8 {
		if b, err := hexToBytes(f[7]); err == nil {
			p.Payload, p.Size = b, len(b)
		}
	}
	return p, true
}

// extractICMP picks the ICMP and ICMPv6 packets of a capture. ICMPv6 types are
// shown with the numbers of ICMP where both have the same message; neighbour
// discovery (133-137) is no traffic between hosts and left out.
func extractICMP(pkts []capPkt) []ICMPPacket {
	var out []ICMPPacket
	for _, p := range pkts {
		src, dst, proto, body, ok := ipPayload(p.link, p.data)
		if !ok || (proto != 1 && proto != 58) {
			continue
		}
		ic, err := parseICMP(body)
		if err != nil {
			continue
		}
		t := ic.Type
		if proto == 58 {
			if t >= 130 && t <= 143 {
				continue
			}
			if v4, has := map[int]int{128: 8, 129: 0, 1: 3, 2: 3, 3: 11, 4: 12}[t]; has {
				t = v4
			}
		}
		out = append(out, ICMPPacket{Time: p.ts, Src: src, Dst: dst, Type: t, Code: ic.Code, ID: ic.ID, Seq: ic.Seq,
			Payload: ic.Payload, Size: len(ic.Payload)})
	}
	return out
}

// plainPayload tells what ping programs and routers send anyway: an optional
// time stamp followed by a counting, constant or alphabetic filling, or, in an
// error message, the quoted head of the packet it is about.
func plainPayload(p ICMPPacket) bool {
	b := p.Payload
	switch p.Type {
	case 3, 4, 5, 11, 12:
		return len(b) >= 20 && (b[0]>>4 == 4 || b[0]>>4 == 6) && len(b) <= 1300
	}
	if len(b) == 0 {
		return true
	}
	for _, skip := range []int{0, 8, 16, 24} { // time stamps of the known ping programs
		if len(b)-skip < 8 {
			break
		}
		counting, constant := true, true
		for i := skip + 1; i < len(b); i++ {
			counting = counting && b[i] == b[i-1]+1
			constant = constant && b[i] == b[i-1]
		}
		if counting || constant {
			return true
		}
	}
	const abc = "abcdefghijklmnopqrstuvwabcdefghijklmnopqrstuvw" // Windows
	windows := true
	for i := range b {
		windows = windows && b[i] == abc[i%23]
	}
	if windows {
		return true
	}
	// a short ping that holds nothing but the time it was sent
	if (len(b) == 8 || len(b) == 16) && !p.Time.IsZero() {
		sec := int64(binary.LittleEndian.Uint64(b[:8]))
		return sec > p.Time.Unix()-86400 && sec < p.Time.Unix()+86400
	}
	return false
}

func profileICMP(pkts []ICMPPacket) []ICMPFlow {
	by := map[string][]ICMPPacket{}
	replies := map[string]bool{}
	for _, p := range pkts {
		k := p.Src + "->" + p.Dst
		by[k] = append(by[k], p)
		if p.Type == 0 {
			replies[p.Dst+"->"+p.Src] = true // belongs to the requests of the other direction
		}
	}
	var out []ICMPFlow
	for k, list := range by {
		f := ICMPFlow{SrcDst: k, Count: len(list), Answered: replies[k]}
		payloads := map[string]bool{}
		var sizes, ents, odd []float64
		for _, p := range list {
			switch p.Type {
			case 8:
				f.EchoReq++
			case 0:
				f.EchoReply++
			default:
				f.Other++
			}
			sz := p.Size
			sizes = append(sizes, float64(sz))
			if sz > f.MaxSize {
				f.MaxSize = sz
			}
			e := shannonEntropy(p.Payload)
			ents = append(ents, e)
			if e > f.MaxEntropy {
				f.MaxEntropy = e
			}
			if len(p.Payload) == 0 && sz > 0 { // only the size is known
				f.oddSize = max(f.oddSize, sz)
				continue
			}
			if plainPayload(p) {
				f.Plain++
				continue
			}
			odd = append(odd, e)
			if !p.Time.IsZero() {
				f.times = append(f.times, p.Time)
			}
			f.oddSize = max(f.oddSize, sz)
			payloads[sha1Hex(p.Payload)] = true
		}
		f.oddEntropy = mean(odd)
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
	if f.Plain == f.Count {
		return 0 // nothing but ordinary pings or error messages
	}
	s += clampF(f.oddEntropy*8, 0, 35)
	if f.oddSize > 64 {
		s += clampF(float64(f.oddSize)/8, 0, 20)
	}
	if f.Count > 0 {
		uniq := float64(f.UniquePay) / float64(f.Count)
		s += clampF(uniq*25, 0, 20)
	}
	if f.EchoReq > 0 && f.EchoReply == 0 && !f.Answered {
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
		fs = append(fs, Finding{ID: "IC-FLOW", Title: "Possible ICMP tunnel",
			Severity: sev, Score: f.Score, Category: "icmp-tunnel", Subject: f.SrcDst,
			Description: fmt.Sprintf("score=%.0f (%s) n=%d echo=%d/%d avgSize=%.0f avgH=%.2f uniqPay=%d plain=%d",
				f.Score, f.Grade, f.Count, f.EchoReq, f.EchoReply, f.AvgSize, f.AvgEntropy, f.UniquePay, f.Plain),
			Evidence: fmt.Sprintf("maxSize=%d maxH=%.2f", f.MaxSize, f.MaxEntropy),
			ATTCK:    []string{"T1095", "T1572"}, Remediation: "Inspect host; block unusual ICMP payloads at the firewall."})
		if f.Score >= 30 {
			if cv, m, ok := steady(f.times); ok {
				fs = append(fs, Finding{ID: "IC-BEACON", Title: "Regular timing", Severity: SevLow, Score: sevWeight(SevLow),
					Category: "icmp-tunnel", Subject: f.SrcDst, Description: fmt.Sprintf("a packet every %.2f s (variation %.2f)", m, cv), ATTCK: []string{"T1095"}})
			}
		}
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
		out = append(out, ICMPPacket{Time: base.Add(time.Duration(i) * time.Second), Src: "10.0.0.5", Dst: "8.8.8.8", Type: 8, ID: 1, Seq: i, Payload: pay, Size: len(pay)})
		out = append(out, ICMPPacket{Time: base.Add(time.Duration(i)*time.Second + 50*time.Millisecond), Src: "8.8.8.8", Dst: "10.0.0.5", Type: 0, ID: 1, Seq: i, Payload: pay, Size: len(pay)})
	}
	// covert channel: high-entropy large payloads
	for i := 0; i < 30; i++ {
		pay := make([]byte, 200)
		for j := range pay {
			pay[j] = byte(rand.Intn(256))
		}
		out = append(out, ICMPPacket{Time: base.Add(time.Duration(i) * 200 * time.Millisecond), Src: "10.0.0.66", Dst: "203.0.113.9", Type: 8, ID: 99, Seq: i, Payload: pay, Size: len(pay)})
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

// steady tells whether packets come at even intervals; an ordinary ping does
// too, so it only counts for flows that are suspicious already.
func steady(ts []time.Time) (cv, average float64, ok bool) {
	if len(ts) < 10 {
		return 0, 0, false
	}
	ts = append([]time.Time(nil), ts...)
	sort.Slice(ts, func(i, j int) bool { return ts[i].Before(ts[j]) })
	var d []float64
	for i := 1; i < len(ts); i++ {
		d = append(d, ts[i].Sub(ts[i-1]).Seconds())
	}
	if average = mean(d); average > 0 {
		cv = stddev(d) / average
	}
	return cv, average, average > 0 && cv < 0.2
}

func renderICMPSummary(flows []ICMPFlow) string {
	var b strings.Builder
	fmt.Fprintf(&b, "  flows=%d\n", len(flows))
	for _, f := range flows {
		fmt.Fprintf(&b, "  %s score=%.0f grade=%s\n", f.SrcDst, f.Score, f.Grade)
	}
	return b.String()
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
