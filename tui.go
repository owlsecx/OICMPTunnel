package main

import (
	"fmt"
	"os"
)

func interactive() {
	for {
		choice := menu("OICMPTunnel — ICMP Tunnel Detector", []string{
			"Analyse ICMP log", "Analyse PCAP", "Run synthetic demo",
			"Explain scoring", "Export report",
		})
		switch choice {
		case "0", "00":
			clear()
			okMsg("bye")
			return
		case "H", "h":
			tuiHelp()
		case "1":
			clear()
			banner()
			p := prompt("log file")
			lines, _ := readLinesFromFile(p)
			var pkts []ICMPPacket
			for _, ln := range lines {
				if x, ok := parseICMPLogLine(ln); ok {
					pkts = append(pkts, x)
				}
			}
			lastFS = icmpFindings(profileICMP(pkts))
			printFindingsTable(lastFS)
			pause()
		case "2":
			clear()
			banner()
			p := prompt("pcap")
			b, _ := os.ReadFile(p)
			pf, _ := parsePcap(b)
			lastFS = icmpFindings(profileICMP(extractICMPFromPcap(pf)))
			printFindingsTable(lastFS)
			pause()
		case "3":
			clear()
			banner()
			runDemo()
			pause()
		case "4":
			clear()
			banner()
			fmt.Println("  + payload entropy up to 35")
			fmt.Println("  + large payload size up to 20")
			fmt.Println("  + unique payload ratio up to 20")
			fmt.Println("  + echo asymmetry / non-echo types up to 20")
			pause()
		case "5":
			clear()
			banner()
			if len(lastFS) == 0 {
				lastFS = icmpFindings(profileICMP(demoICMP()))
			}
			f := prompt("format")
			if f == "" {
				f = "txt"
			}
			writeOutput(prompt("output"), renderReport(f, buildReport("icmp", lastFS)))
			pause()
		default:
			errMsg("invalid")
			pause()
		}
	}
}
