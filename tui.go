package main

import (
	"fmt"
)

func interactive() {
	for {
		choice := menu("OICMPTunnel — ICMP Tunnel Detector", []string{
			"Analyse ICMP log", "Analyse PCAP", "Run synthetic demo",
			"Explain scoring", "Export the last analysis", "Compare two reports",
		})
		switch choice {
		case "0", "00":
			clear()
			okMsg("bye")
			return
		case "H", "h":
			tuiHelp()
		case "1", "2":
			clear()
			banner()
			p := prompt("log or capture file")
			pkts, err := loadICMP(p)
			if err != nil {
				errMsg(err.Error())
				pause()
				continue
			}
			lastFS, lastTarget = icmpFindings(profileICMP(pkts)), p
			printFindingsTable(lastFS)
			printSummary(summarize(lastFS))
			pause()
		case "3":
			clear()
			banner()
			runDemo()
			pause()
		case "4":
			clear()
			banner()
			fmt.Println("  0 for ordinary pings (time stamp and filling) and quoted packets")
			fmt.Println("  + payload entropy up to 35")
			fmt.Println("  + large payload size up to 20")
			fmt.Println("  + unique payload ratio up to 20")
			fmt.Println("  + echo asymmetry / non-echo types up to 20")
			pause()
		case "5":
			clear()
			banner()
			if len(lastFS) == 0 {
				errMsg("nothing analysed yet: use [1], [2] or [3] first")
				pause()
				continue
			}
			f, err := chooseFormat(prompt("format txt/md/json/csv/sarif/html"), "")
			if err == nil {
				out := prompt("output file (blank = print)")
				if err = writeOutput(out, renderReport(f, buildReport(lastTarget, lastFS))); err == nil && out != "" {
					okMsg("wrote " + out)
				}
			}
			if err != nil {
				errMsg(err.Error())
			}
			pause()
		case "6":
			uiCompare()
		default:
			errMsg("invalid")
			pause()
		}
	}
}
