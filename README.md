# Assigment2

Reconnaissance Tool

This Python script functions as an automated network reconnaissance tool. It scans a list of target hosts for open TCP ports, then performs deep service analysis on the ports discovered. Key features include concurrent port scanning (using multiple threads), rate-limiting to maintain stealth and stability, service banner grabbing (identifying running software), and detailed web analysis to extract HTTP headers, page titles, and TLS certificate information. The program is controlled entirely via command-line arguments and requires a text file containing the targets as input.

On the CLI: python3 porthawk.py Example_targets.txt --ports (any range between 1-1024) --tls --workers 20 --retry 1 --resume --verbose