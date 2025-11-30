\
# main.py
import argparse, os, json
from collector import collect_all, save_json
from analyzer import analyze_scan, save_results
from reporter import print_summary, export_csv

def cmd_scan(args):
    out = collect_all()
    save_json(out, args.output)
    print("Collection saved to", args.output)

def cmd_analyze(args):
    out = analyze_scan(args.input)
    save_results(out, args.output)
    print("Analysis saved to", args.output)

def cmd_report(args):
    print_summary(args.input)
    if args.csv:
        export_csv(args.input, args.csv)

def main():
    parser = argparse.ArgumentParser(description="Persistence Detector - prototype")
    sub = parser.add_subparsers(dest="cmd")

    p_scan = sub.add_parser("scan", help="Collect artifacts")
    p_scan.add_argument("--output", "-o", default="scan_output.json")

    p_an = sub.add_parser("analyze", help="Analyze a scan JSON")
    p_an.add_argument("--input", "-i", default="scan_output.json")
    p_an.add_argument("--output", "-o", default="analysis_output.json")

    p_rep = sub.add_parser("report", help="Print report / export CSV")
    p_rep.add_argument("--input", "-i", default="analysis_output.json")
    p_rep.add_argument("--csv", help="Export CSV to path")

    args = parser.parse_args()
    if args.cmd == "scan":
        cmd_scan(args)
    elif args.cmd == "analyze":
        cmd_analyze(args)
    elif args.cmd == "report":
        cmd_report(args)
    else:
        parser.print_help()

if __name__ == "__main__":
    main()
