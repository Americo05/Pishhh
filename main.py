import extractor
import analyzer
import report
import argparse
from pathlib import Path

parser = argparse.ArgumentParser(description="Processes .eml Files")
parser.add_argument("file", type=Path, help="Path to the .eml file to analyze")
args = parser.parse_args()

if args.file.exists() is False:
    parser.error(f"The file {args.file} wasn't found")

if args.file.suffix != ".eml":
    print("Warning:",args.file, "does not have a .eml extension, results may be incomplete.")

data = extractor.extract(args.file)

findings = (
    analyzer.return_path_matches_from(data)
    + analyzer.reply_to_matches_from(data)
    + analyzer.auth_analyzer(data)
)
report.show_report(data, findings)