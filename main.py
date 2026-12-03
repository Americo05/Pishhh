import extractor
import analyzer
import report


data = extractor.extract("Samples/email.eml")
findings = (
    analyzer.return_path_matches_from(data)
    + analyzer.reply_to_matches_from(data)
    + analyzer.auth_analyzer(data)
)
report.show_report(data, findings)