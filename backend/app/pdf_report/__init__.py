# pdf_report: turns a finished scan into a PDF the owner can download.
#   report_data.py   scan (as the API returns it) -> plain Report data. No PDF here, so it is easy to test.
#   text_safety.py   package text -> text that is safe to print (hidden characters and undrawable characters as escapes)
#   pdf_writer.py    Report -> PDF bytes (ReportLab)
