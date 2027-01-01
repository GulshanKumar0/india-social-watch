from pathlib import Path
root=Path(__file__).resolve().parent
html=(root/"dashboard.html").read_text(encoding="utf-8")
css=(root/"dashboard.css").read_text(encoding="utf-8")
(root/"ui.py").write_text("HTML = "+repr(html.replace("__DASHBOARD_CSS__",css))+"\n",encoding="utf-8")
