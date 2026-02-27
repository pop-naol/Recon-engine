import threading
import tkinter as tk
from tkinter import messagebox, scrolledtext

from .core import ReconEngine

APP_TITLE = "SIEM External Recon Engine - M1 Advanced"


def severity_color(severity: str) -> str:
    return {
        "critical": "red",
        "high": "red",
        "medium": "orange",
        "low": "blue",
        "info": "green",
    }.get(severity.lower(), "black")


def build_app() -> tk.Tk:
    engine = ReconEngine()

    root = tk.Tk()
    root.title(APP_TITLE)
    root.geometry("960x780")

    header = tk.Label(root, text="External Recon Target (URL or domain)", font=("Segoe UI", 12, "bold"))
    header.pack(pady=10)

    url_entry = tk.Entry(root, font=("Consolas", 12), width=80)
    url_entry.pack(pady=6)
    url_entry.insert(0, "https://example.com")
    #outputs
    output_text = scrolledtext.ScrolledText(root, font=("Consolas", 10), width=118, height=38)
    output_text.pack(padx=12, pady=10)
    
    output_text.tag_config("section", foreground="black", font=("Segoe UI", 10, "bold"))
    output_text.tag_config("green", foreground="green")
    output_text.tag_config("orange", foreground="dark orange")
    output_text.tag_config("red", foreground="red")
    output_text.tag_config("blue", foreground="blue")

    def append_line(text: str, tag: str | None = None) -> None:
        if tag:
            output_text.insert(tk.END, f"{text}\n", tag)
        else:
            output_text.insert(tk.END, f"{text}\n")

    def run_recon() -> None:
        raw_target = url_entry.get()

        run_btn.config(state="disabled")
        output_text.configure(state="normal")
        output_text.delete("1.0", tk.END)
        append_line(f"Recon started: {raw_target}")
        append_line(f"Started at (UTC): {engine.format_utc()}")
        append_line("Please wait...", "section")
        output_text.configure(state="disabled")

        def worker() -> None:
            try:
                report = engine.run(raw_target)
            except ValueError as exc:
                def render_input_error() -> None:
                    messagebox.showerror("Invalid target", str(exc))
                    output_text.configure(state="normal")
                    output_text.delete("1.0", tk.END)
                    output_text.configure(state="disabled")
                    run_btn.config(state="normal")

                root.after(0, render_input_error)
                return
            except Exception as exc:
                def render_error() -> None:
                    output_text.configure(state="normal")
                    output_text.delete("1.0", tk.END)
                    append_line("Recon failed", "red")
                    append_line(str(exc), "red")
                    output_text.configure(state="disabled")
                    run_btn.config(state="normal")

                root.after(0, render_error)
                return

            def render_success() -> None:
                output_text.configure(state="normal")
                output_text.delete("1.0", tk.END)

                append_line(f"Target: {report['target']}")
                append_line(f"Domain: {report['domain']}")
                append_line(f"Output: {report['output_file']}")
                append_line("")

                summary = report["summary"]
                append_line("Risk Summary", "section")
                append_line(f"- Score: {summary['score']} ({summary['rating']})")
                counts = summary["counts"]
                append_line(
                    f"- Findings: critical={counts['critical']}, high={counts['high']}, medium={counts['medium']}, low={counts['low']}, info={counts['info']}"
                )

                append_line("")
                append_line("DNS Records", "section")
                for rtype, result in report["dns"].items():
                    if result.get("ok"):
                        append_line(f"- {rtype}: {result.get('records', [])}")
                    else:
                        append_line(f"- {rtype}: Error -> {result.get('error')}", "orange")

                append_line("")
                append_line("TLS", "section")
                tls_block = report["tls"]
                if not tls_block.get("ok"):
                    append_line(f"- Error: {tls_block.get('error')}", "red")
                else:
                    append_line(f"- Version: {tls_block.get('tls_version')}")
                    append_line(f"- Issuer: {tls_block.get('issuer')}")
                    append_line(f"- Subject: {tls_block.get('subject')}")
                    append_line(f"- Expires: {tls_block.get('not_after')} ({tls_block.get('expiry_days')} days)")

                append_line("")
                append_line("HTTP", "section")
                http_block = report["http"]
                if not http_block.get("ok"):
                    append_line(f"- Error: {http_block.get('error')}", "red")
                else:
                    append_line(f"- Final URL: {http_block.get('final_url')}")
                    append_line(f"- Status: {http_block.get('status_code')} {http_block.get('reason_phrase')}")
                    append_line(f"- Redirects: {http_block.get('redirect_chain')}")
                    append_line(f"- robots.txt: HTTP {http_block.get('robots_txt_status')}")
                    append_line(f"- security.txt: HTTP {http_block.get('security_txt_status')}")

                append_line("")
                append_line("Ports", "section")
                append_line(f"- Open ports: {report['ports'].get('open_ports', [])}")

                append_line("")
                append_line("Risk Findings", "section")
                for finding in report["risk_findings"]:
                    sev = finding["severity"].upper()
                    append_line(
                        f"- [{sev}] {finding['title']}: {finding['details']} | Action: {finding['recommendation']}",
                        severity_color(finding["severity"]),
                    )

                output_text.configure(state="disabled")
                run_btn.config(state="normal")

            root.after(0, render_success)

        threading.Thread(target=worker, daemon=True).start()

    run_btn = tk.Button(root, text="Run Advanced Recon", font=("Segoe UI", 11, "bold"), command=run_recon)
    run_btn.pack(pady=10)

    return root


def run_app() -> None:
    app = build_app()
    app.mainloop()
