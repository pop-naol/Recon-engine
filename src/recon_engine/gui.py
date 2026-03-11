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
    root.minsize(800, 600)  

   
    main = tk.Frame(root)
    main.pack(fill="both", expand=True)

   
    header = tk.Label(
        main,
        text="External Recon Target (URL or domain)",
        font=("Segoe UI", 12, "bold"),
    )
    header.pack(pady=(10,5))

    url_entry = tk.Entry(main, font=("Consolas", 12))
    url_entry.pack(padx=12, pady=5, fill="x")
    url_entry.insert(0, "https://example.com")

    output_text = scrolledtext.ScrolledText(
        main,
        font=("Consolas", 10),
        wrap="word",
        height=30  
    )
    output_text.pack(padx=12, pady=10, fill="both", expand=True)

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
                output_text.configure(state="disabled")
                run_btn.config(state="normal")

            root.after(0, render_success)

        threading.Thread(target=worker, daemon=True).start()

    btn_frame = tk.Frame(root)
    btn_frame.pack(fill="x", padx=12, pady=10, side="bottom")
    run_btn = tk.Button(
        btn_frame,
        text="Run Advanced Recon",
        font=("Segoe UI", 11, "bold"),
        command=run_recon
    )
    run_btn.pack(fill="x")

    return root

def run_app() -> None:
    app = build_app()
    app.mainloop()