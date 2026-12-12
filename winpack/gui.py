"""
winpack.gui — Lightweight Desktop Tkinter Multitool
=====================================================
Provides a clean, Windows-10-style tabbed dialog UI (``ttk``) for:
1. Building ``.msix``, ``.msi``, and ``.cab`` packages
2. Inspecting & verifying ``.msix``, ``.msi``, and ``.cab`` archives
3. Computing PE Authenticode digests and stripping/attaching ``WIN_CERTIFICATE`` blobs
"""

from __future__ import annotations

import os
import sys
import traceback

from . import __version__
from .authenticode import attach_win_certificate, inspect_win_certificate, strip_win_certificate
from .cab import build_cab
from .inspector import inspect_target
from .msi import MsiSpec, build_msi
from .msix import build_msix


def _collect_dir(src: str):
    from .__main__ import _collect
    return _collect(src)


def launch_gui() -> None:
    """Launch the Tkinter desktop GUI for WinPack."""
    try:
        import tkinter as tk
        from tkinter import filedialog, messagebox, ttk
    except ImportError as exc:  # pragma: no cover
        raise RuntimeError(
            "Tkinter is not available in this Python installation; use the CLI commands instead."
        ) from exc

    root = tk.Tk()
    root.title(f"WinPack {__version__} — Zero-VM Windows .msix / .msi / Authenticode Tool")
    root.geometry("820x600")
    root.minsize(720, 510)

    style = ttk.Style(root)
    for theme in ("vista", "xpnative", "clam"):
        if theme in style.theme_names():
            style.theme_use(theme)
            break

    status_var = tk.StringVar(value="Ready")
    nb = ttk.Notebook(root)
    nb.pack(fill="both", expand=True, padx=10, pady=(10, 4))

    # ------------------------------------------------------------------ #
    # Tab 1: Build .msix / .msi / .cab
    # ------------------------------------------------------------------ #
    tab_build = ttk.Frame(nb, padding=10)
    nb.add(tab_build, text="Build Packages")

    src_var = tk.StringVar()
    out_dir_var = tk.StringVar(value="dist")
    name_var = tk.StringVar(value="MyApp")
    id_var = tk.StringVar(value="Example.MyApp")
    pub_var = tk.StringVar(value="CN=Developer")
    mfg_var = tk.StringVar(value="Developer")
    ver_var = tk.StringVar(value="1.0.0.0")
    arch_var = tk.StringVar(value="x64")
    exec_var = tk.StringVar(value="MyApp.exe")

    make_msix = tk.BooleanVar(value=True)
    make_msi = tk.BooleanVar(value=True)
    make_cab = tk.BooleanVar(value=False)

    def _log(msg: str) -> None:
        log_box.configure(state="normal")
        log_box.insert("end", msg + "\n")
        log_box.see("end")
        log_box.configure(state="disabled")

    cfg = ttk.LabelFrame(tab_build, text="Source Staging Folder & Installer Metadata", padding=10)
    cfg.pack(fill="x", pady=(0, 8))
    cfg.columnconfigure(1, weight=1)
    cfg.columnconfigure(3, weight=1)

    ttk.Label(cfg, text="Source Folder:").grid(row=0, column=0, sticky="w", pady=3)
    srow = ttk.Frame(cfg)
    srow.grid(row=0, column=1, columnspan=3, sticky="ew", pady=3)
    ttk.Entry(srow, textvariable=src_var).pack(side="left", fill="x", expand=True, padx=(0, 4))
    ttk.Button(
        srow,
        text="Browse...",
        command=lambda: src_var.set(filedialog.askdirectory(title="Select Staging Directory") or src_var.get()),
    ).pack(side="left")

    rows = [
        ("App Name:", name_var, "MSIX Identity:", id_var),
        ("Manufacturer:", mfg_var, "Publisher (CN=...):", pub_var),
        ("Version:", ver_var, "Arch (x64/x86/arm64):", arch_var),
        ("Executable:", exec_var, "Output Dir:", out_dir_var),
    ]
    for r, (l1, v1, l2, v2) in enumerate(rows, start=1):
        ttk.Label(cfg, text=l1).grid(row=r, column=0, sticky="w", padx=(0, 6), pady=3)
        ttk.Entry(cfg, textvariable=v1).grid(row=r, column=1, sticky="ew", padx=(0, 12), pady=3)
        ttk.Label(cfg, text=l2).grid(row=r, column=2, sticky="w", padx=(0, 6), pady=3)
        ttk.Entry(cfg, textvariable=v2).grid(row=r, column=3, sticky="ew", pady=3)

    opts = ttk.Frame(cfg)
    opts.grid(row=5, column=0, columnspan=4, sticky="ew", pady=(8, 2))
    ttk.Checkbutton(opts, text="Build .msix", variable=make_msix).pack(side="left", padx=(0, 12))
    ttk.Checkbutton(opts, text="Build .msi", variable=make_msi).pack(side="left", padx=(0, 12))
    ttk.Checkbutton(opts, text="Build .cab", variable=make_cab).pack(side="left", padx=(0, 12))

    def _run_build() -> None:
        src = src_var.get().strip()
        if not src:
            messagebox.showwarning("Missing Source", "Select a source folder first.")
            return
        if not any((make_msix.get(), make_msi.get(), make_cab.get())):
            messagebox.showwarning("No Target", "Select at least one output format.")
            return
        try:
            files = _collect_dir(src)
            out_dir = out_dir_var.get().strip() or "dist"
            app_name = name_var.get().strip() or "MyApp"
            ver = ver_var.get().strip() or "1.0.0.0"
            arch = arch_var.get().strip() or "x64"
            if make_msix.get():
                p = os.path.join(out_dir, f"{app_name}.msix")
                v4 = ver if ver.count(".") == 3 else (ver + ".0" * max(0, 3 - ver.count(".")))
                build_msix(
                    files,
                    identity_name=id_var.get().strip(),
                    publisher=pub_var.get().strip(),
                    version=v4,
                    arch=arch,
                    display_name=app_name,
                    executable=exec_var.get().strip(),
                    output_path=p,
                )
                _log(f"[OK] Built .msix -> {p}")
            if make_msi.get():
                p = os.path.join(out_dir, f"{app_name}.msi")
                build_msi(
                    files,
                    MsiSpec(
                        product_name=app_name,
                        manufacturer=mfg_var.get().strip(),
                        version=ver,
                        arch=arch,
                        install_dir_name=app_name,
                    ),
                    output_path=p,
                )
                _log(f"[OK] Built .msi -> {p}")
            if make_cab.get():
                p = os.path.join(out_dir, f"{app_name}.cab")
                raw = build_cab(files, compress=True)
                os.makedirs(os.path.dirname(os.path.abspath(p)) or ".", exist_ok=True)
                with open(p, "wb") as fh:
                    fh.write(raw)
                _log(f"[OK] Built .cab -> {p} ({len(raw):,} B)")
            status_var.set("Build completed")
        except Exception as exc:
            _log(f"[ERROR] {exc}\n{traceback.format_exc(limit=2)}")
            messagebox.showerror("Build Failed", str(exc))

    ttk.Button(opts, text="Build Selected", command=_run_build).pack(side="right")

    log_box = tk.Text(tab_build, height=11, wrap="word", state="disabled", font=("Consolas", 9))
    log_box.pack(fill="both", expand=True)

    # ------------------------------------------------------------------ #
    # Tab 2: Inspect & Verify
    # ------------------------------------------------------------------ #
    tab_ins = ttk.Frame(nb, padding=10)
    nb.add(tab_ins, text="Inspect & Verify")

    ins_var = tk.StringVar()
    itop = ttk.Frame(tab_ins)
    itop.pack(fill="x", pady=(0, 8))
    ttk.Entry(itop, textvariable=ins_var).pack(side="left", fill="x", expand=True, padx=(0, 6))

    isummary = tk.Text(tab_ins, height=6, wrap="word", state="disabled", font=("Consolas", 9))
    isummary.pack(fill="x", pady=(0, 8))

    tframe = ttk.Frame(tab_ins)
    tframe.pack(fill="both", expand=True)
    tree = ttk.Treeview(tframe, columns=("size", "note"), show="tree headings")
    tree.heading("#0", text="Entry / Property")
    tree.heading("size", text="Size / Value")
    tree.heading("note", text="Kind")
    tree.column("#0", width=400)
    tree.column("size", width=160, anchor="e")
    tree.column("note", width=160)
    vsb = ttk.Scrollbar(tframe, orient="vertical", command=tree.yview)
    tree.configure(yscrollcommand=vsb.set)
    tree.pack(side="left", fill="both", expand=True)
    vsb.pack(side="right", fill="y")

    def _inspect(path: str | None = None) -> None:
        target = (path or ins_var.get()).strip()
        if not target:
            return
        ins_var.set(target)
        for item in tree.get_children():
            tree.delete(item)
        try:
            info = inspect_target(target)
            lines = [f"File: {target} ({info['size']:,} B)", f"Type: {info['kind'].upper()} [VERIFIED OK]"]
            if info["kind"] == "msix":
                lines.append(f"Identity: {info['identity']}")
                lines.append(f"Verified BlockMap Files: {info['verified_files']}")
                for fn, sz in sorted(info["files"].items()):
                    tree.insert("", "end", text=fn, values=(f"{sz:,} B", "MSIX entry"))
            elif info["kind"] == "msi":
                lines.append(f"Tables: {', '.join(info['tables'])}")
                lines.append(f"Embedded CAB files: {info['cab_entries']}")
                for k, v in sorted(info.get("properties", {}).items()):
                    tree.insert("", "end", text=k, values=(v, "Property"))
            elif info["kind"] == "cab":
                lines.append(f"Cabinet files: {len(info['files'])}")
                for fn, sz in sorted(info["files"].items()):
                    tree.insert("", "end", text=fn, values=(f"{sz:,} B", "CAB entry"))
            elif info["kind"] == "pe":
                lines.append(f"Arch: {info['arch']} | Signed: {info['signed']}")
                lines.append(f"Authenticode SHA-256: {info['authenticode_sha256']}")
                lines.append(f"Authenticode SHA-1:   {info['authenticode_sha1']}")

            isummary.configure(state="normal")
            isummary.delete("1.0", "end")
            isummary.insert("1.0", "\n".join(lines))
            isummary.configure(state="disabled")
            status_var.set(f"Verified {os.path.basename(target)}")
        except Exception as exc:
            messagebox.showerror("Verification Failed", str(exc))
            status_var.set("Verification failed")

    ttk.Button(
        itop,
        text="Open File...",
        command=lambda: _inspect(
            filedialog.askopenfilename(
                title="Inspect .msix, .msi, .cab, or PE",
                filetypes=[("Windows packages & PE", "*.msix *.msi *.cab *.exe *.dll"), ("All files", "*.*")],
            )
        ),
    ).pack(side="left", padx=(0, 4))
    ttk.Button(itop, text="Verify", command=_inspect).pack(side="left")

    # ------------------------------------------------------------------ #
    # Tab 3: PE Authenticode
    # ------------------------------------------------------------------ #
    tab_auth = ttk.Frame(nb, padding=10)
    nb.add(tab_auth, text="PE Authenticode")
    tab_auth.columnconfigure(1, weight=1)

    pe_var = tk.StringVar()
    auth_out = tk.Text(tab_auth, height=12, wrap="word", state="disabled", font=("Consolas", 9))

    def _refresh_pe(path: str | None = None) -> None:
        target = (path or pe_var.get()).strip()
        if not target:
            return
        pe_var.set(target)
        try:
            with open(target, "rb") as fh:
                info = inspect_win_certificate(fh.read())
            text = "\n".join(f"{k}: {v}" for k, v in info.items())
            auth_out.configure(state="normal")
            auth_out.delete("1.0", "end")
            auth_out.insert("1.0", text)
            auth_out.configure(state="disabled")
            status_var.set(f"Computed Authenticode digest for {os.path.basename(target)}")
        except Exception as exc:
            messagebox.showerror("PE Error", str(exc))

    def _strip_pe() -> None:
        target = pe_var.get().strip()
        if not target:
            return
        out = filedialog.asksaveasfilename(title="Save Unsigned PE", initialfile=os.path.basename(target))
        if not out:
            return
        with open(target, "rb") as fh:
            stripped = strip_win_certificate(fh.read())
        with open(out, "wb") as fh:
            fh.write(stripped)
        _refresh_pe(out)
        messagebox.showinfo("Stripped", f"Saved unsigned PE to:\n{out}")

    def _attach_pe() -> None:
        target = pe_var.get().strip()
        if not target:
            return
        sig_p = filedialog.askopenfilename(title="Select PKCS#7 DER Signature (.p7b / .der)")
        if not sig_p:
            return
        out = filedialog.asksaveasfilename(title="Save Signed PE", initialfile=os.path.basename(target))
        if not out:
            return
        with open(target, "rb") as fh:
            pe_b = fh.read()
        with open(sig_p, "rb") as fh:
            sig_b = fh.read()
        with open(out, "wb") as fh:
            fh.write(attach_win_certificate(pe_b, sig_b))
        _refresh_pe(out)
        messagebox.showinfo("Attached", f"Saved signed PE to:\n{out}")

    ttk.Label(tab_auth, text="PE Binary (.exe/.dll):").grid(row=0, column=0, sticky="w", pady=4)
    prow = ttk.Frame(tab_auth)
    prow.grid(row=0, column=1, sticky="ew", pady=4)
    ttk.Entry(prow, textvariable=pe_var).pack(side="left", fill="x", expand=True, padx=(0, 4))
    ttk.Button(
        prow,
        text="Browse...",
        command=lambda: _refresh_pe(filedialog.askopenfilename(title="Select PE Binary", filetypes=[("PE Binaries", "*.exe *.dll *.sys"), ("All files", "*.*")])),
    ).pack(side="left")

    brow = ttk.Frame(tab_auth)
    brow.grid(row=1, column=1, sticky="w", pady=6)
    ttk.Button(brow, text="Compute Digest", command=_refresh_pe).pack(side="left", padx=(0, 8))
    ttk.Button(brow, text="Strip WIN_CERTIFICATE...", command=_strip_pe).pack(side="left", padx=(0, 8))
    ttk.Button(brow, text="Attach PKCS#7 DER...", command=_attach_pe).pack(side="left")

    auth_out.grid(row=2, column=0, columnspan=2, sticky="nsew", pady=(8, 0))
    tab_auth.rowconfigure(2, weight=1)

    status_bar = ttk.Label(root, textvariable=status_var, relief="sunken", anchor="w", padding=(8, 3))
    status_bar.pack(fill="x", side="bottom")

    root.mainloop()


if __name__ == "__main__":  # pragma: no cover
    try:
        launch_gui()
    except RuntimeError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        sys.exit(1)
