"""Keybox - a small offline password manager."""

import time
import tkinter as tk
from tkinter import messagebox, ttk

from vault import DEFAULT_PATH, MIN_MASTER, Vault, WrongPassword, generate_password

CLIPBOARD_SECONDS = 20
IDLE_SECONDS = 180


class App:
    def __init__(self, root, path=DEFAULT_PATH):
        self.root = root
        self.path = path
        self.vault = None
        self.frame = None
        self.copied = None
        self.clear_job = None
        self.last_activity = time.monotonic()

        for event in ("<Key>", "<Button>", "<Motion>"):
            root.bind_all(event, self.touch, add="+")
        root.protocol("WM_DELETE_WINDOW", self.quit)

        self.show_login()
        self.check_idle()

    def new_frame(self):
        if self.frame:
            self.frame.destroy()
        self.frame = ttk.Frame(self.root, padding=16)
        self.frame.pack(fill="both", expand=True)
        return self.frame

    # ---------- login ----------

    def show_login(self):
        frame = self.new_frame()
        first_time = not self.path.exists()

        ttk.Label(frame, text="Keybox", font=("", 20, "bold")).pack(pady=(60, 8))
        hint = (
            f"Pick a master password ({MIN_MASTER}+ characters).\nIf you forget it, nobody can get your data back."
            if first_time
            else "Enter your master password"
        )
        ttk.Label(frame, text=hint, justify="center").pack(pady=(0, 12))

        self.master_entry = ttk.Entry(frame, show="•", width=32)
        self.master_entry.pack()
        self.confirm_entry = None
        if first_time:
            ttk.Label(frame, text="Type it again").pack(pady=(8, 2))
            self.confirm_entry = ttk.Entry(frame, show="•", width=32)
            self.confirm_entry.pack()

        ttk.Button(frame, text="Create vault" if first_time else "Unlock", command=self.login).pack(pady=12)
        for entry in (self.master_entry, self.confirm_entry):
            if entry:
                entry.bind("<Return>", lambda e: self.login())
        self.master_entry.focus_set()

    def login(self):
        password = self.master_entry.get()
        try:
            if self.confirm_entry:
                if password != self.confirm_entry.get():
                    raise ValueError("The two passwords don't match")
                self.vault = Vault.create(password, self.path)
            else:
                self.vault = Vault.open(password, self.path)
        except (WrongPassword, ValueError, OSError) as error:
            messagebox.showerror("Keybox", str(error))
            return
        self.touch()
        self.show_vault()

    def lock(self):
        self.clear_clipboard()
        self.vault = None
        self.show_login()

    # ---------- main screen ----------

    def show_vault(self):
        frame = self.new_frame()

        top = ttk.Frame(frame)
        top.pack(fill="x")
        ttk.Label(top, text="Search").pack(side="left")
        self.search_var = tk.StringVar()
        self.search_var.trace_add("write", lambda *a: self.refresh())
        ttk.Entry(top, textvariable=self.search_var).pack(side="left", fill="x", expand=True, padx=6)
        ttk.Button(top, text="Lock", command=self.lock).pack(side="right")

        self.table = ttk.Treeview(frame, columns=("site", "user"), show="headings", height=10, selectmode="browse")
        self.table.heading("site", text="Site", anchor="w")
        self.table.heading("user", text="Username", anchor="w")
        self.table.pack(fill="both", expand=True, pady=8)
        self.table.bind("<<TreeviewSelect>>", self.on_select)

        form = ttk.Frame(frame)
        form.pack(fill="x")
        self.site_var = tk.StringVar()
        self.user_var = tk.StringVar()
        self.pass_var = tk.StringVar()
        for row, (label, var) in enumerate(
            (("Site", self.site_var), ("Username", self.user_var), ("Password", self.pass_var))
        ):
            ttk.Label(form, text=label).grid(row=row, column=0, sticky="w", pady=2)
            entry = ttk.Entry(form, textvariable=var)
            entry.grid(row=row, column=1, sticky="ew", padx=6)
            if label == "Password":
                entry.config(show="•")
                self.pass_entry = entry
        form.columnconfigure(1, weight=1)
        ttk.Button(form, text="Show", command=self.toggle_password).grid(row=2, column=2)

        buttons = ttk.Frame(frame)
        buttons.pack(fill="x", pady=(8, 0))
        for text, command in (
            ("Save", self.save),
            ("Generate", self.generate),
            ("Copy password", self.copy_password),
            ("Delete", self.delete),
            ("Clear", self.clear_form),
        ):
            ttk.Button(buttons, text=text, command=command).pack(side="left", padx=(0, 6))

        self.status_var = tk.StringVar()
        ttk.Label(frame, textvariable=self.status_var).pack(anchor="w", pady=(8, 0))
        self.refresh()

    def refresh(self):
        self.table.delete(*self.table.get_children())
        # the row id is the position, because tkinter mangles some strings used as ids
        self.shown = self.vault.search(self.search_var.get())
        for i, site in enumerate(self.shown):
            self.table.insert("", "end", iid=str(i), values=(site, self.vault.entries[site]["username"]))

    def on_select(self, _event=None):
        selection = self.table.selection()
        if not selection:
            return
        site = self.shown[int(selection[0])]
        entry = self.vault.entries[site]
        self.site_var.set(site)
        self.user_var.set(entry["username"])
        self.pass_var.set(entry["password"])
        self.pass_entry.config(show="•")

    def save(self):
        site = self.site_var.get().strip()
        old = self.vault.entries.get(site)
        if old and old["password"] != self.pass_var.get():
            if not messagebox.askyesno("Keybox", f"Replace the saved password for {site}?"):
                return
        try:
            self.vault.put(site, self.user_var.get(), self.pass_var.get())
        except (ValueError, OSError) as error:
            messagebox.showerror("Keybox", str(error))
            return
        self.refresh()
        self.status_var.set(f"Saved {site}")

    def delete(self):
        site = self.site_var.get().strip()
        if site in self.vault.entries and messagebox.askyesno("Keybox", f"Delete {site}?"):
            self.vault.delete(site)
            self.clear_form()
            self.refresh()

    def generate(self):
        self.pass_var.set(generate_password())
        self.status_var.set("New password generated. Press Save to keep it.")

    def toggle_password(self):
        self.pass_entry.config(show="" if self.pass_entry.cget("show") else "•")

    def clear_form(self):
        for var in (self.site_var, self.user_var, self.pass_var):
            var.set("")
        self.table.selection_remove(self.table.selection())

    # ---------- clipboard and auto lock ----------

    def copy_password(self):
        password = self.pass_var.get()
        if not password:
            return
        if self.clear_job:
            self.root.after_cancel(self.clear_job)
        self.root.clipboard_clear()
        self.root.clipboard_append(password)
        self.copied = password
        self.clear_job = self.root.after(CLIPBOARD_SECONDS * 1000, self.clear_clipboard)
        self.status_var.set(f"Copied. Clipboard clears in {CLIPBOARD_SECONDS} seconds.")

    def clear_clipboard(self):
        if self.copied is None:
            return
        try:
            # leave it alone if you copied something else since
            if self.root.clipboard_get() == self.copied:
                self.root.clipboard_clear()
                self.root.clipboard_append("")
        except tk.TclError:
            pass  # clipboard is empty or holds something that isn't text
        self.copied = None

    def touch(self, _event=None):
        self.last_activity = time.monotonic()

    def check_idle(self):
        if self.vault and time.monotonic() - self.last_activity > IDLE_SECONDS:
            self.lock()
        self.root.after(1000, self.check_idle)

    def quit(self):
        self.clear_clipboard()
        self.root.destroy()


def main():
    root = tk.Tk()
    root.title("Keybox")
    root.geometry("520x500")
    root.minsize(480, 460)
    App(root)
    root.mainloop()


if __name__ == "__main__":
    main()
