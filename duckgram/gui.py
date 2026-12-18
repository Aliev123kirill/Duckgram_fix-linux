#!/usr/bin/env python3
"""
Duckgram fix -- graphical front-end (Tkinter).

Everything a regular user needs is here:
  * one big "fix" button (scan + write /etc/hosts);
  * enable/disable;
  * verify;
  * update the IP candidate list;
  * a readable log.

The window runs as the normal user. Only the small hosts-file write is
elevated, through pkexec (the standard graphical polkit password dialog).
"""

from __future__ import annotations

import os
import queue
import shlex
import shutil
import subprocess
import sys
import threading
import time
import webbrowser
from pathlib import Path

try:
    import tkinter as tk
    from tkinter import messagebox, ttk
except ImportError as exc:  # pragma: no cover - depends on the host
    sys.stderr.write("Tkinter не установлен: %s\n" % exc)
    sys.stderr.write("Установите python3-tk (в snap он уже встроен).\n")
    raise SystemExit(1)

import duckgram

BG = "#f2f5f7"
CARD = "#ffffff"
TEXT = "#17212b"
MUTED = "#5c6b7a"
BORDER = "#dbe2e8"
ACCENT = "#1f8a70"
ACCENT_DARK = "#166b57"
OK_GREEN = "#1e9e57"
WARN_ORANGE = "#c77d0a"
ERR_RED = "#c0392b"
LOG_BG = "#121b24"
LOG_FG = "#d7e3ec"

FONT = ("DejaVu Sans", 10)
FONT_SMALL = ("DejaVu Sans", 9)
FONT_BOLD = ("DejaVu Sans", 10, "bold")
FONT_H1 = ("DejaVu Sans", 22, "bold")
FONT_H2 = ("DejaVu Sans", 13, "bold")
FONT_MONO = ("DejaVu Sans Mono", 9)


class QueueWriter:
    """Minimal sys.stdout replacement that forwards text to the GUI queue."""

    def __init__(self, events: "queue.Queue") -> None:
        self.events = events

    def write(self, text: str) -> int:
        if text:
            self.events.put(("log", text))
        return len(text or "")

    def flush(self) -> None:
        return None

    def isatty(self) -> bool:
        return False


class DuckgramGui:
    def __init__(self, root: tk.Tk) -> None:
        self.root = root
        self.events: queue.Queue = queue.Queue()
        self.busy = False

        self.root.title("Duckgram fix")
        self.root.configure(bg=BG)
        self.root.minsize(640, 500)
        self._center(760, 660)
        self.root.protocol("WM_DELETE_WINDOW", self.on_close)

        self._build_ui()

        try:
            duckgram.ensure_data_layout()
        except Exception:
            pass
        self.refresh_status()
        self.root.after(100, self._poll_events)

    # ------------------------------------------------------------------ UI
    def _center(self, width: int, height: int) -> None:
        self.root.update_idletasks()
        screen_w = self.root.winfo_screenwidth()
        screen_h = self.root.winfo_screenheight()
        width = min(width, max(640, screen_w - 40))
        height = min(height, max(500, screen_h - 80))
        x = max(0, (screen_w - width) // 2)
        y = max(0, (screen_h - height) // 3)
        self.root.geometry("%dx%d+%d+%d" % (width, height, x, y))

    def _build_ui(self) -> None:
        outer = tk.Frame(self.root, bg=BG)
        outer.pack(fill="both", expand=True, padx=18, pady=16)

        tk.Label(outer, text="Duckgram fix", font=FONT_H1, bg=BG, fg=TEXT,
                 anchor="w").pack(fill="x")
        tk.Label(
            outer,
            text="Доступ к web.telegram.org, когда провайдер блокирует IP Telegram",
            font=FONT, bg=BG, fg=MUTED, anchor="w",
        ).pack(fill="x", pady=(2, 0))

        # --- status card -------------------------------------------------
        card = tk.Frame(outer, bg=CARD, highlightbackground=BORDER,
                        highlightthickness=1)
        card.pack(fill="x", pady=(14, 12))
        card_inner = tk.Frame(card, bg=CARD)
        card_inner.pack(fill="x", padx=16, pady=12)
        card_inner.columnconfigure(1, weight=1)

        self.dot = tk.Label(card_inner, text="●", font=("DejaVu Sans", 18),
                            bg=CARD, fg=ERR_RED)
        self.dot.grid(row=0, column=0, sticky="nw", padx=(0, 8))
        self.state_label = tk.Label(card_inner, text="Проверяю…", font=FONT_H2,
                                    bg=CARD, fg=TEXT, anchor="w")
        self.state_label.grid(row=0, column=1, sticky="w")
        self.ip_label = tk.Label(card_inner, text="IP: —", font=FONT,
                                 bg=CARD, fg=MUTED, anchor="e")
        self.ip_label.grid(row=0, column=2, sticky="e")
        self.detail_label = tk.Label(card_inner, text="", font=FONT, bg=CARD,
                                     fg=MUTED, anchor="w", justify="left")
        self.detail_label.grid(row=1, column=0, columnspan=3, sticky="w",
                               pady=(6, 0))
        self.meta_label = tk.Label(card_inner, text="", font=FONT_SMALL, bg=CARD,
                                   fg=MUTED, anchor="w", justify="left")
        self.meta_label.grid(row=2, column=0, columnspan=3, sticky="w",
                             pady=(3, 0))

        # --- primary action ----------------------------------------------
        self.fix_button = tk.Button(
            outer, text="Исправить Telegram", command=self.on_fix,
            bg=ACCENT, fg="white", activebackground=ACCENT_DARK,
            activeforeground="white", relief="flat", bd=0, cursor="hand2",
            font=("DejaVu Sans", 14, "bold"), padx=18, pady=12,
        )
        self.fix_button.pack(fill="x")

        buttons = tk.Frame(outer, bg=BG)
        buttons.pack(fill="x", pady=(8, 0))
        self.disable_button = ttk.Button(buttons, text="Выключить",
                                         command=self.on_disable)
        self.disable_button.pack(side="left", padx=(0, 6))
        self.verify_button = ttk.Button(buttons, text="Проверить",
                                        command=self.on_verify)
        self.verify_button.pack(side="left", padx=(0, 6))
        self.update_button = ttk.Button(buttons, text="Обновить список IP",
                                        command=self.on_update)
        self.update_button.pack(side="left", padx=(0, 6))
        self.help_button = ttk.Button(buttons, text="Справка",
                                      command=self.on_help)
        self.help_button.pack(side="right")

        self.progress = ttk.Progressbar(outer, mode="indeterminate")
        self.progress.pack_forget()

        # --- log ----------------------------------------------------------
        self.log_title = tk.Label(outer, text="Журнал", font=FONT_BOLD, bg=BG,
                                  fg=TEXT, anchor="w")
        self.log_title.pack(fill="x", pady=(14, 4))
        log_frame = tk.Frame(outer, bg=LOG_BG, highlightbackground=BORDER,
                             highlightthickness=1)
        log_frame.pack(fill="both", expand=True)
        self.log = tk.Text(log_frame, height=12, wrap="word", bg=LOG_BG,
                           fg=LOG_FG, insertbackground=LOG_FG, relief="flat",
                           bd=0, font=FONT_MONO, padx=10, pady=8,
                           state="disabled")
        scroll = ttk.Scrollbar(log_frame, orient="vertical",
                               command=self.log.yview)
        self.log.configure(yscrollcommand=scroll.set)
        self.log.pack(side="left", fill="both", expand=True)
        scroll.pack(side="right", fill="y")

        self.footer = tk.Label(outer, text="", font=("DejaVu Sans", 8),
                               bg=BG, fg=MUTED, anchor="w")
        self.footer.pack(fill="x", pady=(6, 0))

    # ------------------------------------------------------------- status
    @staticmethod
    def _hosts_ip(domains: list[str]) -> str | None:
        """Return the IP currently used in /etc/hosts for our domains."""
        wanted = {domain.lower() for domain in domains}
        for line in duckgram.read_hosts_lines():
            parts = line.split()
            if (len(parts) >= 2 and duckgram.is_ipv4(parts[0])
                    and parts[1].lower() in wanted):
                return parts[0]
        return None

    @staticmethod
    def _root_backup_hint() -> Path:
        if os.environ.get("SNAP"):
            return Path("/var/snap") / duckgram.APP / "current" / "hosts.backup"
        return Path("/var/lib") / duckgram.APP / "hosts.backup"

    def refresh_status(self) -> None:
        ip = None
        active = False
        candidates = 0
        state = "Выключено"
        color = ERR_RED
        detail = ("Нажмите «Исправить Telegram», чтобы найти рабочий IP "
                  "и прописать его в /etc/hosts.")
        try:
            domains = duckgram.load_domains()
            ip = duckgram.read_cfg()
            active = duckgram.hosts_has_fix(domains)
            candidates = len(duckgram.read_ip_list(duckgram.candidates_path()))
            if active and not ip:
                ip = self._hosts_ip(domains)
            if active:
                good, problems = duckgram.verify_hosts(ip)
                if good:
                    state = "Включено"
                    color = OK_GREEN
                    detail = ("Строки hosts на месте и указывают на %s."
                              % (ip or "один IP"))
                else:
                    state = "Включено частично"
                    color = WARN_ORANGE
                    detail = problems[0] if problems else "Проверьте строки hosts."
                    if len(problems) > 1:
                        detail += " (и ещё %d)" % (len(problems) - 1)
        except Exception as exc:  # keep the window usable even on bad config
            state = "Ошибка"
            color = ERR_RED
            detail = str(exc)

        browser_ok = None
        browser_text = ""
        try:
            browser_ok, browser_text = duckgram.browser_doh_status()
        except Exception:
            pass
        if active and browser_text:
            detail += "\n" + browser_text
            if browser_ok is False and color == OK_GREEN:
                color = WARN_ORANGE
                state = "Включено, DoH не настроен"

        self.dot.configure(fg=color)
        self.state_label.configure(text=state, fg=color)
        self.ip_label.configure(text="IP: %s" % (ip or "—"))
        self.detail_label.configure(text=detail)
        self.meta_label.configure(
            text="Кандидатов: %d   ·   hosts: %s" % (candidates, duckgram.hosts_path())
        )
        self.footer.configure(text="Данные поиска: %s" % duckgram.data_dir())

    # -------------------------------------------------------------- log
    def _append_log(self, text: str) -> None:
        if not text:
            return
        self.log.configure(state="normal")
        self.log.insert("end", text)
        self.log.see("end")
        self.log.configure(state="disabled")

    def _poll_events(self) -> None:
        try:
            while True:
                kind, *payload = self.events.get_nowait()
                if kind == "log":
                    self._append_log(payload[0])
                elif kind == "done":
                    result, callback = payload
                    self._set_busy(False)
                    self.refresh_status()
                    if callback is not None:
                        callback(result)
        except queue.Empty:
            pass
        self.root.after(100, self._poll_events)

    # ------------------------------------------------------------- busy
    def _set_busy(self, busy: bool) -> None:
        self.busy = busy
        state = "disabled" if busy else "normal"
        for widget in (self.fix_button, self.disable_button, self.verify_button,
                       self.update_button, self.help_button):
            try:
                widget.configure(state=state)
            except tk.TclError:
                pass
        if busy:
            self.progress.pack(fill="x", pady=(10, 0), before=self.log_title)
            self.progress.start(12)
        else:
            self.progress.stop()
            self.progress.pack_forget()

    def _run(self, title: str, func, callback) -> None:
        if self.busy:
            return
        self._append_log("\n=== %s ===\n" % title)
        self._set_busy(True)
        events = self.events

        def worker() -> None:
            old_out, old_err = sys.stdout, sys.stderr
            writer = QueueWriter(events)
            sys.stdout = writer
            sys.stderr = writer
            try:
                result = func()
            except Exception as exc:
                writer.write("\nОшибка: %s\n" % exc)
                result = {"ok": False, "message": "Ошибка: %s" % exc}
            finally:
                sys.stdout, sys.stderr = old_out, old_err
                events.put(("done", result, callback))

        threading.Thread(target=worker, daemon=True).start()

    # -------------------------------------------------------- elevation
    def _cli_command(self, args: list[str]) -> list[str]:
        snap = os.environ.get("SNAP")
        if snap:
            snap_cli = "/snap/bin/duckgram-fix"
            if os.path.isfile(snap_cli):
                return [snap_cli] + list(args)
            wrapper = os.path.join(snap, "bin", "duckgram-fix")
            return [
                "/usr/bin/env",
                "DUCKGRAM_GUI=0",
                "SNAP=" + snap,
                "SNAP_DATA=/var/snap/%s/current" % duckgram.APP,
                wrapper,
            ] + list(args)
        script = str(Path(__file__).resolve().with_name("duckgram.py"))
        return [sys.executable, script] + list(args)

    def _elevated(self, args: list[str]) -> tuple[bool, str]:
        command = self._cli_command(args)
        if shutil.which("pkexec") is None:
            manual = "sudo " + " ".join(shlex.quote(part) for part in command)
            return False, (
                "Не найден системный запрос пароля (pkexec).\n"
                "Установите polkit или выполните вручную:\n\n" + manual
            )
        self.events.put(("log", "Запрос прав администратора…\n"))
        try:
            proc = subprocess.run(["pkexec"] + command, capture_output=True,
                                  text=True, timeout=600)
        except (OSError, subprocess.SubprocessError) as exc:
            return False, "Не удалось запустить pkexec: %s" % exc
        output = ((proc.stdout or "") + (proc.stderr or "")).strip()
        if output:
            self.events.put(("log", output + "\n"))
        if proc.returncode == 0:
            return True, output
        if proc.returncode == 126:
            output += "\n\nЗапрос пароля отменён или pkexec запрещён."
        elif proc.returncode == 127:
            output += "\n\npkexec не смог запустить команду."
        return False, output or ("pkexec завершился с кодом %d" % proc.returncode)

    # ----------------------------------------------------------- actions
    def on_fix(self) -> None:
        if self.busy:
            return
        if not messagebox.askyesno(
            "Duckgram fix",
            "Найти рабочий IP Telegram и прописать его в /etc/hosts?\n\n"
            "Потребуется пароль администратора.",
            parent=self.root,
        ):
            return
        self._run("Поиск рабочего IP и включение fix", self._do_fix,
                  self._after_fix)

    def _do_fix(self) -> dict:
        rc = duckgram.action_scan(28, False, True)
        if rc != 0:
            return {"ok": False, "stage": "scan",
                    "message": "Не удалось найти рабочий IP Telegram."}
        ip = duckgram.read_cfg()
        if not ip:
            return {"ok": False, "stage": "scan",
                    "message": "Рабочий IP не сохранился в duckgram-ip.cfg."}
        if duckgram.is_root():
            rc = duckgram.action_enable(ip)
            ok, output = rc == 0, ""
        else:
            ok, output = self._elevated(["enable", "--ip", ip])
        if not ok:
            return {"ok": False, "stage": "enable",
                    "message": "Не удалось записать строки в /etc/hosts.",
                    "output": output}
        checks = duckgram.check_hosts_tls(ip)
        page_ok, page_reason, page_size = duckgram.telegram_page_probe(ip)
        if duckgram.firefox_doh_configured() is True:
            browser = {"ok": True, "found": True, "profiles": 0, "changed": 0}
        else:
            browser = duckgram.configure_firefox_doh()
        return {"ok": True, "ip": ip, "checks": checks, "output": output,
                "page_ok": page_ok, "page_reason": page_reason,
                "page_size": page_size,
                "browser": browser, "firefox_running": duckgram.firefox_running()}

    def _open_url(self, url: str) -> bool:
        try:
            if webbrowser.open(url):
                return True
        except Exception:
            pass
        for cmd in (["xdg-open", url], ["gio", "open", url]):
            if shutil.which(cmd[0]):
                try:
                    subprocess.Popen(cmd, stdout=subprocess.DEVNULL,
                                     stderr=subprocess.DEVNULL,
                                     start_new_session=True)
                    return True
                except OSError:
                    continue
        return False

    def _after_fix(self, result: dict | None) -> None:
        if not result or not result.get("ok"):
            result = result or {}
            output = result.get("output") or ""
            if output:
                self._append_log(output + "\n")
            messagebox.showerror(
                "Duckgram fix",
                (result.get("message") or "Не удалось включить fix.")
                + "\n\nПодробности в журнале.",
                parent=self.root,
            )
            return
        ip = result.get("ip") or "?"
        checks = result.get("checks") or {}
        failed = [(host, reason) for host, (good, reason) in checks.items()
                  if not good]
        if failed:
            details = "\n".join("%s: %s" % item for item in failed)
            messagebox.showwarning(
                "Duckgram fix",
                "hosts записан, но финальная TLS-проверка не прошла:\n\n"
                + details
                + "\n\nПопробуйте «Проверить» или повторите поиск.",
                parent=self.root,
            )
            return
        if result.get("page_ok") is False:
            messagebox.showwarning(
                "Duckgram fix",
                "hosts записан, но страница Telegram Web через выбранный IP "
                "не открылась (%s).\n\nПовторите поиск: возможно, IP "
                "перестал работать." % (result.get("page_reason") or "?"),
                parent=self.root,
            )
            return
        url = "https://web.telegram.org/k/"
        browser = result.get("browser") or {}
        running = bool(result.get("firefox_running"))
        text = "Готово! Fix включён для %s." % ip
        if browser.get("found"):
            text += ("\n\nFirefox: Telegram-домены исключены из DoH.\n"
                     "Для остальных сайтов Secure DNS продолжает работать.")
        else:
            text += ("\n\nFirefox: профиль браузера не найден.\n"
                     "Запустите Firefox один раз и снова нажмите "
                     "«Исправить Telegram».")
        if running:
            if messagebox.askyesno(
                "Duckgram fix",
                text + "\n\nFirefox уже открыт. Перезапустить его сейчас, "
                       "чтобы настройки DoH применились?\n\n"
                       "Firefox восстановит несохранённые вкладки.",
                parent=self.root,
            ):
                self._append_log("Закрываю Firefox, чтобы применить DoH…\n")
                if duckgram.stop_firefox():
                    time.sleep(1.0)
                    if not self._open_url(url):
                        messagebox.showwarning(
                            "Duckgram fix",
                            "Firefox закрыт, но открыть браузер автоматически "
                            "не удалось.\nОткройте https://web.telegram.org/k/ "
                            "вручную.",
                            parent=self.root,
                        )
                else:
                    messagebox.showwarning(
                        "Duckgram fix",
                        "Не удалось закрыть Firefox.\n"
                        "Закройте его вручную и откройте "
                        "https://web.telegram.org/k/.",
                        parent=self.root,
                    )
            else:
                messagebox.showwarning(
                    "Duckgram fix",
                    "Настройки применятся только после перезапуска Firefox.\n"
                    "Закройте и снова откройте браузер, затем перейдите на "
                    "https://web.telegram.org/k/.",
                    parent=self.root,
                )
        elif browser.get("found"):
            if messagebox.askyesno(
                "Duckgram fix", text + "\n\nОткрыть web.telegram.org?",
                parent=self.root,
            ):
                if not self._open_url(url):
                    messagebox.showwarning(
                        "Duckgram fix",
                        "Не удалось открыть браузер автоматически.\n"
                        "Откройте https://web.telegram.org/k/ вручную.",
                        parent=self.root,
                    )
        else:
            messagebox.showwarning("Duckgram fix", text, parent=self.root)

    def on_disable(self) -> None:
        if self.busy:
            return
        if not messagebox.askyesno(
            "Duckgram fix",
            "Убрать строки Duckgram из /etc/hosts?\n\n"
            "Доступ к Telegram Web вернётся к обычному поведению сети.",
            parent=self.root,
        ):
            return
        self._run("Выключение fix", self._do_disable, self._after_disable)

    def _do_disable(self) -> dict:
        if duckgram.is_root():
            rc = duckgram.action_disable()
            return {"ok": rc == 0, "output": ""}
        ok, output = self._elevated(["disable"])
        return {"ok": ok, "output": output}

    def _after_disable(self, result: dict | None) -> None:
        result = result or {}
        output = result.get("output") or ""
        if output:
            self._append_log(output + "\n")
        if result.get("ok"):
            messagebox.showinfo("Duckgram fix",
                                "Строки Duckgram удалены из /etc/hosts.",
                                parent=self.root)
        else:
            messagebox.showerror("Duckgram fix",
                                 "Не удалось очистить /etc/hosts.\n"
                                 "Подробности в журнале.",
                                 parent=self.root)

    def on_verify(self) -> None:
        if self.busy:
            return
        self._run("Проверка hosts и TLS", self._do_verify, self._after_verify)

    def _do_verify(self) -> dict:
        ip = duckgram.read_cfg()
        if not ip:
            try:
                ip = self._hosts_ip(duckgram.load_domains())
            except Exception:
                ip = None
        good, problems = duckgram.verify_hosts(ip)
        checks = duckgram.check_hosts_tls(ip) if ip else {}
        browser_ok, browser_text = duckgram.browser_doh_status()
        return {"ok": good, "ip": ip, "problems": problems, "checks": checks,
                "browser_ok": browser_ok, "browser_text": browser_text}

    def _after_verify(self, result: dict | None) -> None:
        result = result or {}
        lines: list[str] = []
        if result.get("ok"):
            lines.append("Строки hosts на месте.")
        else:
            lines.append("Проверка hosts не прошла:")
            lines.extend("• " + item for item in result.get("problems") or [])
        checks = result.get("checks") or {}
        for host, (good, reason) in checks.items():
            lines.append(("✓ " if good else "✗ ") + host
                         + ("" if good else " — " + reason))
        browser_ok = result.get("browser_ok")
        browser_text = result.get("browser_text") or ""
        if browser_text:
            lines.append(("✓ " if browser_ok is True else "• ") + browser_text)
        text = "\n".join(lines) if lines else "Нет данных для проверки."
        self._append_log(text + "\n")
        all_ok = (result.get("ok")
                  and all(good for good, _ in checks.values())
                  and browser_ok is not False)
        if all_ok:
            messagebox.showinfo("Duckgram fix", text, parent=self.root)
        else:
            messagebox.showwarning("Duckgram fix", text, parent=self.root)

    def on_update(self) -> None:
        if self.busy:
            return
        self._run("Обновление списка IP", duckgram.action_update,
                  self._after_update)

    def _after_update(self, result) -> None:
        if result == 0:
            try:
                count = len(duckgram.read_ip_list(duckgram.candidates_path()))
            except Exception:
                count = 0
            messagebox.showinfo(
                "Duckgram fix",
                "Список IP-кандидатов обновлён.\nКандидатов: %d." % count,
                parent=self.root,
            )
        else:
            messagebox.showerror(
                "Duckgram fix",
                "Не удалось обновить список.\nПодробности в журнале.",
                parent=self.root,
            )

    def on_help(self) -> None:
        text = (
            "Duckgram fix находит доступный IP Telegram и прописывает его\n"
            "в /etc/hosts для доменов web.telegram.org, kws2/kws4, zws2/zws4,\n"
            "venus, pluto, aurora, vesta, flora и их вариантов -1.\n\n"
            "«Исправить Telegram»: поиск IP (DNS + TCP :443 + TLS), затем\n"
            "системный запрос пароля и запись в /etc/hosts.\n\n"
            "Дополнительно Telegram-домены исключаются из Firefox DoH\n"
            "(Secure DNS). Для остальных сайтов DoH продолжает работать.\n"
            "Если Firefox уже открыт, программа предложит его перезапустить.\n\n"
            "«Выключить» удаляет только строки с маркером # duckgram\n"
            "и наши настройки DoH.\n\n"
            "Данные поиска: %s\nРезервная копия hosts: %s"
            % (duckgram.data_dir(), self._root_backup_hint())
        )
        messagebox.showinfo("О программе", text, parent=self.root)

    def on_close(self) -> None:
        if self.busy and not messagebox.askyesno(
            "Duckgram fix", "Идёт работа. Закрыть программу?", parent=self.root
        ):
            return
        self.root.destroy()


def main() -> int:
    self_test = "--self-test" in sys.argv
    try:
        root = tk.Tk()
    except tk.TclError as exc:
        sys.stderr.write("Не удалось открыть окно: %s\n" % exc)
        return 1
    if self_test:
        root.withdraw()
    app = DuckgramGui(root)
    if self_test:
        root.update_idletasks()
        root.destroy()
        print("gui self-test OK")
        return 0
    root.mainloop()
    return 0


if __name__ == "__main__":
    sys.exit(main())
