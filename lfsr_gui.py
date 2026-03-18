import tkinter as tk
from tkinter import filedialog, messagebox, ttk


REGISTER_LENGTH = 23  # m = 23
# P(x) = x^23 + x^5 + 1  -> taps at exponents 23 and 5 (constant term is not a tap)
TAPS = (23, 5)
DISPLAY_LIMIT_BYTES = 5000


def _bytes_to_bits_string(data: bytes, total_len: int | None = None) -> str:
    if not data:
        return ""
    show_len = min(len(data), DISPLAY_LIMIT_BYTES)
    chunks = [f"{b:08b}" for b in data[:show_len]]
    s = " ".join(chunks)
    actual_total = total_len if total_len is not None else len(data)
    if actual_total > DISPLAY_LIMIT_BYTES:
        s += f"\n\n... [Показаны первые {DISPLAY_LIMIT_BYTES} байт из {actual_total}]"
    return s


def _filter_01(value: str) -> str:
    return "".join(ch for ch in value if ch in "01")


def lfsr_xor_stream(source: bytes, initial_state_bits: str) -> tuple[bytes, bytes]:
    """
    Returns (result_bytes, key_preview_bytes).
    key_preview_bytes contains up to DISPLAY_LIMIT_BYTES keystream bytes for on-screen display.
    """
    if len(initial_state_bits) != REGISTER_LENGTH:
        raise ValueError(f"Начальное состояние должно быть ровно {REGISTER_LENGTH} бит.")

    state = [1 if ch == "1" else 0 for ch in initial_state_bits]
    n = len(source)
    out = bytearray(n)

    preview_len = min(n, DISPLAY_LIMIT_BYTES)
    key_preview = bytearray(preview_len)

    # Tap indices in the JS example style: tap exp e -> state[m - e]
    # For e=m => state[0]. For e=5 => state[18].
    tap_offsets = [REGISTER_LENGTH - e for e in TAPS]

    for i in range(n):
        key_byte = 0
        for bit in range(8):
            feedback = 0
            for off in tap_offsets:
                feedback ^= state[off]

            key_byte |= (state[0] & 1) << (7 - bit)
            state.pop(0)
            state.append(feedback & 1)

        if i < preview_len:
            key_preview[i] = key_byte
        out[i] = source[i] ^ key_byte

    return bytes(out), bytes(key_preview)


class App(tk.Tk):
    def __init__(self) -> None:
        super().__init__()
        self.title("LFSR потоковое шифрование/дешифрование (m=23, P(x)=x^23+x^5+1)")
        self.geometry("980x720")

        self.source_bytes: bytes = b""
        self.result_bytes: bytes = b""
        self.current_file_name: str = "data.bin.enc"
        self._build_ui()

    def _build_ui(self) -> None:
        outer = ttk.Frame(self, padding=12)
        outer.pack(fill="both", expand=True)

        # Блок исходных данных: текст ИЛИ файл
        source_frame = ttk.LabelFrame(outer, text="Исходные данные")
        source_frame.pack(fill="x")

        text_row = ttk.Frame(source_frame)
        text_row.pack(fill="x", pady=(4, 0))
        ttk.Label(text_row, text="Исходный текст (альтернатива файлу):").pack(
            side="left", anchor="w"
        )

        self.text_input = tk.Text(
            source_frame,
            height=4,
            wrap="word",
        )
        self.text_input.pack(fill="x", pady=(2, 6))
        self.text_input.bind("<<Modified>>", self.on_text_changed)

        file_row = ttk.Frame(source_frame)
        file_row.pack(fill="x", pady=(0, 4))

        btn_pick = ttk.Button(file_row, text="Выбрать файл…", command=self.on_pick_file)
        btn_pick.pack(side="left")

        self.file_label = ttk.Label(file_row, text="Файл не выбран")
        self.file_label.pack(side="left", padx=10)

        mid = ttk.LabelFrame(outer, text="Начальное состояние регистра (23 бита)")
        mid.pack(fill="x", pady=12)

        self.register_var = tk.StringVar()
        vcmd = (self.register(self._on_register_validate), "%P")
        self.register_entry = ttk.Entry(
            mid,
            textvariable=self.register_var,
            validate="key",
            validatecommand=vcmd,
            width=40,
        )
        self.register_entry.pack(side="left", padx=10, pady=10)

        self.register_hint = ttk.Label(
            mid,
            text="Допускаются только 0/1. Длина должна быть ровно 23.",
        )
        self.register_hint.pack(side="left")

        actions = ttk.Frame(outer)
        actions.pack(fill="x", pady=(0, 12))

        self.run_btn = ttk.Button(
            actions,
            text="Зашифровать / Расшифровать (XOR)",
            command=self.on_run,
            state="disabled",
        )
        self.run_btn.pack(side="left")

        self.save_btn = ttk.Button(
            actions, text="Сохранить результат…", command=self.on_save, state="disabled"
        )
        self.save_btn.pack(side="left", padx=10)

        grids = ttk.Frame(outer)
        grids.pack(fill="both", expand=True)

        grids.columnconfigure(0, weight=1)
        grids.columnconfigure(1, weight=1)
        grids.rowconfigure(1, weight=1)
        grids.rowconfigure(3, weight=1)
        grids.rowconfigure(5, weight=1)

        ttk.Label(grids, text="Исходный файл (в двоичном виде):").grid(
            row=0, column=0, sticky="w"
        )
        ttk.Label(grids, text="Сгенерированный ключ (в двоичном виде):").grid(
            row=0, column=1, sticky="w"
        )

        self.src_text = self._make_textbox(grids)
        self.src_text.grid(row=1, column=0, sticky="nsew", padx=(0, 8), pady=(4, 10))

        self.key_text = self._make_textbox(grids)
        self.key_text.grid(row=1, column=1, sticky="nsew", padx=(8, 0), pady=(4, 10))

        ttk.Label(grids, text="Результат (зашифрованный/расшифрованный, в двоичном виде):").grid(
            row=2, column=0, columnspan=2, sticky="w"
        )

        self.res_text = self._make_textbox(grids, height=10)
        self.res_text.grid(row=3, column=0, columnspan=2, sticky="nsew", pady=(4, 10))

        self.status_var = tk.StringVar(value="Выберите файл и введите 23-битное состояние регистра.")
        ttk.Label(outer, textvariable=self.status_var).pack(fill="x")

    def _make_textbox(self, parent: tk.Widget, height: int = 12) -> tk.Text:
        txt = tk.Text(
            parent,
            height=height,
            wrap="word",
            bg="#1e1e1e",
            # fg="#4af626",
            # insertbackground="#4af626",
            fg="#ffffff",
            insertbackground="#ffffff",
            font=("Menlo", 12),
        )
        txt.configure(state="disabled")
        return txt

    def _set_text(self, widget: tk.Text, value: str) -> None:
        widget.configure(state="normal")
        widget.delete("1.0", "end")
        widget.insert("1.0", value)
        widget.configure(state="disabled")

    def _on_register_validate(self, proposed: str) -> bool:
        filtered = _filter_01(proposed)
        if filtered != proposed:
            self.register_var.set(filtered)
            return False
        self._sync_run_button_state()
        return True

    def _sync_run_button_state(self) -> None:
        # Кнопка активна, если есть любые исходные данные (из текста или файла).
        ok = bool(self.source_bytes)
        self.run_btn.configure(state=("normal" if ok else "disabled"))

    def on_pick_file(self) -> None:
        path = filedialog.askopenfilename(title="Выберите файл для шифрования/дешифрования")
        if not path:
            return

        try:
            with open(path, "rb") as f:
                self.source_bytes = f.read()
        except OSError as e:
            messagebox.showerror("Ошибка чтения", str(e))
            return

        # Очистить текст, если выбран файл
        self.text_input.delete("1.0", "end")

        import os

        base = os.path.basename(path)
        if base.endswith(".enc"):
            self.current_file_name = base.removesuffix(".enc")
        else:
            self.current_file_name = base + ".enc"

        self.file_label.configure(text=base)
        self.result_bytes = b""
        self.save_btn.configure(state="disabled")

        self._set_text(
            self.src_text,
            _bytes_to_bits_string(self.source_bytes) or "Здесь появятся биты исходных данных...",
        )
        self._set_text(self.key_text, "Здесь появятся биты сгенерированного ключа...")
        self._set_text(self.res_text, "Здесь появятся биты результата...")

        self.status_var.set(f"Файл загружен: {len(self.source_bytes)} байт. Введите 23 бита и запустите XOR.")
        self._sync_run_button_state()

    def on_text_changed(self, event: tk.Event | None = None) -> None:
        # Сбрасываем флаг модификации, чтобы событие не зацикливалось
        if self.text_input.edit_modified():
            self.text_input.edit_modified(False)
        text = self.text_input.get("1.0", "end-1c")

        # Если вводится текст, «забываем» про выбранный файл
        if text:
            self.file_label.configure(text="Файл не выбран (используется текст)")
        current = text.encode("utf-8") if text else b""
        self.source_bytes = current
        self.result_bytes = b""
        self.save_btn.configure(state="disabled")

        self._set_text(
            self.src_text,
            _bytes_to_bits_string(self.source_bytes) or "Здесь появятся биты исходных данных...",
        )
        self._set_text(self.key_text, "Здесь появятся биты сгенерированного ключа...")
        self._set_text(self.res_text, "Здесь появятся биты результата...")

        if text:
            self.status_var.set(
                f"Введено {len(self.source_bytes)} байт текста. Введите 23 бита и запустите XOR."
            )
        else:
            self.status_var.set("Введите текст или выберите файл, затем задайте 23-битное состояние регистра.")
        self._sync_run_button_state()

    def on_run(self) -> None:
        if not self.source_bytes:
            messagebox.showwarning("Нет данных", "Сначала введите текст или выберите файл.")
            return
        state_bits = self.register_var.get()
        if len(state_bits) != REGISTER_LENGTH:
            messagebox.showwarning(
                "Неверная длина",
                f"Начальное состояние должно быть ровно {REGISTER_LENGTH} бит.",
            )
            return

        self.status_var.set("Выполнение... Подождите.")
        self.update_idletasks()

        try:
            result, key_preview = lfsr_xor_stream(self.source_bytes, state_bits)
        except Exception as e:
            messagebox.showerror("Ошибка", str(e))
            self.status_var.set("Ошибка.")
            return

        self.result_bytes = result
        self._set_text(
            self.key_text,
            _bytes_to_bits_string(key_preview, total_len=len(self.source_bytes))
            or "Ключ пуст (файл пуст).",
        )
        self._set_text(self.res_text, _bytes_to_bits_string(self.result_bytes) or "Результат пуст (файл пуст).")

        self.save_btn.configure(state=("normal" if self.result_bytes is not None else "disabled"))
        self.status_var.set("Готово. Результат можно сохранить на диск.")

    def on_save(self) -> None:
        if self.result_bytes is None or self.result_bytes == b"" and self.source_bytes == b"":
            messagebox.showwarning("Нет результата", "Сначала выполните шифрование/дешифрование.")
            return

        path = filedialog.asksaveasfilename(
            title="Сохранить результат",
            initialfile=self.current_file_name,
        )
        if not path:
            return
        try:
            with open(path, "wb") as f:
                f.write(self.result_bytes)
        except OSError as e:
            messagebox.showerror("Ошибка сохранения", str(e))
            return

        self.status_var.set(f"Сохранено: {path}")


def main() -> None:
    app = App()
    app.mainloop()


if __name__ == "__main__":
    main()

