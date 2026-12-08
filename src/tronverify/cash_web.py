import html
from pathlib import Path
from urllib.parse import unquote

from .cash_crypto import verify_document
from .ocr import inspect_image


class CashRouter:
    def __init__(self, path, token, desk=None):
        from .service import PortfolioDesk

        self.desk = desk or PortfolioDesk(path)
        self.token = token
        self.folder = Path(__file__).parent

    def get(self, path):
        with self.desk.vault.lock:
            if path == "/":
                return (
                    200,
                    (self.folder / "cash.html").read_text(encoding="utf-8").replace("__TOKEN__", self.token).encode(),
                    "text/html; charset=utf-8",
                )
            if path == "/cash/api/state":
                return 200, self.desk.state(), "application/json; charset=utf-8"
            if path == "/cash/evidence":
                result_folder = self.folder.parent / "results"
                log = (result_folder / "cash_console.txt").read_text(encoding="utf-8")
                page = (
                    '<!doctype html><meta charset="utf-8"><link rel="stylesheet" href="/cash/assets/cash.css"><body class="evidence-page"><h1>TRON Verify · zapis poleceń i rzeczywistych wyników</h1><pre>'
                    + html.escape(log)
                    + "</pre></body>"
                )
                return 200, page.encode(), "text/html; charset=utf-8"
            if path.startswith("/cash/assets/"):
                name = path.rsplit("/", 1)[-1]
                if name not in {"cash.css", "cash.js"}:
                    return 404, {"error": "not found"}, "application/json"
                return (
                    200,
                    (self.folder / name).read_bytes(),
                    "text/css; charset=utf-8" if name.endswith(".css") else "text/javascript; charset=utf-8",
                )
            if path.startswith("/cash/qr/"):
                return 200, self.desk.qr(unquote(path.rsplit("/", 1)[-1])), "image/png"
            if path.startswith("/cash/invoice/"):
                return 200, self.invoice_page(unquote(path.rsplit("/", 1)[-1])), "text/html; charset=utf-8"
        return None

    def post(self, payload):
        if payload.get("action") == "ocr":
            with self.desk.vault.lock:
                self.desk.vault.require()
            return inspect_image(payload.get("image_base64", ""))
        return self.desk.action(payload)

    def invoice_page(self, invoice_id):
        entry = self.desk.invoice(invoice_id)
        if not entry:
            raise ValueError("Nie znaleziono rachunku")
        body = entry["document"]["body"]
        authority = self.desk.vault.data["authority"]
        valid = verify_document(entry["document"], authority["root"], authority["revoked"])["ok"]
        e = html.escape
        page = f"""<!doctype html><html lang="pl"><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>{e(invoice_id)} · TRON Verify</title><link rel="stylesheet" href="/cash/assets/cash.css"><body class="print-page"><article class="print-sheet"><div class="print-brand">TRON<span>VERIFY</span></div><p class="eyebrow">PODPISANY RACHUNEK · {e(body["network"].upper())}</p><h1>{e(body["title"])}</h1><p>{e(invoice_id)} · Wystawca lokalny: {e(body["issuer"])}</p><div class="detail-amount">{e(body["amount"])} <small>{e(body["asset"])}</small></div><div class="detail-payment"><img src="/cash/qr/{e(invoice_id)}" alt="QR adresu odbiorcy"><div><b>Adres odbiorcy w sieci TRON</b><p class="mono">{e(body["recipient"])}</p><small>QR zawiera sam adres. Kwotę oraz token wybierz osobno w portfelu.</small></div></div><p>Podpis i zaufanie lokalnego CA: <b>{"ZGODNE" if valid else "NIEWAŻNE"}</b></p><p class="fine">Strona jest lokalnym widokiem skarbca. Aby przekazać rekwizyty do niezależnego sprawdzenia, wyeksportuj podpisany JSON oraz przekaż zaufany Root CA innym kanałem. To żądanie zapłaty, nie faktura VAT. Wydruk: Ctrl+P.</p><p class="fine">{"PRZYKŁAD DEMO. Nie wykonuj na jego podstawie rzeczywistej płatności." if body["network"] == "demo" else "Status sieci sprawdź po wykonaniu przelewu."}</p></article></body></html>"""
        return page.encode()
